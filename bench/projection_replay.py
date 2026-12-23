"""Qualify warm projection reuse and changed-selection behavior on the offline 100-project fixture."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
from threading import Event
import time
from urllib.request import Request, urlopen

import deployment as bench
from endurance_restore import fingerprint
from inventory_blob import decode_inventory

WORK = bench.WORK
SEED = Path("/seed")
OVERVIEW = "/api/portfolio/overview"
CHECK_PACKAGE = "/api/portfolio/technologies?filter=package&q=ase-projection-canary"
EXPECTED = {"projects": 100, "active_projects": 100, "languages": 3,
            "packages": 26946, "technologies": 163, "provider_matches": 2960,
            "distinct_advisories": 53}


def request(route, token):
    req = Request(f"http://127.0.0.1:{bench.PORT}{route}",
                  headers={"Authorization": f"Bearer {token}"})
    with urlopen(req, timeout=25) as response:
        return json.load(response)


def receipt(process, token):
    path = Path(f"/proc/{process.pid}/io")
    before = bench.counters(path)["rchar:"]
    started = time.monotonic()
    overview = request(OVERVIEW, token)
    return {"ms": (time.monotonic() - started) * 1000,
            "rchar_bytes": bench.counters(path)["rchar:"] - before,
            "overview": overview}


def selected(db, target):
    return db.execute("""
        SELECT h.observation_id, o.snapshot_id FROM inventory_heads h
        JOIN inventory_observations o ON o.id = h.observation_id WHERE h.target_id = ?
        """, (target,)).fetchone()


def inventory(db, snapshot):
    raw = decode_inventory(db.execute(
        "SELECT raw FROM inventory_snapshots WHERE id = ?", (snapshot,)
    ).fetchone()[0])
    document = json.loads(raw)
    document.pop("serialNumber", None)
    document.get("metadata", {}).pop("timestamp", None)
    return document


def target_findings(db, target):
    return dict(db.execute("""
        SELECT state, count(*) FROM advisory_occurrences WHERE target_id = ? GROUP BY state
        """, (target,)))


def schedule(command, targets, env):
    for target in targets:
        bench.execute([*command, "schedule", "set", "--target", str(target),
                       "--every-seconds", "3600", "--scan-grype", "--refresh-inventory"], env=env)


def concurrent_reads(token, stop):
    samples = []
    while not stop.is_set():
        started = time.monotonic()
        overview = request(OVERVIEW, token)
        assert not overview["limited"]
        assert overview["counts"]["projects"] == EXPECTED["projects"]
        assert overview["counts"]["packages"] in (EXPECTED["packages"], EXPECTED["packages"] + 1)
        assert overview["counts"]["provider_matches"] >= EXPECTED["provider_matches"]
        samples.append({"ms": (time.monotonic() - started) * 1000,
                        "packages": overview["counts"]["packages"],
                        "provider_matches": overview["counts"]["provider_matches"],
                        "unassessed": overview["unassessed_projects"]})
        stop.wait(0.4)
    return samples


def assess(connection, command, env, token, targets, phase):
    schedule(command, targets, env)
    started = int(time.time())
    stop = Event()
    readings = []
    with bench.server([*command, "start", "--poll-seconds", "5"], env, phase) as worker:
        with ThreadPoolExecutor(max_workers=4) as pool:
            readers = [pool.submit(concurrent_reads, token, stop) for _ in range(4)]
            try:
                deadline = time.monotonic() + 180
                while time.monotonic() < deadline:
                    placeholders = ", ".join("?" for _ in targets)
                    done, leased, failed = connection.execute(f"""
                        SELECT count(CASE WHEN last_succeeded_at >= ? THEN 1 END),
                            count(lease_expires_at), sum(consecutive_failures)
                        FROM evaluation_schedules WHERE target_id IN ({placeholders})
                        """, (started, *targets)).fetchone()
                    readings.append({"done": done, "leased": leased, "failed": failed,
                                     "memory_bytes": int((bench.CG / "memory.current").read_text())})
                    if done == len(targets) and not leased:
                        break
                    if worker.poll() is not None:
                        raise RuntimeError(f"{phase} worker exited")
                    time.sleep(0.2)
                else:
                    raise RuntimeError(f"{phase} did not drain")
            finally:
                stop.set()
            samples = [reading for reader in readers for reading in reader.result()]
    assert readings[-1]["failed"] == 0
    return {"http": samples, "worker": readings}


def run():
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    shutil.copytree(SEED / "fixtures", WORK / "fixtures")
    token = secrets.token_urlsafe(32)
    env = dict(os.environ, HOME=str(WORK), ASE_API_TOKEN=token)
    command = bench.configure('[database]\ndriver = "sqlite"\npath = "ase.db"\n')
    database = WORK / "ase.db"
    with closing(sqlite3.connect("file:/seed/ase.db?mode=ro", uri=True)) as source:
        with closing(sqlite3.connect(database)) as copy:
            source.backup(copy)
    changed_project = 3
    requirements = WORK / "fixtures/application-003/requirements.txt"
    assert not requirements.exists()
    with closing(sqlite3.connect(database)) as db:
        db.execute("UPDATE evaluation_schedules SET next_due_at = ?", (int(time.time()) + 86400,))
        db.commit()
        before = fingerprint(db)
        original_selection = selected(db, changed_project)
        original_findings = target_findings(db, changed_project)
        assert len(before["occurrences"]) == 2960 and original_findings == {"observed": 42}
        results = {}
        with bench.server([*command, "serve", "--port", str(bench.PORT)], env, "api") as api:
            for _ in range(100):
                if bench.fetch("/api/targets", token)["status"] == 200:
                    break
                if api.poll() is not None:
                    raise RuntimeError("dashboard failed to start")
                time.sleep(0.1)
            else:
                raise RuntimeError("dashboard failed readiness checks")

            results["serial"] = [receipt(api, token) for _ in range(6)]
            for row in results["serial"]:
                response = row["overview"]
                assert all(response["counts"][key] == value for key, value in EXPECTED.items())
                assert not response["limited"] and response["unassessed_projects"] == 0
            original_counts = request(OVERVIEW + "?target=3", token)["counts"]
            assert request(CHECK_PACKAGE, token)["total"] == 0
            requirements.write_text("requests==2.31.0\nurllib3==1.26.18\nase-projection-canary==1.0.0\n")
            results["change"] = assess(db, command, env, token, list(range(1, 11)), "change")
            after_change = selected(db, changed_project)
            assert after_change != original_selection and target_findings(db, changed_project) == {"observed": 53}
            overview = request(OVERVIEW, token)
            assert overview["counts"]["packages"] == EXPECTED["packages"] + 1 and not overview["limited"]
            assert request(CHECK_PACKAGE + "&target=3", token)["total"] == 1
            assert request(CHECK_PACKAGE + "&target=4", token)["total"] == 0

            requirements.rename(requirements.with_suffix(".inactive"))
            results["rollback"] = assess(db, command, env, token, [changed_project], "rollback")
            reverted_selection = selected(db, changed_project)
            assert reverted_selection != after_change
            assert inventory(db, reverted_selection[1]) == inventory(db, original_selection[1])
            assert request(OVERVIEW, token)["counts"]["packages"] == EXPECTED["packages"]
            assert request(CHECK_PACKAGE, token)["total"] == 0
            reverted_counts = request(OVERVIEW + "?target=3", token)["counts"]
            assert all(reverted_counts[key] == value for key, value in original_counts.items()
                       if key.startswith("current_"))
            assert target_findings(db, changed_project) == {"observed": 53}
            assert db.execute("SELECT count(*) FROM advisory_remediations").fetchone() == (0,)
        after = fingerprint(db)
        for kind, entries in before.items():
            assert all(after[kind][key] == value for key, value in entries.items()), kind
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    results.update(
        original_selection=original_selection, changed_selection=after_change,
        reverted_selection=reverted_selection,
        preserved={kind: len(entries) for kind, entries in before.items()},
        final={kind: len(entries) for kind, entries in after.items()},
        memory_events=bench.counters(bench.CG / "memory.events"),
        peak_memory_bytes=int((bench.CG / "memory.peak").read_text()),
    )
    assert results["memory_events"]["oom_kill"] == 0
    (WORK / "projection-replay.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    run()
