"""Bounded worker fault qualification. Requires isolated /work, /cache and /providers."""
import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import time

from capacity_fixtures import create_project
from inventory_blob import decode_inventory

WORK = Path("/work")
DB = WORK / "fault.db"
PROFILE = WORK / "fault.toml"
ASE = ["/ase", "--config", str(PROFILE)]
START = [*ASE, "start", "--trusted-local-providers", "--poll-seconds", "5"]
ENV = dict(os.environ, HOME=str(WORK))
TABLES = ("provider_scans", "advisory_evaluations")
RESULTS = WORK / "fault-results.json"
MODE = WORK / "scanner-mode"
MARKER = WORK / "scanner-start.json"


def wait_for(check, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if result := check():
            return result
        time.sleep(0.1)
    raise RuntimeError(f"condition missed after {seconds}s")


def execute(*args):
    result = subprocess.run([*ASE, *args], cwd=WORK, env=ENV, timeout=160,
                            capture_output=True, text=True)
    assert result.returncode == 0, (args, result.stdout, result.stderr)
    return json.loads(result.stdout)


def scanner():
    return json.loads(MARKER.read_text()) if MARKER.exists() and MARKER.stat().st_size else None


def query(statement, args=()):
    with sqlite3.connect(DB) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(statement, args)]


def schedule(target):
    return query("SELECT * FROM evaluation_schedules WHERE target_id = ?", (target,))[0]


def evidence():
    scans = {
        table: {row["id"]: sha256(row["report"]).hexdigest()
                for row in query(f"SELECT id,report FROM {table}")}
        for table in TABLES
    }
    states = query("SELECT id,purl,advisory_id,state FROM advisory_occurrences ORDER BY id")
    deliveries = query("SELECT id,destination,state,attempts FROM notification_deliveries ORDER BY id")
    return dict(scans=scans, states=states, deliveries=deliveries)


def inventory_hashes():
    return {row["id"]: sha256(decode_inventory(row["raw"])).hexdigest()
            for row in query("SELECT id,raw FROM inventory_snapshots")}


def check_recovery(prior, final):
    for table in TABLES:
        assert all(final["scans"][table].get(i) == digest for i, digest in prior["scans"][table].items())
        assert len(final["scans"][table]) == len(prior["scans"][table]) + 1, (table, prior, final)
    assert final["states"] == prior["states"], (prior["states"], final["states"])
    assert final["deliveries"] == prior["deliveries"], (prior["deliveries"], final["deliveries"])
    assert query("PRAGMA quick_check") == [{"quick_check": "ok"}]
    assert query("PRAGMA foreign_key_check") == []


def setup(cache="/cache"):
    grype, = Path("/providers").glob("grype-*")
    syft, = Path("/providers").glob("syft-*")
    shim = WORK / "grype-fixture"
    shim.write_text(f"""#!/usr/bin/python3
import json, os, sys, time
from pathlib import Path
mode = Path({str(MODE)!r}).read_text().strip()
if mode != 'healthy' and sys.argv[1].startswith('sbom:'):
    marker = Path({str(MARKER)!r})
    tmp = marker.with_suffix('.tmp')
    tmp.write_text(json.dumps(dict(pid=os.getpid(), started=time.monotonic(), mode=mode)))
    tmp.replace(marker)
    if mode == 'error':
        sys.exit(23)
    time.sleep(150)
os.execv({str(grype)!r}, [{str(grype)!r}, *sys.argv[1:]])
""")
    shim.chmod(0o700)
    MODE.write_text("healthy")
    with PROFILE.open("x") as profile:
        profile.write('[database]\npath="fault.db"\n[worker]\ntrusted_local_providers=true\n')
        for name, binary in (("syft", syft), ("grype", shim)):
            with binary.open("rb") as file:
                pin = file_digest(file, "sha256").hexdigest()
            profile.write(f'[providers.{name}]\nexecutable="{binary}"\nsha256="{pin}"\n')
        profile.write(f'db_cache="{cache}"\n[notifications.ops]\nprovider="slack"\n'
                      'endpoint_env="FIXTURE_ENDPOINT"\nallowed_host="hooks.slack.com"\n'
                      '[notification_routes.benchmark]\ngrype_summary=["ops"]\n')
    project = create_project(WORK / "projects", 1)
    target = execute("add", str(project), "--monitor-local", "--owner", "benchmark")["id"]
    attempt, = execute("run-due", "--trusted-local-providers")["attempts"]
    assert attempt["status"] == "succeeded" and attempt["grype_evaluation_id"], attempt
    prior = evidence()
    assert prior["states"] and all(finding["state"] == "observed" for finding in prior["states"]), prior
    lock = project / "package-lock.json"
    payload = json.loads(lock.read_text())
    payload["packages"][""].setdefault("dependencies", {})["ase-recovery-extra"] = "1.0.0"
    payload["packages"]["node_modules/ase-recovery-extra"] = {"version": "1.0.0"}
    lock.write_text(json.dumps(payload))
    execute("schedule", "set", "--target", str(target), "--every-seconds", "3600",
            "--refresh-inventory", "--scan-grype")
    return target, prior


def start(name):
    with (WORK / f"{name}.json").open("w") as output, (WORK / f"{name}.stderr").open("w") as errors:
        return subprocess.Popen(START, cwd=WORK, env=ENV, stdout=output, stderr=errors)


def stop(worker):
    if worker and worker.poll() is None:
        worker.terminate()
        try:
            worker.wait(3)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait()


def qualify(fault):
    assert {interface for _, interface in socket.if_nameindex()} == {"lo"}
    target, before = setup()
    original_inventory = inventory_hashes()
    initial = schedule(target)
    MODE.write_text("block" if fault == "crash" else fault)
    first = start("worker")
    restarted = None
    try:
        scan = wait_for(scanner, 25)
        lease = schedule(target)
        assert lease["generation"] > initial["generation"] and (fault == "error" or lease["lease_expires_at"]), lease
        refreshed_inventory = inventory_hashes()
        assert len(original_inventory) == 1 and len(refreshed_inventory) == 2
        assert all(refreshed_inventory[key] == digest for key, digest in original_inventory.items())
        if fault == "crash":
            first.kill()
            assert first.wait(5) == -signal.SIGKILL
            injected_at = time.monotonic()
            orphan_scanner = Path(f"/proc/{scan['pid']}/stat").exists()
            if orphan_scanner:
                os.kill(scan["pid"], signal.SIGKILL)
            assert schedule(target) == lease and evidence() == before
            MODE.write_text("healthy")
            restarted = start("restarted")
            time.sleep(6)
            assert schedule(target) == lease and evidence() == before
            wait_for(lambda: schedule(target)["last_succeeded_at"] != initial["last_succeeded_at"], 620)
            retry = {}
        else:
            recorded = wait_for(lambda: (row if (row := schedule(target))["consecutive_failures"] else None),
                                135 if fault == "block" else 15)
            injected_at = time.monotonic()
            assert recorded["next_due_at"] - recorded["last_finished_at"] == 60
            assert recorded["lease_expires_at"] is None and evidence() == before
            if fault == "block":
                assert not Path(f"/proc/{scan['pid']}/stat").exists(), scan
                assert 119 <= injected_at - scan["started"] <= 126, scan
            retry = dict(retry_schedule=recorded, failure_seconds=round(injected_at - scan["started"], 3))
            assert first.poll() is None
            MODE.write_text("healthy")
            wait_for(lambda: schedule(target)["last_succeeded_at"] != initial["last_succeeded_at"], 85)
            orphan_scanner = False
        recovered = schedule(target)
        assert recovered["lease_expires_at"] is None and recovered["consecutive_failures"] == 0, recovered
        assert recovered["generation"] == lease["generation"] + 1, (lease, recovered)
        if fault == "crash":
            assert recovered["last_started_at"] >= lease["lease_expires_at"], recovered
            retry["reclaim_after_expiry_seconds"] = recovered["last_started_at"] - lease["lease_expires_at"]
        final = evidence()
        check_recovery(before, final)
        assert inventory_hashes() == refreshed_inventory
        RESULTS.write_text(json.dumps(dict(fault=fault, original=initial, leased=lease, final=recovered,
                                          before=before, after=final, orphan_scanner=orphan_scanner,
                                          original_inventory=original_inventory,
                                          refreshed_inventory=refreshed_inventory,
                                          recovery_seconds=round(time.monotonic() - injected_at, 3),
                                          **retry), indent=2) + "\n")
    finally:
        stop(restarted)
        stop(first)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fault", choices=("crash", "error", "block"))
    qualify(parser.parse_args().fault)
