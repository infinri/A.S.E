"""Stream evidence from a disconnected, real-time SQLite endurance workload."""

import argparse
from collections import Counter
from contextlib import ExitStack, closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import threading
import time

import deployment as bench
from capacity_fixtures import create_project, write_json

WORK, CG = bench.WORK, bench.CG
DB = WORK / "ase.db"
CHANGED_PROJECTS = (3, 4, 6, 8, 9, 1, 2)
CHANGE_INTERVAL = 3 * 3600
ROUTES = ("/", "/app.js", "/api/targets", "/api/portfolio/overview",
          "/api/portfolio/vulnerabilities")


def record(stream, **values):
    stream.write(json.dumps(values, separators=(",", ":")) + "\n")


def now():
    return datetime.now(timezone.utc).isoformat()


def probe(client, token, stop, started):
    with (WORK / f"http-{client}.jsonl").open("w", buffering=1) as log:
        stop.wait(client * 0.5)
        while not stop.is_set():
            for path in ROUTES:
                if stop.is_set():
                    break
                record(log, second=time.monotonic() - started, **bench.fetch(path, token))
            stop.wait(3)


def sample(db):
    port = f"{bench.PORT:04X}"
    connections = Counter()
    for table in ("tcp", "tcp6"):
        for line in Path("/proc/net", table).read_text().splitlines()[1:]:
            _, local, _, state, *_ = line.split()
            if local.rsplit(":", 1)[1] == port:
                connections[state] += 1
    return {
        "at": now(),
        "cpu": bench.counters(CG / "cpu.stat"),
        "memory": bench.counters(CG / "memory.stat"),
        "memory_current": int((CG / "memory.current").read_text()),
        "memory_events": bench.counters(CG / "memory.events"),
        "block_io": (CG / "io.stat").read_text(),
        "work_bytes": bench.disk_bytes(WORK),
        "database_bytes": sum(path.stat().st_size for path in WORK.glob("ase.db*")),
        "tcp_states": connections,
        "queue": bench.queue_state(db),
        "schedules": db.execute("""
            SELECT target_id, last_started_at, last_finished_at, last_succeeded_at,
                   last_failed_at, next_due_at, lease_expires_at
            FROM evaluation_schedules ORDER BY target_id
        """).fetchall(),
    }


def catalog_import(env, log):
    grype, = bench.PROVIDERS.glob("grype-*")
    return subprocess.Popen([grype, "db", "import", "/seed/6/vulnerability.db"],
                            env=env, stdout=log, stderr=subprocess.STDOUT, cwd=WORK)


def add_findings_fixture(project, phase):
    if phase < len(CHANGED_PROJECTS):
        with (project / "requirements.txt").open("a") as requirements:
            requirements.write("requests==2.31.0\nurllib3==1.26.18\n")
        return
    versions = {"lodash": "4.17.20", "axios": "1.6.0"}
    manifest = {"name": f"ase-{project.name}", "version": "1.0.0", "dependencies": versions}
    lock = {"name": manifest["name"], "version": manifest["version"], "lockfileVersion": 3,
            "packages": {"": manifest, **{f"node_modules/{name}": {"version": version}
                                         for name, version in versions.items()}}}
    for name, data in (("package.json", manifest), ("package-lock.json", lock)):
        path = project / name
        temporary = path.with_suffix(".replacement")
        write_json(temporary, data)
        os.replace(temporary, path)


def run(seconds):
    names = ("cpu.max", "cpuset.cpus.effective", "memory.max", "memory.swap.max")
    limits = {name: (CG / name).read_text().strip() for name in names}
    quota, period = map(int, limits["cpu.max"].split())
    if (quota != period or limits["memory.max"] != "2147483648"
            or limits["memory.swap.max"] != "0"
            or {name for _, name in socket.if_nameindex()} != {"lo"}
            or socket.gethostbyname("hooks.slack.com") != "127.0.0.1"):
        raise RuntimeError("expected one vCPU, 2 GiB, zero swap and disconnected loopback fixtures")

    token = secrets.token_urlsafe(32)
    env = dict(os.environ, HOME=str(WORK), ASE_API_TOKEN=token)
    scratch = WORK / "catalog-tmp"
    scratch.mkdir()
    grype_env = dict(env, TMPDIR=str(scratch), GRYPE_DB_CACHE_DIR="/work/cache", GRYPE_DB_AUTO_UPDATE="false",
                     GRYPE_DB_VALIDATE_BY_HASH_ON_START="true", GRYPE_CHECK_FOR_APP_UPDATE="false")
    command = bench.configure('[database]\ndriver = "sqlite"\npath = "ase.db"\n')
    profile = Path(command[-1])
    profile.write_text(profile.read_text().replace('"/cache"', '"/work/cache"'))
    bench.execute([*command, "init"], env=env)
    projects = [create_project(WORK / "fixtures", n) for n in range(1, 11)]

    with ExitStack() as stack:
        def stream(name):
            return stack.enter_context((WORK / name).open("w", buffering=1))

        catalog_log = stream("catalog.log")
        if (WORK / "cache/6/vulnerability.db").exists():
            grype, = bench.PROVIDERS.glob("grype-*")
            subprocess.run([grype, "db", "status"], env=grype_env, stdout=catalog_log,
                           stderr=subprocess.STDOUT, check=True, timeout=600)
        elif catalog_import(grype_env, catalog_log).wait(600):
            raise RuntimeError("initial catalog import failed")
        for project in projects:
            bench.execute([*command, "add", str(project), "--owner", "benchmark",
                           "--monitor-local"], env=env)
        received = stack.enter_context(bench.notification_receiver(command, env))
        api_command = [*command, "serve", "--port", str(bench.PORT)]
        api = stack.enter_context(bench.server(api_command, env, "api-0"))
        for _ in range(100):
            if bench.fetch("/api/targets", token)["status"] == 200:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("API failed to start")
        settings = json.dumps({"every_seconds": 1800, "scan_grype": True, "refresh_inventory": True})
        for target in range(1, len(projects) + 1):
            row = bench.fetch(f"/api/targets/{target}/schedule", token, settings)
            if row["status"] != 200:
                raise RuntimeError(f"schedule request failed: {row}")
        db = stack.enter_context(closing(sqlite3.connect(f"{DB.as_uri()}?mode=ro", uri=True)))
        log, events, receipts = map(stream, ("samples.jsonl", "events.jsonl", "receipts.jsonl"))
        with Path(bench.ASE).open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        started = time.monotonic()
        record(events, event="start", at=now(), seconds=seconds, limits=limits, binary_sha256=digest)
        worker = stack.enter_context(bench.server(
            [*command, "start", "--poll-seconds", "5", "--deliver-to", "fixture"], env, "worker"))
        stop = threading.Event()
        for client in range(4):
            thread = threading.Thread(target=probe, args=(client, token, stop, started), daemon=True)
            thread.start()
            stack.callback(thread.join)
        stack.callback(stop.set)
        next_sample, next_import, phase = 0, 21600, 0
        api_kill, api_restore, refresh = 7200, None, None
        receipt_offset = 0
        while (elapsed := time.monotonic() - started) < seconds:
            if api_kill is not None and elapsed >= api_kill:
                api.kill()
                api.wait()
                record(events, event="api-killed", second=elapsed)
                api_kill, api_restore = None, elapsed + 15
            if api_restore is not None and elapsed >= api_restore:
                api = stack.enter_context(bench.server(api_command, env, "api-1"))
                record(events, event="api-relaunched", second=elapsed)
                api_restore = None
            if worker.poll() is not None or (api_restore is None and api.poll() is not None):
                raise RuntimeError("API or worker exited outside the injected fault")
            if elapsed >= next_sample:
                record(log, second=elapsed, **sample(db))
                for row in received[receipt_offset:]:
                    record(receipts, **row)
                    receipt_offset += 1
                next_sample += 5
            if phase < len(CHANGED_PROJECTS) and elapsed >= (phase + 1) * CHANGE_INTERVAL:
                project = projects[CHANGED_PROJECTS[phase] - 1]
                phase += 1
                add_findings_fixture(project, phase)
                record(events, event="fixture-changed", second=elapsed, project=project.name)
            if elapsed >= next_import and refresh is None:
                refresh = catalog_import(grype_env, catalog_log)
                record(events, event="catalog-import-start", second=elapsed, pid=refresh.pid)
                next_import += 21600
            if refresh is not None and refresh.poll() is not None:
                record(events, event="catalog-import-finished", second=elapsed, exit=refresh.returncode)
                refresh = None
            stop.wait(0.25)
        elapsed = time.monotonic() - started
        record(log, second=elapsed, **sample(db))
        for row in received[receipt_offset:]:
            record(receipts, **row)
        if refresh is not None:
            record(events, event="catalog-import-finished", second=time.monotonic() - started,
                   exit=refresh.wait(600))
        with closing(sqlite3.connect(WORK / "backup.db")) as backup:
            db.backup(backup, pages=128)
            counts = {table: backup.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                      for table in ("inventory_snapshots", "provider_scans", "advisory_evaluations",
                                    "advisory_remediations", "advisory_occurrences")}
            integrity = backup.execute("PRAGMA integrity_check").fetchall()
            foreign_keys = backup.execute("PRAGMA foreign_key_check").fetchall()
        distinct = {row["key"] for row in received}
        (WORK / "result.json").write_text(json.dumps({
            "elapsed_seconds": elapsed, "finished_at": now(), "backup_integrity": integrity,
            "backup_foreign_keys": foreign_keys, "backup_counts": counts,
            "queue": bench.queue_state(db), "receipts": len(received),
            "distinct_receipts": len(distinct),
        }, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=86400)
    options = parser.parse_args()
    if options.seconds <= 0:
        parser.error("seconds must be positive")
    run(options.seconds)
