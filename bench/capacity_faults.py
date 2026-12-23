"""Measure queue continuation and recovery in the capacity runner's Docker mounts.

Use --network none and a fresh /work, replacing the runner's Python arguments
with /bench/capacity_faults.py. Pass --expect delayed for the original worker
or --expect immediate for a candidate expected to continue the full batch.

For a staging disk fault, set --tmpfs /tmp:mode=1777,exec,size=16m and pass
--fault scratch. Run again with the same /work, ordinary tmpfs, and
--fault scratch-recover. Both write evidence to the mounted /work.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time

from capacity_fixtures import create_project


WORK = Path("/work")
PROFILE = WORK / "fault.toml"
DATABASE = WORK / "fault.db"
ENV = dict(os.environ, HOME=str(WORK), TMPDIR="/tmp")
COMMAND = ["/runtime/ase", "--config", str(PROFILE)]


def cli(*args, status=0):
    result = subprocess.run([*COMMAND, *args], cwd=WORK, env=ENV, capture_output=True,
                            text=True, timeout=180)
    assert result.returncode == status, (args, result.stdout, result.stderr)
    return json.loads(result.stdout)


def setup():
    projects = [create_project(WORK / "projects", number) for number in range(1, 6)]
    with PROFILE.open("x") as config:
        config.write('[database]\npath = "fault.db"\n[worker]\ntrusted_local_providers = true\n')
        for name in ("syft", "grype"):
            binary, = Path("/providers").glob(f"{name}-*")
            with binary.open("rb") as executable:
                digest = hashlib.file_digest(executable, "sha256").hexdigest()
            config.write(f'[providers.{name}]\nexecutable = "{binary}"\nsha256 = "{digest}"\n')
            if name == "grype":
                config.write('db_cache = "/cache"\n')
    targets = [cli("add", str(project), "--monitor-local", "--owner", "benchmark")["id"]
               for project in projects]
    return projects, targets


def reports(path):
    decoder = json.JSONDecoder()
    pending = path.read_text().lstrip()
    while pending:
        try:
            report, end = decoder.raw_decode(pending)
        except json.JSONDecodeError:
            return
        yield report["attempts"]
        pending = pending[end:].lstrip()


def worker_batches(poll):
    stdout = WORK / "worker-reports.json"
    with stdout.open("w") as output, (WORK / "worker.stderr").open("w") as errors:
        worker = subprocess.Popen([*COMMAND, "start", "--poll-seconds", str(poll)], cwd=WORK,
                                  env=ENV, stdout=output, stderr=errors)
        deadline = time.monotonic() + 180
        try:
            while time.monotonic() < deadline and worker.poll() is None:
                batches = list(reports(stdout))
                if len(batches) >= 2:
                    return batches[:2]
                time.sleep(0.1)
            raise RuntimeError(f"Worker exited or timed out. Inspect {stdout} and worker.stderr")
        finally:
            if worker.poll() is None:
                worker.terminate()
                try:
                    worker.wait(5)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait()


def schedules():
    with sqlite3.connect(DATABASE) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute("SELECT * FROM evaluation_schedules ORDER BY target_id")]


def counts(expected):
    with sqlite3.connect(DATABASE) as db:
        result = {table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in (
            "inventory_snapshots", "inventory_observations", "inventory_heads",
            "provider_scans", "advisory_evaluations",
        )}
        assert set(result.values()) == {expected}, result
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    return result


def verify_retry(row):
    assert row["consecutive_failures"] == 1 and row["last_succeeded_at"] is None, row
    assert row["next_due_at"] - row["last_finished_at"] == 60, row


def recover(targets):
    for target in targets:
        cli("schedule", "set", "--target", str(target), "--every-seconds", "3600",
            "--refresh-inventory", "--scan-grype")
    recovered = cli("run-due", "--trusted-local-providers", "--max-jobs", "5")["attempts"]
    assert [row["target"] for row in recovered] == targets, recovered
    assert all(row["status"] == "succeeded" and row["grype_evaluation_id"] for row in recovered), recovered
    final = schedules()
    assert all(row["last_succeeded_at"] and not row["consecutive_failures"]
               and row["lease_expires_at"] is None for row in final), final
    return {"recovery_attempts": recovered, "persisted_counts": counts(len(final)), "schedules": final}


def write_evidence(filename, evidence):
    (WORK / filename).write_text(json.dumps(evidence, indent=2) + "\n")


def missing_source(expect):
    projects, targets = setup()
    missing = projects[0].with_suffix(".offline")
    projects[0].rename(missing)
    poll = 15
    try:
        first, second = worker_batches(poll)
    finally:
        missing.rename(projects[0])
    assert [row["target"] for row in first + second] == targets, (first, second)
    assert len(first) == 4 and len(second) == 1, (first, second)
    failure, *completed = first + second
    assert failure["status"] == "retry_scheduled" and "resolving registered local source" in failure["error"], failure
    assert all(row["status"] == "succeeded" and row["grype_evaluation_id"] for row in completed), completed
    after = schedules()
    verify_retry(after[0])
    assert all(row["lease_expires_at"] is None for row in after), after
    gap = after[-1]["last_started_at"] - after[3]["last_finished_at"]
    if gap >= poll - 1:
        observation = "delayed"
    elif 0 <= gap <= 2:
        observation = "immediate"
    else:
        observation = "inconclusive"
    evidence = {"poll_seconds": poll, "fifth_claim_gap_seconds": gap, "observation": observation,
                "first_batch": first, "second_batch": second, "schedules_after_fault": after,
                "counts_after_fault": counts(len(completed)), **recover(targets[:1])}
    write_evidence("fault-results.json", evidence)
    print(f"Fifth job began {gap}s after the first batch ({observation}). All {len(targets)} jobs recovered.")
    if expect:
        assert observation == expect, (expect, observation, gap)


def scratch():
    filesystem = os.statvfs("/tmp")
    total = filesystem.f_blocks * filesystem.f_frsize
    assert 0 < total <= 16 * 1024 * 1024, "Mount /tmp as a bounded 16 MiB tmpfs"
    _, targets = setup()
    attempts = cli("run-due", "--trusted-local-providers", "--max-jobs", "5", status=1)["attempts"]
    assert [row["target"] for row in attempts] == targets, attempts
    assert all(row["status"] == "retry_scheduled" and "No space left on device" in row["error"]
               for row in attempts), attempts
    after = schedules()
    for row in after:
        verify_retry(row)
    assert all(row["lease_expires_at"] is None for row in after), after
    write_evidence("scratch-results.json", {"scratch_capacity_bytes": total, "attempts": attempts,
                                            "persisted_counts": counts(0), "schedules": after})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fault", choices=("missing-source", "scratch", "scratch-recover"),
                        default="missing-source")
    parser.add_argument("--expect", choices=("delayed", "immediate"))
    args = parser.parse_args()
    if args.fault == "scratch":
        scratch()
    elif args.fault == "scratch-recover":
        evidence = json.loads((WORK / "scratch-results.json").read_text())
        write_evidence("scratch-recovery.json", recover([row["target"] for row in evidence["attempts"]]))
    else:
        missing_source(args.expect)
