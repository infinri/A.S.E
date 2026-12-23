"""Interrupt a real Grype catalog import at an observed partial staging write."""
from hashlib import file_digest
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import time

from recovery_worker import WORK, PROFILE, setup, execute, evidence, schedule, wait_for

CACHE = WORK / "cache"
ACTIVE = CACHE / "6/vulnerability.db"
SEED = Path("/seed/6/vulnerability.db")
STAGING = WORK / "import-tmp"
EVIDENCE = WORK / "catalog-results.json"
EXPECTED = "7165567103ffe96eab7f8655eebcc7d5824131ac3e6edeee8c837ab25252ce38"


def hashfile(path):
    with path.open("rb") as file:
        return file_digest(file, "sha256").hexdigest()


def output(command, env):
    return subprocess.run(command, env=env, cwd=WORK, check=True, capture_output=True, timeout=210).stdout


def progress(existing):
    for stage in (STAGING, CACHE):
        for path in stage.rglob("*"):
            try:
                if (path not in existing and path.is_file() and path != ACTIVE
                        and 8 * 1024**2 < path.stat().st_size < SEED.stat().st_size):
                    return path
            except FileNotFoundError:
                continue
    return None


assert {interface for _, interface in socket.if_nameindex()} == {"lo"}
assert hashfile(SEED) == EXPECTED
STAGING.mkdir()
(CACHE / "6").mkdir(parents=True, exist_ok=True)
shutil.copy2(SEED, ACTIVE)
shutil.copy2(SEED.with_name("import.json"), ACTIVE.with_name("import.json"))
target, baseline = setup(str(CACHE))
grype, = Path("/providers").glob("grype-*")
env = dict(HOME=str(WORK), TMPDIR=str(STAGING), GRYPE_DB_CACHE_DIR=str(CACHE),
           GRYPE_DB_AUTO_UPDATE="false", GRYPE_DB_VALIDATE_BY_HASH_ON_START="true",
           GRYPE_CHECK_FOR_APP_UPDATE="false")
status = [grype, "db", "status", "-o", "json"]
import_command = [grype, "db", "import", SEED]
before = json.loads(output(status, env))
existing = set(CACHE.rglob("*"))
started = time.monotonic()
with (WORK / "import.log").open("w") as log:
    child = subprocess.Popen(import_command, cwd=WORK, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        partial = wait_for(lambda: progress(existing), 45)
        os.kill(child.pid, signal.SIGSTOP)
        size = partial.stat().st_size
        assert 0 < size < SEED.stat().st_size, size
    finally:
        child.kill()
        assert child.wait(5) == -signal.SIGKILL
interrupted = time.monotonic()
assert hashfile(ACTIVE) == EXPECTED
after_kill = json.loads(output(status, env))
assert before == after_kill and after_kill["valid"]
assert evidence() == baseline
attempt, = execute("run-due", "--trusted-local-providers")["attempts"]
assert attempt["status"] == "succeeded" and attempt["grype_evaluation_id"]
while_old = evidence()
assert while_old["states"] == baseline["states"]
recover_at = time.monotonic()
output(import_command, env)
refreshed_at = time.monotonic()
after_retry = json.loads(output(status, env))
assert after_retry["valid"] and after_retry["built"] == before["built"]
retry_digest = hashfile(ACTIVE)
assert evidence() == while_old and schedule(target)["lease_expires_at"] is None
EVIDENCE.write_text(json.dumps(dict(before=before, after_kill=after_kill, after_retry=after_retry,
                                    partial_file=str(partial), partial_size_bytes=size,
                                    seed_sha256=EXPECTED, active_sha256_after_retry=retry_digest,
                                    partial_left_bytes=partial.stat().st_size if partial.exists() else 0,
                                    assessment_receipt=attempt,
                                    seconds_before_interrupt=interrupted-started,
                                    seconds_to_assessment=recover_at-interrupted,
                                    seconds_for_refresh_retry=refreshed_at-recover_at), indent=2) + "\n")
