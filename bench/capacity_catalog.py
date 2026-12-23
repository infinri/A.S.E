"""Reinstall the same pinned Grype database during real offline assessments."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time

from capacity_fixtures import create_project
from capacity_summary import evidence
from deployment import PROVIDERS, Sampler, WORK, execute, io_boundary, trial


CACHE = Path("/cache")
SEED = Path("/seed.db")


def scanner_pids():
    scanners = {}
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            arguments = (process / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        executable = Path(os.fsdecode(arguments[0]))
        if len(arguments) < 2:
            continue
        if executable.name == "grype" and arguments[1].startswith(b"sbom:"):
            scanners[process.name] = "grype"
        if executable.name == "syft" and arguments[1] == b"scan":
            scanners[process.name] = "syft"
    return scanners


def reinstall(grype, env, stopped, started):
    while not stopped.is_set():
        trigger = {pid: name for pid, name in scanner_pids().items() if name == "grype"}
        if trigger:
            break
        stopped.wait(0.05)
    else:
        return {"error": "no real Grype scan observed to trigger import"}
    result = {"trigger_grype_pids": list(trigger), "io_before": io_boundary()}
    overlap = {}
    with (WORK / "catalog-import.log").open("w") as log:
        result["started"] = time.monotonic() - started
        with subprocess.Popen([grype, "db", "import", SEED], cwd=WORK, env=env,
                              stdout=log, stderr=subprocess.STDOUT) as process:
            result["pid"] = process.pid
            while process.poll() is None:
                scanners = scanner_pids()
                if process.poll() is None:
                    overlap.update(scanners)
                if time.monotonic() - started > result["started"] + 600:
                    process.kill()
                    result["error"] = "catalog import exceeded 600 seconds"
                    break
                time.sleep(0.05)
            result["exit"] = process.wait()
    result.update(finished=time.monotonic() - started, observed_scanners=overlap, io_after=io_boundary())
    return result


def diagnose(projects, workers):
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("catalog diagnostic requires a network namespace with only loopback")
    if (WORK / "ase.db").exists() or not CACHE.samefile(WORK / "cache"):
        raise RuntimeError("catalog diagnostic requires a fresh workspace and a private writable cache")
    if SEED.samefile(CACHE / "6/vulnerability.db"):
        raise RuntimeError("the pinned input and writable database must be different files")
    grype, = PROVIDERS.glob("grype-*")
    temporary = WORK / "catalog-tmp"
    temporary.mkdir()
    env = dict(HOME=str(temporary), TMPDIR=str(temporary), GRYPE_DB_CACHE_DIR=str(CACHE),
               GRYPE_DB_AUTO_UPDATE="false", GRYPE_DB_VALIDATE_BY_HASH_ON_START="true",
               GRYPE_CHECK_FOR_APP_UPDATE="false")
    status = [grype, "db", "status", "-o", "json"]
    metadata = CACHE / "6/import.json"
    result = {"before": json.loads(execute(status, env=env)), "projects": projects, "workers": workers,
              "before_digest": json.loads(metadata.read_text())["digest"]}
    stopped = threading.Event()
    with Sampler(track_disk=True) as sampler, ThreadPoolExecutor(max_workers=1) as pool:
        update = pool.submit(reinstall, grype, env, stopped, sampler.started)
        try:
            trial("sqlite", projects, sampler, 2, workers, None, None, False, False,
                  fixture_factory=create_project)
        except Exception as error:
            result["assessment_error"] = str(error)
        finally:
            stopped.set()
        result["import"] = update.result()
    try:
        result["after"] = json.loads(execute(status, env=env))
        result["after_digest"] = json.loads(metadata.read_text())["digest"]
        result["evidence"] = evidence(WORK / "ase.db")
        if "assessment_error" not in result:
            summary = json.loads((WORK / "trial.json").read_text())
            result["saved_rows"] = dict(snapshots=summary["counts"][0], scans=summary["scans"],
                                        evaluations=summary["evaluations"])
    except Exception as error:
        result["postcheck_error"] = str(error)
    (WORK / "catalog-overlap.json").write_text(json.dumps(result, indent=2))
    refresh = result["import"]
    if refresh.get("exit") != 0 or "grype" not in refresh.get("observed_scanners", {}).values():
        raise RuntimeError("successful catalog import overlapping Grype was not observed")
    if "assessment_error" in result or "postcheck_error" in result:
        raise RuntimeError("catalog overlap left assessment or postcheck errors")
    if (any(result["before"][key] != result["after"][key] for key in ("built", "schemaVersion"))
            or not result["after"]["valid"]):
        raise RuntimeError("reinstalled catalog failed validity, build or schema verification")
    if len(result["evidence"]) != projects or set(result["saved_rows"].values()) != {projects}:
        raise RuntimeError("saved snapshots, scans or evaluations differ from the expected project count")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("projects", type=int)
    parser.add_argument("workers", type=int)
    options = parser.parse_args()
    if not 1 <= options.workers <= options.projects:
        parser.error("expected 1 <= workers <= projects")
    diagnose(options.projects, options.workers)
