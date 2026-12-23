"""Replay a settled SQLite portfolio with escalating authenticated HTTP concurrency."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import sqlite3
from threading import Barrier, Event
import time

from deployment import ASE, CG, PORT, WORK, Sampler, fetch, server
from deployment_summary import latency
from inventory_blob import decode_inventory

OVERVIEW = "/api/portfolio/overview"
ROUTES = ("/", "/app.js", "/api/targets", OVERVIEW,
          "/api/portfolio/projects", "/api/portfolio/vulnerabilities")


def json_request(path, token, data=None):
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
    try:
        connection.request("GET" if data is None else "POST", path, data,
                           {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        with connection.getresponse() as response:
            assert response.status == 200, (path, response.status, response.read())
            return json.load(response)
    finally:
        connection.close()


def ramp(token, clients, seconds, routes):
    barrier = Barrier(clients + 1)
    stop = Event()

    def read(index):
        results = []
        barrier.wait()
        while not stop.is_set():
            results.append(fetch(routes[index % len(routes)], token))
            index += 1
        return results

    with ThreadPoolExecutor(max_workers=clients) as pool:
        futures = [pool.submit(read, index) for index in range(clients)]
        started = time.monotonic()
        barrier.wait()
        stop.wait(seconds)
        stop.set()
        rows = [row | {"phase": "ramp"} for future in futures for row in future.result()]
    elapsed = time.monotonic() - started
    return {"clients": clients, "elapsed_s": elapsed,
            "requests_per_second": sum(row["status"] == 200 for row in rows) / elapsed,
            "mixed": latency(rows, "ramp"),
            "overview": latency([row for row in rows if row["path"] == OVERVIEW], "ramp"),
            "status_counts": Counter(row["status"] for row in rows), "rows": rows}


def verify_invalidation(path, token):
    with closing(sqlite3.connect(path)) as db:
        raw = decode_inventory(db.execute(
            "SELECT raw FROM inventory_snapshots WHERE target_id = 1 ORDER BY id DESC LIMIT 1"
        ).fetchone()[0])
    overview = OVERVIEW + "?target=1"
    packages_url = "/api/portfolio/technologies?target=1&filter=package&q=ase-capacity-marker"
    marker = {"type": "library", "name": "ase-capacity-marker", "version": "1.0.0",
              "purl": "pkg:npm/ase-capacity-marker@1.0.0"}
    changed = json.loads(raw)
    changed["components"].append(marker)
    before = json_request(overview, token)
    stop = Event()
    with ThreadPoolExecutor(max_workers=4) as pool:
        def read():
            seen = []
            while not stop.is_set():
                seen.append(json_request(overview, token)["counts"]["packages"])
            return seen
        readers = [pool.submit(read) for _ in range(4)]
        try:
            changed_receipt = json_request("/api/targets/1/inventory", token, json.dumps(changed))
            after = json_request(overview, token)
            assert after["counts"]["packages"] == before["counts"]["packages"] + 1
            assert json_request(packages_url, token)["total"] == 1
            restored_receipt = json_request("/api/targets/1/inventory", token, raw)
            restored = json_request(overview, token)
            assert restored["counts"]["packages"] == before["counts"]["packages"]
            assert json_request(packages_url, token)["total"] == 0
        finally:
            stop.set()
    observed = Counter(count for reader in readers for count in reader.result())
    assert set(observed) <= {before["counts"]["packages"], after["counts"]["packages"]}, observed
    return {"before": before["counts"]["packages"], "after": after["counts"]["packages"],
            "restored": restored["counts"]["packages"], "overlapping_reads": observed,
            "changed_receipt": changed_receipt, "restored_receipt": restored_receipt}


def run(seed, levels, seconds, routes):
    path = WORK / "snapshot.db"
    with closing(sqlite3.connect(seed.as_uri() + "?mode=ro", uri=True)) as source, closing(sqlite3.connect(path)) as copy:
        source.backup(copy)
    env = {"PATH": os.environ["PATH"], "HOME": str(WORK), "ASE_API_TOKEN": secrets.token_urlsafe(32)}
    token = env["ASE_API_TOKEN"]
    results = []
    with Sampler(track_disk=False) as sampler, server(
            [ASE, "--database", str(path), "serve", "--port", str(PORT)], env, "api-ramp") as process:
        for _ in range(300):
            if fetch("/api/targets", token)["status"] == 200:
                break
            if process.poll() is not None:
                raise RuntimeError("A.S.E. failed to start")
            time.sleep(0.02)
        else:
            raise RuntimeError("A.S.E. readiness timed out")
        settled = json_request(OVERVIEW, token)
        report = {
            "projects": settled["counts"]["projects"], "packages": settled["counts"]["packages"],
            "limited": settled["limited"], "unassessed": settled["unassessed_projects"],
            "overview_sha256": hashlib.sha256(json.dumps(settled, sort_keys=True).encode()).hexdigest(),
            "ramp": results,
        }
        evidence = WORK / "api-ramp.json"
        for clients in levels:
            sampler.phase = f"clients_{clients}"
            process_io = Path(f"/proc/{process.pid}/io")
            before = process_io.read_text()
            blocks_before = (CG / "io.stat").read_text()
            level = ramp(token, clients, seconds, routes)
            level["server_logical_io"] = {"before": before, "after": process_io.read_text()}
            level["cgroup_block_io"] = {"before": blocks_before, "after": (CG / "io.stat").read_text()}
            results.append(level)
            evidence.write_text(json.dumps(report, indent=2))
        sampler.phase = "invalidation"
        report["invalidation"] = verify_invalidation(path, token)
        evidence.write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=Path)
    parser.add_argument("--levels", nargs="+", type=int, default=[1, 4, 16, 32])
    parser.add_argument("--seconds", type=float, default=10)
    parser.add_argument("--overview-only", action="store_true")
    options = parser.parse_args()
    if options.seconds <= 0 or min(options.levels) <= 0:
        parser.error("levels and duration must be positive")
    routes = (OVERVIEW,) if options.overview_only else ROUTES
    run(options.seed.resolve(strict=True), options.levels, options.seconds, routes)
