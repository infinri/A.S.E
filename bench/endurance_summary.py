"""Summarize partial or complete streamed evidence from endurance.py."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sqlite3

from capacity_summary import block_counts, rank


def rows(path):
    with path.open() as file:
        for line in file:
            if line.endswith("\n"):
                yield json.loads(line)


def trend(values):
    return dict(start=values[0], end=values[-1], peak=max(values),
                delta=values[-1] - values[0])


def worker_reports(path):
    decoder = json.JSONDecoder()
    log = path.read_text()
    offset = 0
    while (start := log.find("{", offset)) != -1:
        try:
            report, offset = decoder.raw_decode(log, start)
        except json.JSONDecodeError:
            break
        yield report


def summarize(work):
    events = list(rows(work / "events.jsonl"))
    samples = list(rows(work / "samples.jsonl"))
    first, last = samples[0], samples[-1]
    elapsed = last["second"] - first["second"]
    requests, statuses = defaultdict(list), defaultdict(Counter)
    killed = next((row["second"] for row in events if row["event"] == "api-killed"), None)
    relaunched = next((row["second"] for row in events if row["event"] == "api-relaunched"), None)
    first_recovered = None
    outage_statuses = Counter()
    for path in sorted(work.glob("http-*.jsonl")):
        for row in rows(path):
            route = row["path"]
            statuses[route][row["status"]] += 1
            if row["status"] == 200:
                requests[route].append(row["ms"])
                if (relaunched is not None and row["second"] >= relaunched
                        and route == "/api/portfolio/overview"):
                    first_recovered = min(first_recovered or row["second"], row["second"])
            if killed is not None and row["second"] >= killed and (
                    relaunched is None or row["second"] < relaunched):
                outage_statuses[row["status"]] += 1
    scheduled = defaultdict(Counter)
    failures = []
    for batch in worker_reports(work / "worker.log"):
        for attempt in batch.get("attempts", []):
            if "target" in attempt:
                scheduled[attempt["target"]][attempt["status"]] += 1
                if attempt["status"] != "succeeded":
                    failures.append(attempt)
    receipts = Counter(row["key"] for row in rows(work / "receipts.jsonl"))
    result = work / "result.json"
    finished = json.loads(result.read_text()) if result.exists() else None
    database = work / ("backup.db" if finished else "ase.db")
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
        delivered = {row[0] for row in db.execute("""
            SELECT idempotency_key FROM notification_deliveries WHERE state = 'delivered'
        """)}
        occurrences = dict(db.execute("SELECT state, count(*) FROM advisory_occurrences GROUP BY state"))
    initial_drain = next((row for row in samples if row["queue"]["succeeded"] == 10
                          and row["queue"]["deliveries"].get("delivered") == 10), None)
    start_io, end_io = (block_counts(row["block_io"]) for row in (first, last))
    return {
        "initial_drain_seconds": initial_drain["second"] if initial_drain else None,
        "api_outage_statuses": outage_statuses,
        "api_kill_to_overview_200_seconds": first_recovered - killed if first_recovered else None,
        "api_relaunch_to_overview_200_seconds": first_recovered - relaunched if first_recovered else None,
        "elapsed_seconds": last["second"],
        "full_24_hours_elapsed": bool(finished and finished["elapsed_seconds"] >= 86400),
        "samples": len(samples),
        "max_sample_gap_seconds": max((b["second"] - a["second"]
                                      for a, b in zip(samples, samples[1:])), default=0),
        "events": events,
        "memory_bytes": trend([row["memory_current"] for row in samples]),
        "anonymous_and_kernel_bytes": trend([row["memory"]["anon"] + row["memory"]["kernel"]
                                             for row in samples]),
        "memory_events": last["memory_events"],
        "busy_cpu": ((last["cpu"]["usage_usec"] - first["cpu"]["usage_usec"])
                     / (elapsed * 1_000_000)) if elapsed else None,
        "cpu_throttled_delta_us": last["cpu"]["throttled_usec"] - first["cpu"]["throttled_usec"],
        "block_io_delta": {key: end_io[key] - start_io[key] for key in end_io},
        "workspace_bytes": trend([row["work_bytes"] for row in samples]),
        "database_bytes": trend([row["database_bytes"] for row in samples]),
        "peak_active_api_connections": max(sum(row["tcp_states"].get(state, 0)
                                               for state in ("01", "02", "03", "04", "05", "08", "09", "0B"))
                                           for row in samples),
        "queue_peaks": {key: max(row["queue"][key] for row in samples) for key in ("due", "leased")},
        "peak_delivery_backlog": max(sum(row["queue"]["deliveries"].get(state, 0)
                                         for state in ("pending", "retry_wait", "leased")) for row in samples),
        "final_queue": last["queue"],
        "http": {route: {"ms": rank(requests[route]), "statuses": counts}
                 for route, counts in statuses.items()},
        "assessments_by_target": scheduled,
        "assessment_failures": failures,
        "accepted_receipts": sum(receipts.values()),
        "duplicate_keys": sum(count - 1 for count in receipts.values()),
        "accepted_without_delivered_row": len(receipts.keys() - delivered),
        "delivered_without_accepted_receipt": len(delivered - receipts.keys()),
        "occurrences": occurrences,
        "final": finished,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    options = parser.parse_args()
    print(json.dumps(summarize(options.work.resolve()), indent=2))
