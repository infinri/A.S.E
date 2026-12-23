"""Summarize serial capacity trials and compare complete finding identities across tiers."""
import argparse
import csv
import hashlib
import json
from math import ceil
from pathlib import Path
import re
import sqlite3

from deployment_summary import latency, phase, read

LABEL = re.compile(r"c(\d+)-p(\d+)-w(\d+)\Z")


def rank(values):
    values = sorted(values)
    return {f"p{p}": values[ceil(len(values) * p / 100) - 1]
            for p in (50, 95, 99)} if values else {}


def block_counts(text):
    values = dict.fromkeys(("rbytes", "wbytes", "rios", "wios"), 0)
    for line in text.splitlines():
        for key, value in (part.split("=") for part in line.split()[1:]):
            if key in values:
                values[key] += int(value)
    return values


def io_delta(before, after):
    block_start, block_end = (block_counts(x["block"]) for x in (before, after))
    logical_start, logical_end = (
        {key: int(value) for key, value in (line.split(":") for line in x["reaped_logical"].splitlines())}
        for x in (before, after))
    return {k: block_end[k] - block_start[k] for k in block_start} | {
        f"reaped_{k}": logical_end[k] - logical_start[k] for k in ("rchar", "wchar")}


def evidence(db):
    rows = {}
    with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as connection:
        for target, raw, report, count in connection.execute("""
            SELECT i.target_id, i.raw, s.report, i.component_count
            FROM provider_scans s JOIN inventory_snapshots i ON i.id = s.snapshot_id
            ORDER BY i.target_id
        """):
            inventory = json.loads(raw)
            inventory.pop("serialNumber", None)
            inventory.get("metadata", {}).pop("timestamp", None)
            findings = json.loads(report)["provider_report"]["findings"]
            canonical = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":"))
            rows[target] = {
                "components": count,
                "inventory_sha256": hashlib.sha256(canonical(inventory).encode()).hexdigest(),
                "findings": len(findings),
                "findings_sha256": hashlib.sha256(canonical(sorted(map(canonical, findings))).encode()).hexdigest(),
                "states": connection.execute("""
                    SELECT purl, advisory_id, state FROM advisory_occurrences
                    WHERE target_id = ? ORDER BY purl, advisory_id
                """, (target,)).fetchall(),
            }
    return rows


def summarize(work, compare):
    cpu, projects, workers = map(int, LABEL.fullmatch(work.name).groups())
    summary = {"vcpu": cpu, "ram_gib": cpu * 2, "projects": projects, "workers": workers}
    if not (work / "trial.json").is_file():
        return summary | {"status": "incomplete", "log_tail": (work / "run.log").read_text()[-2000:]}
    trial = read(work / "trial.json")
    cgroup = read(work / "cgroup-final.json")
    limits = cgroup["limits"]
    quota, period = map(int, limits["cpu.max"].split())
    assert quota == cpu * period
    assert int(limits["memory.max"]) == cpu * 2 * 1024**3 and limits["memory.swap.max"] == "0"
    with (work / "resources.csv").open() as file:
        resources = list(csv.DictReader(file))
    requests = read(work / "http.json")
    active = latency(requests, "active")
    overview = latency([row for row in requests if row["path"] == "/api/portfolio/overview"], "active")
    queue = read(work / "queue.json")
    consistency = read(work / "consistency.json")
    assessment = next(point["second"] for point in queue if point["succeeded"] == projects)
    elapsed = trial["worker_assessment_seconds"]
    boundaries = read(work / "active-io.json")
    settled = read(work / "settled-overview.json")
    findings = read(work / "findings-checked.json")
    assert settled["counts"]["projects"] == settled["counts"]["active_projects"] == projects
    assert len({row["target"] for row in findings}) == projects
    checked_findings = sum(row["findings"] for row in findings)
    if not settled["limited"]:
        assert settled["counts"]["provider_matches"] == checked_findings
        assert settled["unassessed_projects"] == 0
    if compare is not None:
        database = (work / "ase.db").resolve()
        rows = evidence(database)
        with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
            delivery_seconds = [row[0] for row in db.execute(
                "SELECT finished_at - queued_at FROM notification_deliveries WHERE state = 'delivered'")]
        assert len(rows) == len(delivery_seconds) == projects
        summary["notification_seconds"] = rank(delivery_seconds)
        mismatches = []
        for target, entry in rows.items():
            if compare.setdefault(target, entry) != entry:
                mismatches.append(target)
        summary["cross_trial_mismatches"] = mismatches
        summary["native_report_findings"] = sum(row["findings"] for row in rows.values())
    return summary | {
        "status": "complete", "limits": limits, "memory_events": cgroup["memory_events"],
        "cpu_total_and_throttling": cgroup["cpu"],
        "components": trial["counts"][1], "database_bytes": trial["ase_db_bytes"],
        "eligible_queue_peak": max(row["due"] for row in queue),
        "leased_peak": max(row["leased"] for row in queue),
        "queued_notifications_peak": max(sum(row["deliveries"].get(k, 0)
                                             for k in ("pending", "retry_wait", "leased")) for row in queue),
        "assessment_seconds": round(assessment, 3), "drain_seconds": round(elapsed, 3),
        "assessment_jobs_per_minute": round(60 * projects / assessment, 2),
        "job_seconds": rank([finished - started for _, started, finished, _ in consistency["schedules"]]),
        "delivered": consistency["accepted_count"], "sqlite_journal_mode": consistency["journal_mode"],
        "idle": phase(resources, "idle"), "active": phase(resources, "active"),
        "physical_active_and_reaped_logical": io_delta(boundaries["active_start"], boundaries["workers_reaped"]),
        "physical_full_trial": block_counts(cgroup["io"]),
        "mixed_http": active | {"req_per_second": round(active["requests"] / trial["active_probe_seconds"], 2)},
        "overview_http": overview,
        "overview_limited": settled["limited"], "overview_matches": settled["counts"]["provider_matches"],
        "overview_unassessed": settled["unassessed_projects"], "all_target_triage_matches": checked_findings,
        "settled_overview_http": latency([r for r in requests if r["path"] == "/api/portfolio/overview"],
                                         "post_scan_http"),
        "simultaneous_schedule_http": latency([dict(r, phase="schedule")
                                               for r in read(work / "schedule-requests.json")], "schedule"),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--compare-evidence", action="store_true")
    args = parser.parse_args()
    paths = [p for p in args.directory.iterdir() if LABEL.fullmatch(p.name)]
    paths.sort(key=lambda p: (int(LABEL.fullmatch(p.name)[2]), p.name))
    expected = {} if args.compare_evidence else None
    print(json.dumps([summarize(p, expected) for p in paths], indent=2))
