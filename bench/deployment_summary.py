"""Summarize isolated deployment trials without reading database contents."""

import argparse
from collections import Counter
import csv
import json
import math
from pathlib import Path
import sqlite3
from statistics import median

from inventory_blob import decode_inventory


MIB = 1024**2


def read(path):
    return json.loads(path.read_text())


def phase(rows, name):
    selected = [row for row in rows if row["phase"] == name]
    if not selected:
        return {}
    count = len(selected)
    total_seconds = float(selected[-1]["seconds"]) - float(selected[0]["seconds"])
    total_cpu = int(selected[-1]["cpu_us"]) - int(selected[0]["cpu_us"])
    one_second = []
    end = 0
    for i, starting in enumerate(selected):
        end = max(i + 1, end)
        while end < count and float(selected[end]["seconds"]) - float(starting["seconds"]) < 1:
            end += 1
        if end < count:
            duration = float(selected[end]["seconds"]) - float(starting["seconds"])
            one_second.append((int(selected[end]["cpu_us"]) - int(starting["cpu_us"])) / duration / 10000)
    peak_sample = max(selected, key=lambda row: int(row["current"]))
    memory = {key + "_mib": round(int(peak_sample[key]) / MIB, 1)
              for key in ("current", "anon", "kernel", "file", "inactive_file")}
    if "shmem" in peak_sample:
        memory["shmem_mib"] = round(int(peak_sample["shmem"]) / MIB, 1)
        memory["file_excluding_shmem_mib"] = round((int(peak_sample["file"]) - int(peak_sample["shmem"])) / MIB, 1)
    return {
        "average_vcpu_percent": round(total_cpu / total_seconds / 10000, 2) if total_seconds else None,
        "cpu_seconds_sampled": round(total_cpu / 1000000, 3),
        "peak_one_second_vcpu_percent": round(max(one_second), 1) if one_second else None,
        "median_cgroup_mib": round(median(int(row["current"]) for row in selected) / MIB, 1),
        "peak_cgroup_mib": round(max(int(row["current"]) for row in selected) / MIB, 1),
        "at_sampled_cgroup_peak": memory,
        "median_anon_kernel_mib": round(median(int(row["anon"]) + int(row["kernel"]) for row in selected) / MIB, 1),
        "peak_anon_kernel_mib": round(max(int(row["anon"]) + int(row["kernel"]) for row in selected) / MIB, 1),
        "peak_excluding_inactive_file_mib": round(max(int(row["current"]) - int(row["inactive_file"])
                                                     for row in selected) / MIB, 1),
        "peak_ase_rss_mib": round(max(int(row["ase"]) for row in selected) / MIB, 1),
        "peak_ase_anon_rss_mib": round(max(int(row["ase_anon"]) for row in selected) / MIB, 1)
        if "ase_anon" in peak_sample else None,
        "peak_syft_rss_mib": round(max(int(row["syft"]) for row in selected) / MIB, 1),
        "peak_grype_rss_mib": round(max(int(row["grype"]) for row in selected) / MIB, 1),
        "peak_mariadb_rss_mib": round(max(int(row["mariadbd"]) for row in selected) / MIB, 1),
        "peak_mysql_rss_mib": round(max(int(row.get("mysqld", 0)) for row in selected) / MIB, 1),
        "peak_postgres_rss_mib": round(max(int(row.get("postgres", 0)) for row in selected) / MIB, 1),
        "peak_disk_mib": round(max(int(row.get("work_disk_bytes", 0)) for row in selected) / MIB, 1),
    }


def latency(records, phase_name):
    records = [row for row in records if row["phase"] == phase_name]
    values = sorted(row["ms"] for row in records if row["status"] == 200)
    return {
        "requests": len(records),
        "errors": len(records) - len(values),
        **{f"p{percent}_ms": round(values[math.ceil(len(values) * percent / 100) - 1], 2)
           if values else None for percent in (50, 95, 99)},
        "max_ms": round(max(values), 1) if values else None,
    }


def summarize(trial):
    with (trial / "resources.csv").open() as file:
        rows = list(csv.DictReader(file))
    summary = {"cgroup": read(trial / "cgroup-final.json")}
    catalog = trial / "catalog.json"
    if catalog.exists():
        summary["catalog"] = read(catalog)
        for name in ("download_install", "up_to_date_refresh"):
            summary[name] = phase(rows, name)
        return summary
    report = trial / "trial.json"
    if report.exists():
        summary["trial"] = read(report)
        summary["findings"] = read(trial / "findings-checked.json")
        summary["cache_residency"] = (trial / "cache-residency.txt").read_text().strip()
    for name in ("idle", "active", "recovery", "active_unchanged"):
        summary[name] = phase(rows, name)
    http = read(trial / "http.json")
    summary["http"] = {name: latency(http, name) for name in ("idle_http", "active", "post_scan_http", "active_unchanged")}
    endpoints = sorted({row["path"] for row in http})
    summary["active_endpoints"] = {endpoint: latency([row for row in http if row["path"] == endpoint], "active")
                                   for endpoint in endpoints}
    subprocesses = read(trial / "provider-processes.json")
    summary["observed_provider_seconds"] = {
        provider: [round(last - start, 2) for name, label, start, last, rss in subprocesses
                   if name == provider and label == "active"]
        for provider in ("syft", "grype")
    }
    for engine in ("mariadb", "mysql", "postgresql"):
        server_sizes = trial / f"{engine}-sizes.txt"
        if server_sizes.exists():
            size = "database_bytes" if engine == "postgresql" else "estimated_table_bytes"
            summary[engine] = dict(zip(("scans", "evaluations", size), map(int, server_sizes.read_text().split())))
    browser = trial / "browser.json"
    if browser.exists():
        samples = read(browser)
        summary["browser"] = {route: latency(samples, route)
                              for route in ("initial_overview", "overview", "projects", "vulnerabilities")}
    return summary


def single_checkout_evidence(trial):
    uri = (trial / "ase.db").resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as database:
        inventory, = database.execute("SELECT raw FROM inventory_snapshots").fetchone()
        scan, = database.execute("SELECT report FROM provider_scans WHERE provider='grype'").fetchone()
    package_fields = ("type", "group", "name", "version", "purl", "scope")
    components = Counter(tuple(row.get(field) for field in package_fields)
                         for row in json.loads(decode_inventory(inventory))["components"])
    findings = Counter(json.dumps(finding, sort_keys=True)
                       for finding in json.loads(scan)["provider_report"]["findings"])
    return components, findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trials", nargs="+", type=Path)
    parser.add_argument("--compare-checkouts", action="store_true",
                        help="compare one checkout's inventory identities and saved Grype evidence")
    args = parser.parse_args()
    if args.compare_checkouts:
        if len(args.trials) < 2:
            parser.error("--compare-checkouts requires a baseline and at least one comparison")
        baseline = single_checkout_evidence(args.trials[0])
        for trial in args.trials[1:]:
            current = single_checkout_evidence(trial)
            if current != baseline:
                raise SystemExit(f"{trial.name}: inventory identities or complete Grype findings differ")
            print(json.dumps({"trial": trial.name, "components": baseline[0].total(),
                              "findings": baseline[1].total(), "same_evidence": True}))
    else:
        print(json.dumps({trial.name: summarize(trial) for trial in args.trials}, indent=2))
