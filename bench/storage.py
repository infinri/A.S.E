"""Measure five short rounds of offline assessments with pinned Syft and Grype."""

import argparse
from contextlib import closing
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tomllib

from capacity_fixtures import create_project

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "qualification"))
from data_lifecycle import COUNTS_QUERY, database_counts


UPDATES = (
    {"lodash": ("4.17.20", "4.17.21"), "requests": ("2.31.0", "2.32.4"),
     "guzzlehttp/psr7": ("2.6.1", "2.7.0")},
    {"axios": ("1.6.0", "1.7.9"), "urllib3": ("1.26.18", "2.5.0"),
     "symfony/http-foundation": ("5.4.18", "5.4.24")},
)


def update(project, changes):
    for file in project.iterdir():
        data = file.read_text()
        revised = data
        for name, (old, new) in changes.items():
            if name in data:
                revised = revised.replace(old, new)
        if revised != data:
            file.write_text(revised)


def measure(driver, work):
    size_query = {
        "sqlite": "",
        "postgresql": ", pg_database_size(current_database())",
        "mysql": ", (SELECT SUM(DATA_LENGTH+INDEX_LENGTH) FROM information_schema.TABLES "
                 "WHERE TABLE_SCHEMA=DATABASE())",
    }
    query = (COUNTS_QUERY.rstrip() + size_query["mysql" if driver == "mariadb" else driver]
             + ", (SELECT COALESCE(SUM(LENGTH(raw)),0) FROM inventory_snapshots)")
    if driver == "mysql":
        query = "SET SESSION information_schema_stats_expiry=0; " + query
    rows = database_counts(driver, work, query)
    result = dict(zip(("targets", "snapshots", "observations", "heads", "scans", "evaluations"), rows[:6]))
    result["stored_inventory_bytes"] = rows[-1]
    if driver == "sqlite":
        db = work / "fixture.db"
        result["database_bytes"] = db.stat().st_size
        result["wal_bytes"] = sum(item.stat().st_size for item in work.glob("fixture.db-wal"))
        with closing(sqlite3.connect(db)) as conn:
            result["sqlite_free_bytes"] = (conn.execute("PRAGMA freelist_count").fetchone()[0]
                                           * conn.execute("PRAGMA page_size").fetchone()[0])
    else:
        result["database_bytes"] = rows[6]
    return result


def run(args):
    args.work.mkdir(mode=0o700)
    if args.profile is None:
        config = '[database]\npath = "fixture.db"\n'
    else:
        config = args.profile.read_text()
    driver = tomllib.loads(config)["database"].get("driver", "sqlite")
    for provider, executable in (("syft", args.syft), ("grype", args.grype)):
        with executable.open("rb") as file:
            digest = file_digest(file, "sha256").hexdigest()
        config += (f'\n[providers.{provider}]\nexecutable = {json.dumps(str(executable))}\n'
                   f'sha256 = "{digest}"\n')
    config += f'db_cache = {json.dumps(str(args.cache))}\n'
    profile = args.work / "audit.toml"
    profile.write_text(config)

    def cli(*command):
        return subprocess.check_output([args.ase, "--config", profile, *map(str, command)],
                                       cwd=args.work, timeout=240)

    def read(*command):
        return json.loads(cli(*command))

    cli("init")
    initial = measure(driver, args.work)
    assert initial["targets"] == 0
    (args.work / "projects").mkdir()
    projects = {read("add", project, "--owner", "storage-qualification", "--monitor-local")["id"]: project
                for project in (create_project(args.work / "projects", i) for i in range(1, args.projects + 1))}
    phases = {"empty": initial, "registered": measure(driver, args.work)}
    receipts = {}
    for label, changes in (("first", None), ("unchanged_1", None), ("unchanged_2", None),
                           ("changed_1", UPDATES[0]), ("changed_2", UPDATES[1])):
        if changes:
            for project in projects.values():
                update(project, changes)
        for target in projects:
            cli("schedule", "set", "--target", target, "--every-seconds", 3600,
                "--scan-grype", "--refresh-inventory")
        attempts = read("run-due", "--max-jobs", len(projects), "--trusted-local-providers")["attempts"]
        assert {a["target"] for a in attempts} == projects.keys(), attempts
        assert all(a["status"] == "succeeded" and a["grype_evaluation_id"] for a in attempts), attempts
        if label.startswith("unchanged"):
            identities = lambda rows: [(r["target"], r["grype_scan_id"], r["grype_evaluation_id"]) for r in rows]
            assert identities(attempts) == identities(receipts["first"]), attempts
        receipts[label] = attempts
        phases[label] = measure(driver, args.work)
        if label.startswith("unchanged"):
            for field in ("snapshots", "observations", "scans", "evaluations", "stored_inventory_bytes"):
                assert phases[label][field] == phases["first"][field], (label, field)
        if label.startswith("changed"):
            assert phases[label]["scans"] == sum(len(projects) for stage in receipts
                                                 if not stage.startswith("unchanged")), phases[label]

    final = {}
    for target in projects:
        inventory = read("inventory", "--target", target)
        findings = read("findings", "--target", target, "--provider", "grype")
        assert findings["current_inventory"] and findings["current_provenance"], target
        final[target] = {"inventory_sha256": sha256(cli("inventory", "--target", target, "--raw")).hexdigest(),
                         "purls": sorted(item["purl"] for item in inventory["components"] if item.get("purl")),
                         "report": findings["report"]}

    print(json.dumps({"driver": driver, "phases": phases, "attempts": receipts, "final": final}, indent=2))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("ase", "work", "syft", "grype", "cache"):
        parser.add_argument(argument, type=lambda value: Path(value).resolve())
    parser.add_argument("--profile", type=Path, help="empty disposable TLS database profile")
    parser.add_argument("--projects", type=int, choices=range(1, 17), default=5)
    run(parser.parse_args())
