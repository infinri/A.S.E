"""Qualify permanent project purge using SQLite or a fresh disposable TLS profile."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time
import tomllib
from urllib.parse import urlsplit

from data_lifecycle import database_counts


PROJECT_EVIDENCE = (
    "provider_scans", "advisory_evaluations", "advisory_occurrences",
    "advisory_occurrence_history", "advisory_exceptions", "evaluation_schedules",
    "advisory_remediations", "notification_deliveries", "notification_watermarks",
    "notification_finding_watermarks", "package_behavior_deliveries", "java_reachability",
)


def qualify(binary, work, destination):
    def cli(profile, *args, succeeds=True):
        result = subprocess.run([binary, "--config", profile, *map(str, args)], cwd=work,
                                text=True, capture_output=True, timeout=30)
        assert (result.returncode == 0) == succeeds, (args, result.stderr)
        if not succeeds:
            return result.stderr
        if result.stdout:
            return json.loads(result.stdout)

    source = work / "fixture.toml"
    source.write_text('[database]\npath = "fixture.db"\n')
    driver = "sqlite"
    if destination:
        settings = tomllib.loads(destination.read_text())["database"]
        driver = settings["driver"]
        prefix = {"postgresql": "POSTGRES", "mysql": "MYSQL", "mariadb": "MARIADB"}[driver]
        section = "postgresql" if driver == "postgresql" else "mysql"
        url = os.environ[f"ASE_TEST_{prefix}_URL"]
        assert os.environ[settings[section]["url_env"]] == url
        assert urlsplit(url).hostname in ("127.0.0.1", "localhost"), "Use a disposable loopback database"

    cli(source, "init")
    keep = cli(source, "add", "lodash", "--version", "4.17.21")
    project = cli(source, "add", "openssl", "--version", "3.0", "--owner", "qualification")
    target = project["id"]
    with closing(sqlite3.connect(work / "fixture.db")) as connection, connection:
        connection.execute("PRAGMA foreign_keys=ON")
        snapshot, observation = connection.execute("""
            SELECT s.id, o.id FROM inventory_snapshots s
            JOIN inventory_observations o ON o.snapshot_id=s.id WHERE s.target_id=?
        """, (target,)).fetchone()
        connection.executescript(f"""
            INSERT INTO provider_scans(id,snapshot_id,observation_id,provider,report)
            VALUES (101,{snapshot},{observation},'grype',X'7b7d');
            INSERT INTO advisory_evaluations(id,scan_id,report) VALUES (102,101,X'7b7d');
            INSERT INTO advisory_occurrences VALUES
                (103,{target},'grype','pkg:generic/openssl@3.0','FIXTURE-1','observed',102,102,102);
            INSERT INTO advisory_occurrence_history VALUES (103,102,'observed',1);
            INSERT INTO advisory_exceptions VALUES (104,103,100,300,'actor','fixture',200,'actor','closed');
            INSERT INTO evaluation_schedules VALUES ({target},3600,1,600,NULL,100,200,200,99,3,17,{observation},0,1,1);
            INSERT INTO advisory_remediations VALUES
                (105,103,'pkg:generic/openssl',102,101,'2026-01-01',X'5b5d','2026-01-02T12:34:56.789Z',102,101);
            INSERT INTO notification_deliveries
                (id,evaluation_id,destination,queued_at,next_attempt_at,remediation_id)
                VALUES (106,102,'ops',304,304,105);
            INSERT INTO notification_watermarks VALUES (103,'ops',2);
            INSERT INTO notification_finding_watermarks VALUES ({target},'ops',zeroblob(32),X'7b7d');
            INSERT INTO java_reachability (id,observation_id,selector_digest,recorded_at,report)
                VALUES (107,{observation},zeroblob(32),1800000000,X'7b7d');
            INSERT INTO package_behavior_evidence(id,evidence_key,release_key,purl,provider,report,recorded_at,principal)
                VALUES (108,'fixture-receipt','fixture-release','pkg:npm/lodash@4.17.21','guarddog',X'7b7d',90,'fixture');
            INSERT INTO package_behavior_deliveries
                (id,evidence_id,target_id,observation_id,requires_review,destination,idempotency_key,state,attempts,
                 queued_at,next_attempt_at,lease_expires_at,finished_at,last_outcome)
                VALUES (109,108,{target},{observation},1,'ops','1123456789abcdef1123456789abcdef','delivered',1,301,NULL,NULL,302,'delivered');
            INSERT INTO api_audit VALUES (110,1,2,'operator','POST','/api/targets','{{}}',200);
        """)

    future = int(time.time()) + 3600
    leases = (
        ("evaluation_schedules", f"target_id={target}", "", ""),
        ("notification_deliveries", "id=106", ",state='leased',next_attempt_at=NULL",
         ",state='pending',next_attempt_at=304"),
        ("package_behavior_deliveries", "id=109", ",state='leased',finished_at=NULL",
         ",state='delivered',finished_at=302"),
    )
    for table, condition, leased, restored in leases:
        with closing(sqlite3.connect(work / "fixture.db")) as connection, connection:
            connection.execute(f"UPDATE {table} SET lease_expires_at=?{leased} WHERE {condition}", (future,))
        error = cli(source, "purge-project", "--target", target, "--confirm", target, succeeds=False)
        assert "project has in-flight work" in error, (table, error)
        assert cli(source, "targets") == [keep, project]
        with closing(sqlite3.connect(work / "fixture.db")) as connection, connection:
            connection.execute(f"UPDATE {table} SET lease_expires_at=NULL{restored} WHERE {condition}")
    assert len(cli(source, "audit")["events"]) == 1

    profile = destination or source
    if destination:
        cli(source, "migrate-database", "--to-config", destination)

    def counts(tables):
        query = "SELECT " + ",".join(f"(SELECT COUNT(*) FROM {table})" for table in tables)
        return database_counts(driver, work, query)

    common = ("targets", "inventory_snapshots", "inventory_observations", "inventory_heads")
    assert counts(common) == (2,) * len(common)
    assert counts(PROJECT_EVIDENCE) == (1,) * len(PROJECT_EVIDENCE)
    keep_inventory = cli(profile, "inventory", "--target", keep["id"])
    previous_events = cli(profile, "audit")["events"]
    wrong_confirmation = cli(profile, "purge-project", "--target", target,
                             "--confirm", keep["id"], succeeds=False)
    assert "--confirm must match" in wrong_confirmation, wrong_confirmation
    missing_target = cli(profile, "purge-project", "--target", target + 1,
                         "--confirm", target + 1, succeeds=False)
    assert "was not found" in missing_target, missing_target
    assert counts(common) == (2,) * len(common)
    assert counts(PROJECT_EVIDENCE) == (1,) * len(PROJECT_EVIDENCE)
    assert cli(profile, "audit")["events"] == previous_events

    cli(profile, "purge-project", "--target", target, "--confirm", target)
    assert cli(profile, "targets") == [keep]
    assert cli(profile, "inventory", "--target", keep["id"]) == keep_inventory
    cli(profile, "inventory", "--target", target, succeeds=False)
    assert counts(common) == (1,) * len(common)
    assert counts(PROJECT_EVIDENCE) == (0,) * len(PROJECT_EVIDENCE)
    assert counts(("package_behavior_evidence", "project_purges")) == (1, 1)
    *earlier, receipt = cli(profile, "audit")["events"]
    assert earlier == previous_events
    assert receipt["request_method"] == "DELETE" and receipt["route_template"] == "/projects/purge"
    assert json.loads(receipt["resource_ids"]) == {"target_id": target}
    assert receipt["principal"] == "cli:operator"
    assert receipt["http_status"] == 204 and receipt["finished_at"] is not None

    recovered = work / "recovered.toml"
    recovered.write_text('[database]\npath = "recovered.db"\n')
    cli(profile, "migrate-database", "--to-config", recovered)
    assert cli(recovered, "targets") == [keep]
    assert cli(recovered, "audit")["events"] == [*earlier, receipt]
    with closing(sqlite3.connect(work / "recovered.db")) as connection:
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    for current in (profile, recovered):
        replacement = cli(current, "add", "openssl", "--version", "3.0")
        assert replacement["id"] > target, replacement
    print(f"{driver}: purged project evidence, kept unrelated evidence and audit, "
          "rejected active leases, bad confirmations and missing targets, preserved IDs after portable recovery")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--profile", type=Path, help="empty disposable TLS server database profile")
    args = parser.parse_args()
    os.umask(0o077)
    with TemporaryDirectory() as tmp:
        qualify(args.ase.resolve(), Path(tmp), args.profile.resolve() if args.profile else None)
