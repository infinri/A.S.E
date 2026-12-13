"""Replay a seeded exposure and dependency update on SQLite and fresh server databases."""

import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile


ADVISORY = "GHSA-m5pq-gvj9-9vr8"
PURL = "pkg:cargo/regex@1.5.4"


def qualify(binary, profiles):
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/regex-provider-snapshot.json"
    captured = json.loads(fixture.read_text())
    # The report is synthetic for this test. Keep its catalog inside the freshness window.
    captured["grype"]["provider_report"]["database"]["built"] = datetime.now(timezone.utc).isoformat()

    def run(profile, *args):
        return json.loads(subprocess.check_output([binary, "--config", profile, *args]))

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "sqlite.toml"
        source.write_text('[database]\npath = "seed.db"\n')
        inventory = root / "regex.cdx.json"
        inventory.write_text(json.dumps(captured["inventory"]))
        for number in range(1, 5):
            target = run(source, "add", f"github:fixture/regex{number}", "--owner", "engineering")
            assert target["id"] == number
            observation = run(source, "import", inventory, "--target", str(number), "--context", "deployed")
            with closing(sqlite3.connect(root / "seed.db")) as db, db:
                db.execute("PRAGMA foreign_keys=ON")
                def scan(provider, report):
                    report = {**report, "target": number, "snapshot_id": observation["id"],
                              "inventory_provenance": observation["provenance"]}
                    return db.execute(
                        "INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,?,?)",
                        (observation["id"], observation["provenance"]["id"], provider, json.dumps(report).encode())
                    ).lastrowid
                scan("grype", captured["grype"])
                osv = scan("OSV", captured["osv"])
                started = datetime.now(timezone.utc) - timedelta(days=3)
                evidence = {**captured["evaluation"]["report"], "scan_id": osv, "target": number,
                            "snapshot_id": observation["id"]}
                evaluation = db.execute(
                    "INSERT INTO advisory_evaluations(scan_id,report,evaluated_at) VALUES(?,?,?)",
                    (osv, json.dumps(evidence).encode(), started.strftime("%Y-%m-%dT%H:%M:%S.000Z"))
                ).lastrowid
                occurrence = db.execute(
                    """INSERT INTO advisory_occurrences(target_id,provider,purl,advisory_id,state,
                       first_evaluation_id,last_match_evaluation_id,state_evaluation_id)
                       VALUES(?,'OSV',?,?,'observed',?,?,?)""",
                    (number, PURL, ADVISORY, evaluation, evaluation, evaluation)
                ).lastrowid
                if number == 2:
                    scan("OSV", captured["osv"])
                elif number in (3, 4):
                    reopened = None
                    if number == 4:
                        reopened = db.execute("INSERT INTO advisory_evaluations(scan_id, report) VALUES(?,?)",
                                              (osv, json.dumps(evidence).encode())).lastrowid
                    db.execute("""INSERT INTO advisory_remediations(occurrence_id, package_key,
                               affected_evaluation_id, fixed_scan_id, advisory_modified, fixed_purls,
                               reopened_evaluation_id) VALUES(?,?,?,?,?,?,?)""",
                               (occurrence, "pkg:cargo/regex", evaluation, osv, "2023-11-08",
                                b'["pkg:cargo/regex@1.5.5"]', reopened))
        for profile in [source, *profiles]:
            if profile != source:
                run(source, "migrate-database", "--to-config", profile)
            report = run(profile, "exposure", "--advisory", ADVISORY, "--sla-days", "1")
            findings = report["findings"]
            assert len(findings) == 4
            assert [r["occurrence"]["evidence"] for r in findings] == [
                "observed_on_selection", "historical_match", "verified_resolved", "observed_on_selection"]
            assert [r["sla_status"] for r in findings] == ["overdue", "unknown", "resolved", "within_deadline"]
            assert all(r["occurrence"]["purl"] == PURL and r["occurrence"]["owner"] == "engineering" for r in findings)
            after = run(profile, "exposure", "--advisory", ADVISORY, "--after", str(findings[0]["occurrence"]["id"]))
            assert len(after["findings"]) == 3 and after["findings"][0]["occurrence"]["target_id"] == 2
            for number, desired in [(1, None), (3, True), (4, False)]:
                ticket = run(profile, "sync-ticket", "--target", str(number), "--occurrence", str(number), "--issue", "17")
                assert ticket["status"] == "preview" and ticket["desired_label_present"] is desired
                assert ticket["repository"] == f"fixture/regex{number}" and ticket["binding"].startswith("<!-- ase-ticket-v1:")
            if profile == source:
                with source.open("a") as stream:
                    stream.write("""
[remediation_sla]
version="reviewed-1"
default_days=30
[remediation_sla.owner_days]
engineering=2
""")
                active = run(source, "exposure", "--advisory", ADVISORY)
                assert active["deadline_source"] == "active_profile" and active["sla_policy_version"] == "reviewed-1"
                assert active["findings"][0]["effective_days"] == 2 and active["findings"][0]["sla_status"] == "overdue"
                override = run(source, "exposure", "--advisory", ADVISORY, "--sla-days", "30")
                assert override["deadline_source"] == "simulation" and override["findings"][0]["sla_status"] == "within_deadline"
            plan_args = ["remediation-plan", "--target", "1", "--advisory", ADVISORY, "--purl"]
            plan = run(profile, *plan_args, PURL)
            assert plan["status"] == "candidate_for_review" and plan["repository_compatibility"] == "unknown"
            rule = plan["renovate_package_rule"]
            assert rule["allowedVersions"] == "=1.5.5" and rule["automerge"] is False
            assert run(profile, *plan_args, "pkg:cargo/regex@9.0.0")["status"] == "unknown"
            config_args = ["renovate-config", *plan_args[1:], PURL, "--reviewer", "team:engineering"]
            preview = run(profile, *config_args)
            assert preview["dryRun"] == "full" and preview["repositories"] == ["fixture/regex1"]
            assert preview["packageRules"][1]["rangeStrategy"] == "in-range-only"
            assert preview["reviewers"] == ["team:engineering"]
            assert preview["packageRules"][0]["enabled"] is False
            assert preview["packageRules"][1]["dependencyDashboardApproval"] is True
            approved = run(profile, *config_args, "--approve-scan", str(plan["scan_id"]))
            assert "dryRun" not in approved and approved["automerge"] is False
            stale = subprocess.run([binary, "--config", profile, *config_args, "--approve-scan", "999999"],
                                   capture_output=True)
            assert stale.returncode and b"differs from the reviewed plan" in stale.stderr
            print(f"{profile.name}: current and historical exposure, SLA, pagination and scoped remediation passed.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: Path(path).resolve())
    parser.add_argument("profiles", nargs="*", type=lambda path: Path(path).resolve(), help="fresh empty server profiles")
    args = parser.parse_args()
    qualify(args.binary, args.profiles)
