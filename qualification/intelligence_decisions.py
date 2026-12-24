"""Qualify the advisory decision pipeline using external dependency metadata and local HTTPS feeds."""

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

from package_behavior import local_https_fixture


LOG_CVE = "CVE-2021-44228"
REGEX_CVE = "CVE-2022-24713"
LOG_PURL = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
PATCHED_LOG = "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"
REGEX_PURL = "pkg:cargo/regex@1.5.4"
REVISION = "2025-01-01T00:00:00Z"


# The named Apache advisory and CISA record establish applicability and exploitation.
# The regex controls use RustSec's affected range, independently of the fixture feed.
# Outage and conflict conditions are synthetic and scoped to the named advisories.
EXPECTED = {
    "I1": {"affected": True, "priority": "p0", "action": "expedite_patch"},
    "I2": {"affected": False, "priority": None, "action": "no_action_for_named_advisory"},
    "I3": {"affected": True, "priority": "p0", "action": "expedite_patch_and_investigate_gap"},
    "I4": {"affected": True, "priority": "undetermined", "action": "triage_and_complete_evidence"},
    "I5": {"affected": True, "priority": "undetermined", "action": "triage_and_retry_enrichment"},
    "I6": {"affected": True, "priority": "p0", "action": "retain_previous_finding_and_retry_match"},
    "I7": {"affected": True, "priority": "p0", "action": "retain_previous_finding_and_retry_metadata"},
    "I8": {"affected": True, "priority": "p1", "action": "reconcile_fix_before_approval"},
    "I9": {"affected": True, "priority": "p1", "action": "prompt_patch"},
    "I10": {"affected": True, "priority": "undetermined", "action": "confirm_deployment"},
    "I11": {"affected": True, "priority": "undetermined", "action": "triage_build_exposure"},
}


def fixture_advisory(cve, competing_fix):
    log = cve == LOG_CVE
    selector = LOG_PURL if log else REGEX_PURL
    package, installed = selector.rsplit("@", 1)
    fixed = "2.15.0" if log else "1.5.6" if competing_fix else "1.5.5"
    vector = (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        if log else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    )
    return {
        "id": cve, "modified": REVISION,
        "aliases": ["GHSA-jfh8-c2jp-5v3q"] if log else ["GHSA-m5pq-gvj9-9vr8", "RUSTSEC-2022-0013"],
        "severity": [{"type": "CVSS_V3", "score": vector}],
        "affected": [{
            "package": {"ecosystem": "Maven" if log else "crates.io",
                        "name": "org.apache.logging.log4j:log4j-core" if log else "regex",
                        "purl": package},
            "ranges": [{"type": "ECOSYSTEM" if log else "SEMVER",
                        "events": [{"introduced": "2.13.0" if log else "0"}, {"fixed": fixed}]}],
            "versions": [installed],
        }],
    }


def qualify(binary, root, grype_args, check_notifications):
    mode = "I1"
    env = dict(os.environ)
    profile = root / "profile.toml"
    profile.write_text('[database]\npath = "fixture.db"\n')
    traffic = []
    delivered = []
    slack = []
    if check_notifications:
        env.update(ASE_QUALIFICATION_WEBHOOK="https://audit.test/conflict",
                   ASE_QUALIFICATION_SLACK="https://hooks.slack.com/conflict")
        with profile.open("a") as config:
            config.write('''
[notifications.conflict]
provider = "webhook"
allowed_host = "audit.test"
endpoint_env = "ASE_QUALIFICATION_WEBHOOK"
include_findings = true
[notifications.conflict_slack]
provider = "slack"
allowed_host = "hooks.slack.com"
endpoint_env = "ASE_QUALIFICATION_SLACK"
include_findings = true
[notification_routes.external]
p1 = ["conflict"]
''')

    class Feeds(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, value):
            traffic.append([mode, self.headers["host"], self.path, status])
            payload = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            if self.headers["host"] == "hooks.slack.com":
                assert self.path == "/conflict" and self.headers["Idempotency-Key"]
                slack.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            if self.headers["host"] == "audit.test":
                assert self.path == "/conflict" and self.headers["Idempotency-Key"]
                delivered.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.reply(200, {})
                return
            assert self.path == "/v1/querybatch"
            if mode == "I6":
                self.reply(503, {})
                return
            queries = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["queries"]
            matches = {LOG_PURL: LOG_CVE, REGEX_PURL: REGEX_CVE}
            self.reply(200, {"results": [
                {"vulns": [{"id": matches[purl], "modified": REVISION}]} if purl in matches
                else {} for query in queries if (purl := query["package"]["purl"])
            ]})

        def do_GET(self):
            host = self.headers["host"]
            url = urlsplit(self.path)
            if host == "api.osv.dev":
                assert url.path.startswith("/v1/vulns/")
                self.reply(503 if mode == "I7" else 200,
                           fixture_advisory(url.path.rsplit("/", 1)[-1], mode == "I8"))
            elif host in ("www.cisa.gov", "raw.githubusercontent.com"):
                self.reply(503 if mode == "I5" else 200, {
                    "catalogVersion": "2026.12.16", "dateReleased": "2026-12-16T00:00:00Z", "count": 1,
                    "vulnerabilities": [{"cveID": LOG_CVE, "knownRansomwareCampaignUse": "Unknown"}],
                })
            else:
                assert host == "api.first.org" and url.path == "/data/v1/epss"
                cve, = parse_qs(url.query)["cve"]
                data = [] if mode == "I4" else [
                    {"cve": cve, "epss": "0.50" if mode == "I8" else "0.001", "date": "2026-12-16"}]
                self.reply(503 if mode == "I5" else 200,
                           {"status-code": 200, "total": len(data), "offset": 0, "data": data})

    def run(*args, successful=True):
        result = subprocess.run([binary, "--config", profile, *args], cwd=root, env=env,
                                text=True, capture_output=True, timeout=60)
        if successful:
            assert result.returncode == 0, (args, result.stderr)
        if result.stdout.strip():
            return json.loads(result.stdout)
        return {"error": result.stderr.strip(), "returncode": result.returncode}

    def new_app(label, purl, unsupported=False, context="deployed", scope="required"):
        target = str(run("add", "fixture:external-app-" + label)["id"])
        pkg, version = purl.rsplit("@", 1)
        component = {"type": "library", "name": pkg.rsplit("/", 1)[1], "purl": purl,
                     "version": version, "scope": "required"}
        if scope == "development":
            component["properties"] = [
                {"name": "ase:lockfile:path", "value": "Cargo.lock"},
                {"name": "ase:lockfile:scope", "value": "development"},
            ]
        components = [component]
        if unsupported:
            components.append({"type": "library", "name": "unmapped-vendor-module", "version": "7.0"})
        bom = root / (label + ".cdx.json")
        bom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                   "components": components}))
        snapshot = run("import", bom, "--target", target, "--context", context)
        return target, snapshot["provenance"]["id"]

    def scan(target):
        return run("scan", "--target", target, "--allow-provider-upload")

    def assess(target):
        return run("evaluate", "--target", target, "--allow-advisory-lookup")

    def evidence(scan_receipt, assessment, observation):
        report = assessment["report"]
        assert report["observation_id"] == observation
        assert report["scan_id"] == scan_receipt["scan_id"]
        return report

    results = {}

    def collect(scenario, report, checks, action, purl=None):
        assessed = report["advisories"]
        decision_report = assessed[0].get("deployment_assessments", {}).get(
            purl, assessed[0]["assessment"]) if assessed else {}
        decision = {"affected": bool(assessed),
                    "priority": decision_report.get("priority"),
                    "action": action}
        results[scenario] = {"expected": EXPECTED[scenario], "actual": decision,
                             "evidence": checks, "ids": {"scan": report["scan_id"],
                                                          "observation": report["observation_id"]}}

    hostnames = ("api.osv.dev", "www.cisa.gov", "raw.githubusercontent.com", "api.first.org",
                 "audit.test", "hooks.slack.com")
    with TemporaryDirectory(prefix="ase-intelligence-tls-") as transport, local_https_fixture(
        Path(transport), env, hostnames, Feeds
    ):
        for mode in ("I1", "I2", "I3", "I4", "I5"):
            chosen = PATCHED_LOG if mode == "I2" else REGEX_PURL if mode in ("I4", "I5") else LOG_PURL
            target, observation = new_app(
                mode, chosen, mode == "I3", "declared" if mode in ("I4", "I5") else "deployed")
            scan_receipt = scan(target)
            assessment = assess(target)
            report = evidence(scan_receipt, assessment, observation)
            (root / (mode + ".json")).write_text(json.dumps({"scan": scan_receipt, "assessment": assessment}, indent=2))

            if mode in ("I1", "I3"):
                sources = report["sources"]
                assert sources["signals"][LOG_CVE] == {"epss": 0.001, "in_kev": True, "ransomware": None}
                assert report["advisories"][0]["assessment"]["reason"] == "listed in CISA KEV"
                reason = "CISA KEV membership overrides deliberately low EPSS"
                if mode == "I3":
                    assert report["match_coverage"]["status"] == "partial"
                    assert report["match_coverage"]["skipped_components"] == 1
                    collect(mode, report, reason + "; 1 unmapped component", "expedite_patch_and_investigate_gap")
                else:
                    collect(mode, report, reason, "expedite_patch")
                    last_success = (target, report, assessment["evaluation_id"])
            elif mode == "I2":
                assert report["match_coverage"]["status"] == "queried"
                assert report["match_coverage"]["package_queries"] == 1
                assert report["sources"]["cisa_kev"]["state"] == "not_requested"
                collect(mode, report, "Exact patched selector queried; zero named matches", "no_action_for_named_advisory")
            elif mode == "I4":
                assert report["sources"]["first_epss"]["state"] == "partial"
                assert report["sources"]["first_epss"]["covered_cves"] == 0
                assert report["sources"]["signals"][REGEX_CVE]["epss"] is None
                collect(mode, report, "Valid EPSS reply omitted the requested score", "triage_and_complete_evidence")
            else:
                assert report["sources"]["first_epss"]["state"] == "unavailable"
                assert report["sources"]["cisa_kev"]["state"] == "unavailable"
                assert report["sources"]["signals"][REGEX_CVE] == {
                    "epss": None, "in_kev": None, "ransomware": None}
                collect(mode, report, "CISA primary, mirror, and FIRST returned HTTP 503", "triage_and_retry_enrichment")

        target, report, evaluation_id = last_success
        for mode in ("I6", "I7"):
            run("schedule", "set", "--target", target, "--every-seconds", "300", "--rematch",
                "--allow-provider-upload", "--allow-advisory-lookup")
            due = run("run-due", "--allow-provider-upload", "--allow-advisory-lookup", successful=False)
            attempt, = due["attempts"]
            assert attempt["status"] == "retry_scheduled" and attempt["evaluation_id"] is None
            if mode == "I6":
                assert attempt["scan_id"] is None
            else:
                assert attempt["scan_id"] != report["scan_id"]
            preserved = run("lifecycle", "--target", target, "--report")
            assert preserved["evaluation"]["id"] == evaluation_id
            assert preserved["evaluation"]["report"] == report
            assert preserved["evaluation"]["current"] == (mode == "I6")
            assert preserved["occurrences"][0]["state"] == "observed"
            results[mode] = {"expected": EXPECTED[mode], "actual": {
                "affected": True, "priority": report["advisories"][0]["assessment"]["priority"],
                "action": "retain_previous_finding_and_retry_" + ("match" if mode == "I6" else "metadata")},
                "evidence": {"preserved_evaluation": evaluation_id, "failed_attempt": attempt}}
            assert results[mode]["actual"] == EXPECTED[mode]
            (root / (mode + ".json")).write_text(json.dumps({"attempts": due, "lifecycle": preserved}, indent=2))
            run("schedule", "pause", "--target", target)

        if grype_args or check_notifications:
            mode = "I8"
            target, observation = new_app(mode, REGEX_PURL)
            osv_scan = scan(target)
            evaluation = assess(target)
            report = evidence(osv_scan, evaluation, observation)
            if grype_args:
                grype = run("scan", "--target", target, "--provider", "grype", "--trusted-provider-data", *grype_args)
                grype_scan = grype["scan_id"]
            else:
                receipt = {
                    "status": "provider_report", "provider_report": {
                        "provider": "grype", "provider_version": "fixture",
                        "database": {"schema_version": "6", "built": datetime.now(timezone.utc).isoformat()},
                        "coverage": {"inventory_components": 1, "provider_matches": 1, "provider_ignored_matches": 0},
                        "findings": [{
                            "vulnerability": {"id": "GHSA-m5pq-gvj9-9vr8", "namespace": "github:language:rust", "severity": "High",
                                              "fix": {"state": "fixed", "versions": ["1.5.5"]}},
                            "artifact": {"name": "regex", "type": "rust-crate", "version": "1.5.4", "purl": REGEX_PURL},
                            "match_types": ["exact-direct-match"],
                            "direct_package_name": "regex",
                        }],
                    },
                }
                with sqlite3.connect(root / "fixture.db") as database:
                    snapshot, = database.execute("SELECT snapshot_id FROM inventory_observations WHERE id=?",
                                                 (observation,)).fetchone()
                    grype_scan = database.execute(
                        "INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,'grype',?)",
                        (snapshot, observation, json.dumps(receipt).encode())
                    ).lastrowid
            correlation = run("correlate", "--target", target)
            assert correlation["observation_id"] == observation
            assert correlation["scans"]["osv"]["scan_id"] == osv_scan["scan_id"]
            assert correlation["scans"]["grype"]["scan_id"] == grype_scan
            assert correlation["comparison"] and correlation["comparison"].get("differences"), correlation
            discrepancy, = correlation["comparison"]["differences"]
            assert discrepancy["field"] == "published_fixed_versions"
            assert discrepancy["purl"] == REGEX_PURL
            assert discrepancy["osv"] == ["1.5.6"] and discrepancy["grype"] == ["1.5.5"]
            plan = run("remediation-plan", "--target", target, "--advisory", "GHSA-m5pq-gvj9-9vr8",
                       "--purl", REGEX_PURL)
            if plan["status"] == "candidate_for_review":
                action = "propose_provider_fix_without_conflict"
            else:
                assert plan["reason"] == "conflicting_provider_evidence", plan
                assert plan["conflict"]["differences"] == [discrepancy]
                assert plan["conflict"]["osv_evaluation_id"] == evaluation["evaluation_id"]
                assert "renovate_package_rule" not in plan
                action = "reconcile_fix_before_approval"
            collect(mode, report, {"provider_disagreement": discrepancy, "patch_plan": plan["status"],
                                   "plan_reason": plan.get("reason")}, action)
            (root / (mode + ".json")).write_text(json.dumps(
                {"assessment": evaluation, "correlation": correlation, "plan": plan}, indent=2))
            if check_notifications:
                run("assign-owner", "--target", target, "--owner", "external")
                run("schedule", "set", "--target", target, "--every-seconds", "300", "--allow-advisory-lookup")
                due = run("run-due", "--allow-advisory-lookup")
                attempt, = due["attempts"]
                receipts = run("notify", "deliver", "--destination", "conflict", "--allow-notification-delivery")
                assert receipts["attempts"][0]["status"] == "delivered", receipts
                payload, = delivered
                sample, = payload["finding_sample"]
                assert payload["evaluation_id"] == attempt["evaluation_id"]
                assert payload["priority"] == "P1" and sample["package"] == REGEX_PURL
                assert sample["published_fix"] is None
                assert sample["decision"]["action"] == plan["action"]
                assert sample["provider_conflict"]["differences"] == [discrepancy]
                (root / "I8-notification.json").write_text(json.dumps(payload, indent=2) + "\n")
                grype_evaluation = run("evaluate", "--target", target, "--provider", "grype")["evaluation_id"]
                run("notify", "enqueue", "--evaluation", str(grype_evaluation), "--destination", "conflict_slack")
                receipts = run("notify", "deliver", "--destination", "conflict_slack", "--allow-notification-delivery")
                assert receipts["attempts"][0]["status"] == "delivered", receipts
                slack_message, = slack
                assert plan["action"] in slack_message["text"]
                assert "Verified fixed version: 1.5.5" not in slack_message["text"]
                assert "Publisher-reported fix: 1.5.5" not in slack_message["text"]
                assert "Saved record" in slack_message["text"]
                assert not any("<https://" in block.get("text", {}).get("text", "") for block in slack_message["blocks"])
                (root / "I8-slack.json").write_text(json.dumps(slack_message, indent=2) + "\n")

        for mode, context, scope, want_scope in (
            ("I9", "deployed", "required", "production"),
            ("I10", "declared", "required", "production"),
            ("I11", "deployed", "development", "development_only"),
        ):
            target, observation = new_app(mode, REGEX_PURL, context=context, scope=scope)
            matched = scan(target)
            assessment = assess(target)
            report = evidence(matched, assessment, observation)
            assert report["inventory_context"] == context
            assert report["dependency_scopes"][REGEX_PURL] == want_scope
            assert report["sources"]["signals"][REGEX_CVE]["epss"] == 0.001
            assert report["sources"]["signals"][REGEX_CVE]["in_kev"] is False
            advisory, = report["advisories"]
            decision = advisory.get("deployment_assessments", {}).get(REGEX_PURL, advisory["assessment"])
            action = {"I9": "prompt_patch" if decision["priority"] == "p1" else "triage_pending",
                      "I10": "confirm_deployment", "I11": "triage_build_exposure"}[mode]
            collect(mode, report, {"context": context, "scope": want_scope, "assessment": decision},
                    action, REGEX_PURL)
            (root / (mode + ".json")).write_text(json.dumps(
                {"scan": matched, "assessment": assessment}, indent=2))

    (root / "traffic.json").write_text(json.dumps(traffic, indent=2))
    print(json.dumps(results, indent=2))
    mismatches = [key for key, result in results.items() if result["expected"] != result["actual"]]
    assert not mismatches, mismatches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--artifacts", type=Path, help="new empty directory to retain qualification evidence")
    parser.add_argument("--grype", type=Path)
    parser.add_argument("--grype-sha256")
    parser.add_argument("--grype-db-cache", type=Path)
    parser.add_argument("--check-notifications", action="store_true",
                        help="deliver and verify the conflicting-fix alert to the local fixture")
    args = parser.parse_args()
    supplied = (args.grype, args.grype_sha256, args.grype_db_cache)
    if any(supplied) and not all(supplied):
        parser.error("supply all Grype arguments or none")
    grype_args = ("--grype", args.grype.resolve(), "--grype-sha256", args.grype_sha256,
                  "--grype-db-cache", args.grype_db_cache.resolve()) if all(supplied) else ()
    if args.artifacts:
        root = args.artifacts.resolve()
        root.mkdir(mode=0o700)
        qualify(args.ase.resolve(), root, grype_args, args.check_notifications)
    else:
        with TemporaryDirectory(prefix="ase-external-intelligence-") as temp:
            qualify(args.ase.resolve(), Path(temp), grype_args, args.check_notifications)


if __name__ == "__main__":
    main()
