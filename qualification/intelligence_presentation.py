"""Compare external application decisions with the authenticated UI and captured HTTPS alerts."""

import argparse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from package_behavior import local_https_fixture

ADVISORY = "GHSA-35jh-r3h4-6jhm"
CVE = "CVE-2021-23337"
AFFECTED = "pkg:npm/lodash@4.17.20"
PATCHED = "pkg:npm/lodash@4.17.21"
REVISION = "2025-08-12T00:00:00Z"
RULE = "Public checkout service requires urgent remediation"
PATCH_ACTION = "Prioritize remediation"
PLAN_ACTION = "Review and plan remediation"
BUILD_ACTION = "Review build or test exposure"
POLICY = {"version": "external-app/1", "rules": [{
    "name": RULE, "priority": "p0", "when": {"internet_exposed": True},
}]}

# The publisher's package boundary and this deliberately limited local business rule
# are the oracle. The low EPSS and empty KEV membership are controlled observations.
CASES = [
    ("P01", "Public storefront", AFFECTED, "deployed", ("production",), True,
     "production", "p0", "Confirmed deployment exposure", PATCH_ACTION, True),
    ("P02", "Internal processor", AFFECTED, "deployed", ("production",), False,
     "production", "p1", "Confirmed deployment exposure", PATCH_ACTION, True),
    ("P03", "Build tools", AFFECTED, "deployed", ("development",), None,
     "development_only", "undetermined", "Development dependency match", BUILD_ACTION, False),
    ("P04", "Shared storefront tooling", AFFECTED, "deployed", ("production", "development"), True,
     "mixed", "p0", "Confirmed deployment exposure", PATCH_ACTION, True),
    ("P05", "Unclassified checkout", AFFECTED, "declared", (None,), None,
     "unknown", "undetermined", "Potential deployment exposure", PLAN_ACTION, False),
    ("P06", "Patched storefront", PATCHED, "deployed", ("production",), True,
     None, None, None, None, False),
]
EARLIER_EXPECTED = {
    "case": "P07", "retry": "retry_scheduled", "earlier_evaluation_current": False,
    "new_notifications": 0, "last_priority": "P1",
    "dashboard_status": "Open finding with earlier assessment",
}


def exercise(binary, root, output, browser_executable, compare_only):
    from playwright.sync_api import sync_playwright

    output.mkdir(parents=True, exist_ok=True)
    output.joinpath("expected.json").write_text(
        json.dumps({"applications": CASES, "failed_metadata": EARLIER_EXPECTED}, indent=2) + "\n"
    )
    config = root / "profile.toml"
    config.write_text('''
[database]
path = "portfolio.db"
[notifications.security]
provider = "webhook"
endpoint_env = "ASE_QUALIFICATION_WEBHOOK"
allowed_host = "audit.test"
include_findings = true
[notification_routes.application]
p1 = ["security"]
''')
    operator, password = secrets.token_urlsafe(32), secrets.token_urlsafe(30)
    environment = dict(os.environ, ASE_API_TOKEN=operator,
                       ASE_BROWSER_AUTH_DB=str(root / "browser-auth.db"),
                       ASE_QUALIFICATION_WEBHOOK="https://audit.test/advisory")
    command = [binary, "--config", config]
    subprocess.run(command + ["auth", "init", "--username", "fixture-operator"],
                   cwd=root, env=environment, input=password + "\n", text=True,
                   capture_output=True, check=True, timeout=30)

    def run(*args, successful=True):
        result = subprocess.run([*command, *args], cwd=root, env=environment,
                                capture_output=True, text=True, timeout=45)
        assert (result.returncode == 0) is successful, (args, result.returncode, result.stderr, result.stdout)
        return json.loads(result.stdout)

    targets = []
    for case in CASES:
        ident, name, package, context, scopes, public, *_ = case
        target = run("add", f"fixture:{ident}", "--name", name, "--owner", "application")["id"]
        components = []
        for index, scope in enumerate(scopes):
            component = {
                "type": "library", "name": "lodash", "bom-ref": f"dep-{index}",
                "purl": package, "version": package.split("@")[1],
            }
            if scope:
                component["properties"] = [
                    {"name": "ase:lockfile:path", "value": "package-lock.json"},
                    {"name": "ase:lockfile:scope", "value": scope},
                ]
            components.append(component)
        inventory = root / f"{ident}.json"
        inventory.write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": name, "bom-ref": "app"}},
            "components": components,
            "dependencies": [{"ref": "app", "dependsOn": [item["bom-ref"] for item in components]}],
        }))
        added = run("import", inventory, "--target", str(target), "--context", context)
        observation = added["provenance"]["id"]
        targets.append((target, observation))
        if public is not None:
            with config.open("a") as profile:
                profile.write("\n[[business_risk]]\n")
                for key, value in {
                    "target": target, "observation": observation, "advisory": ADVISORY,
                    "package_purl": package, "approved_by": "Fixture owner",
                    "evidence_reference": "urn:ase:fixture:public-surface",
                    "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
                    "policy": json.dumps(POLICY),
                }.items():
                    profile.write(f"{key} = {json.dumps(value)}\n")
                profile.write("context = " + ("{internet_exposed = true}" if public else "{internet_exposed = false}") + "\n")

    receipts = []
    metadata_failed = False

    class Providers(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, value):
            payload = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.headers["Host"] == "audit.test":
                assert self.path == "/advisory" and self.headers["Idempotency-Key"]
                receipts.append(body)
                self.reply({})
                return
            assert self.headers["Host"] == "api.osv.dev" and self.path == "/v1/querybatch"
            self.reply({"results": [
                {"vulns": [{"id": ADVISORY, "modified": REVISION}]}
                if query["package"]["purl"] == AFFECTED else {}
                for query in body["queries"]
            ]})

        def do_GET(self):
            match self.headers["Host"]:
                case "api.osv.dev":
                    assert self.path == f"/v1/vulns/{ADVISORY}"
                    if metadata_failed:
                        self.send_response(503)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self.reply({
                        "id": ADVISORY, "modified": REVISION, "aliases": [CVE],
                        "summary": "Fixture publisher advisory for lodash",
                        "severity": [{"type": "CVSS_V3",
                                      "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
                        "affected": [{
                            "package": {"ecosystem": "npm", "name": "lodash"},
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
                        }],
                    })
                case "api.first.org":
                    assert "cve=" + CVE in self.path
                    self.reply({"status-code": 200, "offset": 0, "total": 1,
                                "data": [{"cve": CVE, "epss": "0.02", "date": "2026-12-01"}]})
                case "www.cisa.gov":
                    self.reply({"catalogVersion": "controlled-v1", "dateReleased": "2026-12-01T00:00:00Z",
                                "count": 1, "vulnerabilities": [{"cveID": "CVE-2021-44228"}]})
                case _:
                    raise AssertionError(self.headers["Host"])

    with local_https_fixture(root, environment,
                             ("api.osv.dev", "api.first.org", "www.cisa.gov", "audit.test"), Providers):
        for target, _ in targets:
            run("scan", "--target", str(target), "--allow-provider-upload")
            run("schedule", "set", "--target", str(target), "--every-seconds", "300", "--allow-advisory-lookup")
        worker = run("run-due", "--allow-advisory-lookup", "--max-jobs", str(len(targets)))
        assert [attempt["status"] for attempt in worker["attempts"]] == ["succeeded"] * len(targets), worker
        run("notify", "deliver", "--destination", "security", "--allow-notification-delivery")
    by_target = {payload["target_id"]: payload for payload in receipts}
    assert len(by_target) == len(receipts)
    output.joinpath("notifications.json").write_text(json.dumps(receipts, indent=2) + "\n")

    results = []
    # The browser uses the same packaged application and authenticated portfolio API.
    with subprocess.Popen(command + ["serve", "--port", "0"], cwd=root, env=environment,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) as server:
        try:
            url = server.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
            assert url.startswith("http://127.0.0.1:"), url
            url = url.rstrip("/") + "/"
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path=browser_executable)
                page = browser.new_page()
                page.goto(url)
                login = page.locator("#login")
                login.get_by_label("Username or email").fill("fixture-operator")
                login.get_by_label("Password", exact=True).fill(password)
                with page.expect_response(lambda response: "/api/auth/login" in response.url) as reply:
                    login.get_by_role("button", name="Sign in", exact=True).click()
                assert reply.value.ok, (reply.value.status, reply.value.text())
                page.locator("#workspace").wait_for()
                detail_view = page.locator("#portfolioData .vulnerability-detail, #resultDetail .result-details")
                for case, (target, observation) in zip(CASES, targets, strict=True):
                    ident, _, purl, _, _, public, scope, priority, status, action, should_alert = case
                    lifecycle = run("lifecycle", "--target", str(target), "--report")
                    eval_id = lifecycle["evaluation"]["id"]
                    report = lifecycle["evaluation"]["report"]
                    report_entries = report["advisories"]
                    assessments = report_entries[0] if report_entries else {}
                    entry = (assessments.get("package_policies", {}).get(purl, {}).get("assessment")
                             or assessments.get("deployment_assessments", {}).get(purl)
                             or assessments.get("assessment") or {})
                    assert report["observation_id"] == observation
                    response = page.request.get(url + "api/portfolio/vulnerabilities",
                                                params={"filter": "current", "target": target})
                    assert response.ok, (ident, response.status)
                    rows = response.json()["rows"]
                    row = next((item for item in rows if item["details"].get("purl") == purl), None)
                    expected_match = priority is not None
                    decision = (row or {}).get("details", {}).get("decision") or {}
                    payload = by_target.get(target, {})
                    sample = (payload.get("finding_sample") or [{}])[0]
                    alert_decision = sample.get("decision") or {}
                    page.goto(url + f"#vulnerabilities?target={target}&filter=current" +
                              (f"&item={row['id']}" if row else ""))
                    if row:
                        detail_view.locator(f'[href="#projects?target={target}"]').first.wait_for()
                        display = detail_view.inner_text()
                        if not compare_only:
                            assert row["details"]["advisory_title"] == "Fixture publisher advisory for lodash"
                            assert page.locator("#pageHeading").inner_text() == row["details"]["advisory_title"]
                    else:
                        page.get_by_text("No records match these filters.", exact=True).wait_for()
                        display = page.locator("#portfolioData").inner_text()
                    evidence_pass = bool(row) is expected_match and (
                        not row or (row["details"].get("observation") == observation
                                    and row["details"].get("evaluation") == eval_id
                                    and row["details"].get("dependency_scope") == scope
                                    and row["details"].get("fixed_version") == "4.17.21"
                                    and decision.get("reason")
                                    and (not public or decision.get("matched_rule") == RULE))
                    )
                    notification_pass = bool(payload) is should_alert and (
                        not payload or (payload.get("evaluation_id") == eval_id
                                        and sample.get("package") == purl
                                        and sample.get("published_fix") == "4.17.21"
                                        and sample.get("dependency_scope") == scope
                                        and alert_decision == decision
                                        and alert_decision.get("priority") == priority)
                    )
                    display_action = ("Review the published fixed version with the project owner"
                                      if ident == "P05" else action)
                    dashboard_pass = (not expected_match and row is None) or (
                        row and status in display and display_action in display and
                        (priority.upper() if priority.startswith("p") else priority.capitalize()) in display
                        and "4.17.21" in display
                        and ("Runtime reachability" in display or "Runtime evidence" in display)
                    )
                    if ident == "P01":
                        dashboard_pass = (dashboard_pass and "Dependency scope\nProduction" in display
                                          and "Dependency use" not in display)
                    if ident == "P03":
                        dashboard_pass = dashboard_pass and "Dependency use\nDevelopment or build" in display
                    result = {
                        "case": ident, "target": target, "observation": observation,
                        "evaluation": eval_id, "expected_match": expected_match,
                        "actual_match": bool(row), "expected_priority": priority, "actual_priority": entry.get("priority"),
                        "expected_action": action, "actual_action": decision.get("action"),
                        "expected_status": status, "actual_status": (row or {}).get("status"),
                        "expected_alert": should_alert, "actual_alert": bool(payload),
                        "evidence_pass": bool(evidence_pass), "dashboard_pass": bool(dashboard_pass),
                        "notification_pass": bool(notification_pass),
                    }
                    if ident == "P01" and row:
                        disclosure = detail_view.get_by_text("Advisory and correlated provider records", exact=True)
                        if disclosure.count():
                            disclosure.click()
                        with page.expect_response(lambda reply: f"/portfolio/evidence/evaluation/{eval_id}?" in reply.url) as reply:
                            page.get_by_role("button", name="View exact advisory evidence").click()
                        assert reply.value.ok
                        saved, = reply.value.json()["rows"]
                        assert saved["id"] == ADVISORY
                        detail_view.get_by_text("Recorded evidence", exact=True).click()
                        assert purl in detail_view.locator("pre").inner_text()
                        source = saved["details"]["matched_packages"][0]
                        result["evidence_pass"] = result["evidence_pass"] and (
                            source["purl"] == purl and source.get("decision") == decision)
                        output.joinpath("P01-saved-evaluation.json").write_text(
                            json.dumps(reply.value.json(), indent=2) + "\n")
                    results.append(result)
                    output.joinpath(f"{ident}-view.txt").write_text(display + "\n")
                    output.joinpath(f"{ident}-record.json").write_text(json.dumps(
                        {"lifecycle": lifecycle, "dashboard_row": row, "notification": payload}, indent=2) + "\n")
                    if ident in ("P01", "P03") and not compare_only:
                        page.screenshot(path=output / f"{ident}.png")
                target, observation = targets[1]
                metadata_failed = True
                with local_https_fixture(root, environment, ("api.osv.dev", "audit.test"), Providers):
                    run("schedule", "set", "--target", str(target), "--every-seconds", "300",
                        "--rematch", "--allow-provider-upload", "--allow-advisory-lookup")
                    failed = run("run-due", "--allow-provider-upload", "--allow-advisory-lookup",
                                 successful=False)
                    no_delivery = run("notify", "deliver", "--destination", "security",
                                      "--allow-notification-delivery")
                stale = run("lifecycle", "--target", str(target), "--report")
                assert failed["attempts"][0]["status"] == EARLIER_EXPECTED["retry"]
                assert stale["evaluation"]["current"] is EARLIER_EXPECTED["earlier_evaluation_current"]
                assert stale["evaluation"]["report"]["observation_id"] == observation
                assert len(no_delivery["attempts"]) == EARLIER_EXPECTED["new_notifications"]
                record = page.request.get(url + "api/portfolio/vulnerabilities",
                                          params={"filter": "current", "target": target}).json()
                earlier = record["rows"]
                if earlier:
                    row, = earlier
                    page.goto(url + f"#vulnerabilities?target={target}&filter=current&item={row['id']}")
                    detail_view.locator(f'[href="#projects?target={target}"]').first.wait_for()
                    display = detail_view.inner_text()
                else:
                    display = "Earlier finding omitted from the current view."
                incomplete = {
                    "case": "P07", "target": target, "observation": observation,
                    "evaluation": stale["evaluation"]["id"], "failed_attempt": failed["attempts"][0],
                    "earlier_evaluation_current": stale["evaluation"]["current"],
                    "new_notifications": len(no_delivery["attempts"]),
                    "dashboard_pass": ("Earlier assessment." in display or "assessment is out of date" in display)
                    and EARLIER_EXPECTED["last_priority"] in display
                    and EARLIER_EXPECTED["dashboard_status"] in display,
                }
                output.joinpath("P07-record.json").write_text(json.dumps(incomplete, indent=2) + "\n")
                output.joinpath("P07-view.txt").write_text(display + "\n")
                browser.close()
        finally:
            server.terminate()
            server.wait(timeout=15)
    output.joinpath("results.json").write_text(json.dumps(results, indent=2) + "\n")
    for row in results:
        print(json.dumps(row), flush=True)
    if not compare_only:
        assert all(row["expected_priority"] == row["actual_priority"] and
                   row["expected_action"] == row["actual_action"] and
                   row["expected_status"] == row["actual_status"] and
                   row["evidence_pass"] and row["dashboard_pass"] and row["notification_pass"]
                   for row in results), results
        assert incomplete["dashboard_pass"], incomplete


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--browser-executable", type=Path)
    parser.add_argument("--compare-only", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        exercise(args.ase.resolve(), Path(root), args.output.resolve(), args.browser_executable, args.compare_only)
