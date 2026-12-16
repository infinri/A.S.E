"""Replay a labelled OSV match through the deployed function evidence risk binding."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
import json
import os
import subprocess

from package_behavior import local_https_fixture


def write_review(config, target, report, evidence_name, evidence_id, rule, context):
    with config.open("a") as profile:
        profile.write("\n[[business_risk]]\n")
        values = {"target": target, "observation": report["observation"], "advisory": report["advisory"],
                  "package_purl": report["purl"], evidence_name: evidence_id,
                  "approved_by": "controlled test reviewer", "evidence_reference": "urn:ase:fixture:function",
                  "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(), "policy": json.dumps(rule)}
        for field, value in values.items():
            profile.write(f"{field} = {json.dumps(value)}\n")
        fields = ", ".join(f"{key} = {json.dumps(value)}" for key, value in context.items())
        profile.write(f"context = {{{fields}}}\n")


@contextmanager
def osv_assessment(binary, config, root, purl, advisories):
    metadata = {advisory: {"id": advisory, "modified": "2025-01-01T00:00:00Z"}
                for advisory in advisories}

    class OsvFixture(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, value):
            body = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            assert self.path == "/v1/querybatch"
            queries = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["queries"]
            selectors = [q["package"]["purl"] for q in queries]
            assert purl in selectors
            self.reply({"results": [{"vulns": list(metadata.values()) if selector == purl else []}
                                    for selector in selectors]})

        def do_GET(self):
            prefix = "/v1/vulns/"
            assert self.path.startswith(prefix)
            self.reply(metadata[self.path.removeprefix(prefix)])

    environment = dict(os.environ)
    with local_https_fixture(root, environment, "api.osv.dev", OsvFixture):
        def run(*args):
            process = subprocess.run([binary, "--config", config, *args], cwd=root, env=environment,
                                     capture_output=True, timeout=45)
            if process.returncode:
                raise AssertionError(process.stderr.decode(errors="replace"))
            return json.loads(process.stdout)
        yield run


def qualify(binary, config, root, target, receipt, release_role):
    report = receipt["report"]
    purl, advisory = report["purl"], report["advisory"]
    rule = {"version": "controlled-fixture/1", "rules": [
        {"name": "selected deployment reached the mapped function", "priority": "p0", "when": {"reachable": True}}]}
    write_review(config, target, report, "function_reachability_evidence", receipt["evidence_id"], rule, {})
    with osv_assessment(binary, config, root, purl, [advisory]) as run:
        run("scan", "--target", str(target), "--allow-provider-upload")
        evaluation = run("evaluate", "--target", str(target), "--allow-advisory-lookup")
    business = evaluation["report"]["advisories"][0]["package_policies"][purl]["business_policy"]
    assert business["status"] == "evaluated", business
    decision = business["decision"]
    bound = decision["function_reachability"]
    assert bound["evidence_id"] == receipt["evidence_id"]
    assert bound["release_role"] == release_role
    assert bound["function_reachability"] == report["function_reachability"]
    expected = "matched" if release_role == "affected" and report["function_reachability"]["status"] == "reachable" else "unknown"
    assert decision["rules"][0]["status"] == expected, decision
    if release_role == "patched":
        assert "patched" in bound["applicability_conflict"]
        assert decision["priority"] == "undetermined" and decision["evidence"]["reachable"] is None
    return business
