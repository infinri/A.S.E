"""Replay a labelled OSV match through the deployed function evidence risk binding."""

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
import json
import os
import subprocess

from package_behavior import local_https_fixture


def qualify(binary, config, root, target, receipt, release_role):
    report = receipt["report"]
    purl, advisory = report["purl"], report["advisory"]
    rule = {"version": "controlled-fixture/1", "rules": [
        {"name": "selected deployment reached the mapped function", "priority": "p0", "when": {"reachable": True}}]}
    with config.open("a") as profile:
        profile.write("\n[[business_risk]]\n")
        values = {"target": target, "observation": report["observation"], "advisory": advisory,
                  "package_purl": purl, "function_reachability_evidence": receipt["evidence_id"],
                  "approved_by": "controlled test reviewer", "evidence_reference": "urn:ase:fixture:function",
                  "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(), "policy": json.dumps(rule)}
        for field, value in values.items():
            profile.write(f"{field} = {json.dumps(value)}\n")
        profile.write("context = {}\n")
    metadata = {"id": advisory, "modified": "2025-01-01T00:00:00Z"}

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
            self.reply({"results": [{"vulns": [metadata] if selector == purl else []} for selector in selectors]})

        def do_GET(self):
            assert self.path == f"/v1/vulns/{advisory}"
            self.reply(metadata)

    environment = dict(os.environ)
    with local_https_fixture(root, environment, "api.osv.dev", OsvFixture):
        def run(*args):
            process = subprocess.run([binary, "--config", config, *args], cwd=root, env=environment,
                                     capture_output=True, timeout=45)
            if process.returncode:
                raise AssertionError(process.stderr.decode(errors="replace"))
            return json.loads(process.stdout)
        run("scan", "--target", str(target), "--allow-provider-upload")
        evaluation = run("evaluate", "--target", str(target), "--allow-advisory-lookup")
    business = evaluation["report"]["advisories"][0]["package_policies"][purl]["business_policy"]
    if release_role == "patched" and business["status"] == "unapplied":
        assert "does not match" in business["reason"]
        return business
    assert business["status"] == "evaluated", business
    decision = business["decision"]
    assert decision["function_reachability"]["evidence_id"] == receipt["evidence_id"]
    expected = "matched" if release_role == "affected" and report["function_reachability"]["status"] == "reachable" else "unknown"
    assert decision["rules"][0]["status"] == expected, decision
    return business
