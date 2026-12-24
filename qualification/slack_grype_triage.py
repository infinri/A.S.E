"""Capture production Grype Slack payloads using a network-disabled container."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen

BASE = "http://127.0.0.1:18787/"
OPERATOR = "ase-synthetic-webhook-fixture-operator-credential"
AUDITOR = "ase-synthetic-webhook-fixture-project-credential"
REVISION = "f299b52f39486275a9e6483b60a410e06520c538"
IDS = ["CVE-2020-8203", "CVE-2021-23337", "CVE-2020-28500", "CVE-2021-44228",
       "CVE-2021-45046", "CVE-2023-45857", "CVE-2024-21538", "CVE-2022-25883"]


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def fixture_inventory(path, remote):
    subject = {"type": "application", "name": "https://github.com/lodash/lodash.git" if remote
               else "local-fixture", "bom-ref": "root"}
    if remote:
        subject["version"] = REVISION
    components = []
    for i in range(7 if remote else 1):
        name = f"fixture-package-{i + 1}"
        components.append({"type": "library", "name": name, "version": "1.0.0",
                           "purl": f"pkg:npm/{name}@1.0.0", "bom-ref": name})
    if remote:
        components.append({"type": "library", "name": "react", "version": "18.3.1",
                           "purl": "pkg:npm/react@18.3.1", "bom-ref": "fixture-framework"})
    dependencies = [{"ref": "root", "dependsOn": [c["bom-ref"] for c in components if c["name"] != "fixture-package-2"]}]
    if remote:
        dependencies.append({"ref": "fixture-package-1", "dependsOn": ["fixture-package-2"]})
        components.append({"type": "library", "name": "sample-only", "purl": "pkg:npm/sample-only@1.0.0",
                           "version": "1.0.0", "bom-ref": "test-data",
                           "properties": [{"name": "syft:location:0:path",
                                           "value": "/dev/tests/testsuite/_files/sample/package-lock.json"}]})
    write_json(path, {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                      "metadata": {"component": subject}, "components": components, "dependencies": dependencies})
    return components


def scanner_match(component, advisory, path, fixed, severity="Critical"):
    name, purl = component["name"], component["purl"]
    namespace = "github:language:javascript"
    return {"vulnerability": {"id": advisory, "namespace": namespace, "severity": severity,
                              "fix": {"state": "fixed" if fixed else "unknown", "versions": [fixed] if fixed else []}},
            "artifact": {"name": name, "type": "npm", "version": "1.0.0", "purl": purl,
                         "locations": [{"path": path}]},
            "matchDetails": [{"type": "exact-direct-match", "found": {"vulnerabilityID": advisory},
                              "searchedBy": {"namespace": namespace, "package": {"name": name, "version": "1.0.0"}}}]}


def seed_risk(database, component):
    with sqlite3.connect(database) as conn:
        snapshot, observation = conn.execute(
            "SELECT o.snapshot_id, h.observation_id FROM inventory_heads h "
            "JOIN inventory_observations o ON o.id=h.observation_id WHERE h.target_id=1"
        ).fetchone()
        advisory = "GHSA-2222-3333-4444"
        purl = component["purl"]
        modified = "2026-01-01T00:00:00Z"
        scan = conn.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,'OSV',?)",
            (snapshot, observation, json.dumps({"provider_report": {
                "findings": [{"id": advisory, "purl": purl, "modified": modified}]}}).encode())).lastrowid
        conn.execute("INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?)", (scan, json.dumps({
            "advisories": [{"advisory": {"id": advisory, "modified": modified, "aliases": [IDS[6]]},
                            "package_policies": {purl: {"assessment": {"priority": "p0"}}}}]
        }).encode()))
        selector = sha256((IDS[6] + "\0" + purl).encode()).digest()
        conn.execute("INSERT INTO java_reachability(observation_id,selector_digest,recorded_at,report) VALUES(?,?,?,?)",
                     (observation, selector, int(time.time()), json.dumps(
                         {"observation": observation, "function_reachability": {"status": "reachable"}}
                     ).encode()))


def capture(binary, root, outputs, database_copy):
    assert socket.gethostbyname("hooks.slack.com") == "127.0.0.1", "use the isolated fixture network"
    remote = fixture_inventory(root / "remote.json", True)
    local = fixture_inventory(root / "local.json", False)
    matches = [scanner_match(component, IDS[i], "/package.json", "2.0.0" if i % 2 == 0 else None)
               for i, component in enumerate(remote[:7])]
    matches.append(scanner_match(remote[6], IDS[6], "/fixtures/package-lock.json", "2.0.0"))
    matches.append(scanner_match(remote[0], IDS[7], "/package.json", None, "High"))
    fixture_match = scanner_match(remote[-1], "FIXTURE-SAMPLE", "/dev/tests/testsuite/_files/sample/package-lock.json", None)
    db_file = root / "grype-cache" / "6" / "vulnerability.db"
    db_file.parent.mkdir(parents=True)
    db_file.touch()
    catalog_time = datetime.now(timezone.utc) - timedelta(minutes=1)
    status = {"schemaVersion": "6", "built": catalog_time.isoformat(),
              "path": str(db_file), "valid": True}
    descriptor = {"name": "grype", "version": "fixture", "db": {"status": status},
                  "configuration": {"check-for-app-update": False, "externalSources": {"enable": False},
                                    "db": {"auto-update": False, "require-update-check": False,
                                           "validate-by-hash-on-start": True, "validate-age": True}}}
    scanner = root / "grype-fixture"
    scanner.write_text(f"#!{sys.executable}\n" + """import json, sys
from pathlib import Path
status = STATUS
descriptor = DESCRIPTOR
matches = MATCHES
cycle = Path(status['path']).parents[2] / 'scan-cycle.json'
if cycle.exists():
    update = json.loads(cycle.read_text())
    status['built'] = update['built']
    matches['remote'] = update['remote']
descriptor['db']['status'] = status
if sys.argv[1] == 'db':
    print(json.dumps(status))
else:
    bom = json.loads(Path(sys.argv[1].removeprefix('sbom:')).read_text())
    case = 'remote' if bom['metadata']['component']['name'].startswith('https://') else 'local'
    print(json.dumps({'descriptor': descriptor, 'matches': matches[case]}))
""".replace("STATUS", repr(status)).replace("DESCRIPTOR", repr(descriptor)).replace("MATCHES", repr({
        "remote": matches, "local": [scanner_match(local[0], IDS[0], "/package-lock.json", None)]
    })))
    scanner.chmod(0o700)
    config = root / "ase.toml"
    config.write_text(f"""
[providers.grype]
executable = "{scanner}"
sha256 = "{sha256(scanner.read_bytes()).hexdigest()}"
db_cache = "{db_file.parent.parent}"

[worker]
trusted_local_providers = true

[notifications.security]
provider = "slack"
endpoint_env = "ASE_CAPTURE_WEBHOOK"
allowed_host = "hooks.slack.com"
dashboard_base_url = "{BASE}"

[notification_routes.fixture]
grype_summary = ["security"]
""")
    env = dict(os.environ, NO_PROXY="*", no_proxy="*", ASE_CAPTURE_WEBHOOK="https://hooks.slack.com/fixture",
               ASE_API_TOKEN=OPERATOR, ASE_FIXTURE_PROJECT_TOKEN=AUDITOR,
               ASE_PROJECT_ACCOUNTS=str(root / "accounts.json"), SSL_CERT_FILE=str(root / "ca.pem"))
    write_json(root / "accounts.json", [{"name": "triage", "token_env": "ASE_FIXTURE_PROJECT_TOKEN", "targets": [1]}])
    env.pop("ASE_DATABASE_URL", None)
    captured = []

    class SlackReceiver(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.path == "/fixture"
            assert self.headers["Idempotency-Key"]
            captured.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_):
            pass

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=ASE fixture CA",
            "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=hooks.slack.com", "-keyout", "server.key", "-out", "request")
    (root / "extensions").write_text("extendedKeyUsage=serverAuth\nsubjectAltName=DNS:hooks.slack.com\n")
    openssl("x509", "-req", "-in", "request", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-out", "cert.pem", "-days", "1", "-extfile", "extensions")
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_context.load_cert_chain(root / "cert.pem", root / "server.key")
    command = [binary, "--config", config]

    def cli(*args):
        result = subprocess.run([*command, *args], env=env, cwd=root, text=True, capture_output=True, timeout=45)
        assert result.returncode == 0, (args, result.stderr, result.stdout)
        return result.stdout

    cli("add", "github:lodash/lodash", "--name", "Storefront API (fixture)", "--owner", "fixture")
    checkout = root / "checkout"
    checkout.mkdir()
    cli("add", str(checkout), "--name", "Local checkout (fixture)", "--owner", "fixture")
    cli("import", "remote.json", "--target", "1", "--context", "deployed")
    cli("import", "local.json", "--target", "2")
    seed_risk(root / "ase.db", remote[6])
    for target in ("1", "2"):
        cli("schedule", "set", "--target", target, "--every-seconds", "300", "--scan-grype")
    with ThreadingHTTPServer(("127.0.0.1", 443), SlackReceiver) as server:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            cli("start", "--once", "--deliver-to", "security")
            assert len(captured) == 2, captured
            first_deliveries = captured.copy()
            severity_update = deepcopy(matches)
            severity_update[1]["vulnerability"]["severity"] = "High"
            fix_update = deepcopy(severity_update)
            fix_update[1]["vulnerability"]["fix"] = {"state": "fixed", "versions": ["2.0.0"]}
            for index, (report, expected) in enumerate((
                (matches, None),
                (severity_update, "severity changed"),
                (fix_update, "new fix available"),
                (fix_update + [fixture_match], None),
            ), start=1):
                write_json(root / "scan-cycle.json", {
                    "built": (catalog_time + timedelta(seconds=index)).isoformat(), "remote": report,
                })
                for target in ("1", "2"):
                    cli("schedule", "set", "--target", target, "--every-seconds", "300", "--scan-grype")
                count = len(captured)
                cli("start", "--once", "--deliver-to", "security")
                assert len(captured) - count == int(expected is not None), (index, captured[count:])
                if expected:
                    payload = captured[-1]
                    assert expected in payload["text"], payload
                    assert all(advisory not in payload["text"] for advisory in IDS), payload
                    assert "0 newly detected security advisories" in payload["text"], payload
        finally:
            server.shutdown()
    first, local_payload = sorted(first_deliveries, key=lambda payload: "Storefront" not in payload["text"])
    assert next(block["text"]["text"] for block in first["blocks"] if block["type"] == "header") == "Vulnerability assessment summary"
    sections = [block["text"]["text"] for block in first["blocks"] if block["type"] == "section" and "text" in block]
    assert "*Storefront API (fixture)*" in sections
    assert "*Security findings (matches)*\n8 critical · 1 high" in sections
    assert "*What changed*\nFirst comparable assessment for this project." in sections
    assert "*What needs attention*\n7 critical security advisories across 7 identified software packages." in sections
    assert any(section.startswith("*Recommended action*\nConfirm whether the affected software is used in production")
               for section in sections)
    assert any("Review critical findings" in section and "View complete assessment" in section for section in sections)
    for payload in (first, local_payload):
        assert all(detail not in payload["text"] for detail in ("CVE-", "composer.lock", "package-lock.json", "Evaluation #"))
        assert "A.S.E. by Infinri" in payload["text"]
        assert payload["unfurl_links"] is False and payload["unfurl_media"] is False
    write_json(outputs / "captured-slack.json", [first, local_payload])
    write_json(outputs / "captured-change-alerts.json", captured[2:])
    with subprocess.Popen([*command, "serve", "--port", "18787"], env=env, cwd=root,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as dashboard:
        try:
            for _ in range(100):
                try:
                    with urlopen(BASE, timeout=1) as page:
                        assert page.status == 200
                    break
                except OSError:
                    time.sleep(.05)
            else:
                raise AssertionError("fixture dashboard did not start")
            pages = verify_links(first, local_payload)
            with sqlite3.connect(root / "ase.db") as db:
                latest, = db.execute(
                    "SELECT MAX(e.id) FROM advisory_evaluations e JOIN provider_scans s ON s.id=e.scan_id "
                    "JOIN inventory_snapshots i ON i.id=s.snapshot_id WHERE s.provider='grype' AND i.target_id=1"
                ).fetchone()
            fixture_url = BASE + f"api/targets/1/grype-triage?evaluation={latest}&all=true"
            with urlopen(Request(fixture_url, headers={"Authorization": "Bearer " + OPERATOR}), timeout=5) as response:
                report = json.load(response)
            fixture, = [row for row in report["matches"] if row["advisory"] == "FIXTURE-SAMPLE"]
            assert fixture["applicability"] == "inactive_test_data", fixture
            review_url = BASE + f"api/targets/1/grype-triage?evaluation={latest}&severity=critical&review=true"
            with urlopen(Request(review_url, headers={"Authorization": "Bearer " + OPERATOR}), timeout=5) as response:
                review = json.load(response)
            assert review["match_count"] == review["counts"]["critical"] - 1
            assert all(row["advisory"] != "FIXTURE-SAMPLE" for row in review["matches"])
            render(outputs, [first, local_payload], pages)
            shutil.copyfile(root / "ase.db", database_copy)
        finally:
            dashboard.terminate()
    print("Verified the branded Slack summary, severity totals and two authenticated evidence links.")
    print("Severity and fix changes generated summaries. Repeated scans and fixture-only changes stayed quiet.")


def verify_links(first, local_payload):
    def fetch(target, query, token=OPERATOR, expected=200):
        url = BASE + f"api/targets/{target}/grype-triage?" + urlencode(query)
        request = Request(url, headers={"Authorization": "Bearer " + token} if token else {})
        try:
            with urlopen(request, timeout=5) as response:
                assert response.status == expected
                return json.load(response)
        except HTTPError as error:
            assert error.code == expected, (url, error.code, expected)

    pages = {}
    for payload in (first, local_payload):
        sections = "\n".join(block["text"]["text"] for block in payload["blocks"] if block["type"] == "section" and "text" in block)
        links = re.findall(r"<([^>]+)\|(Review critical findings|View complete assessment)>", sections)
        assert len(links) == 2
        for url, label in links:
            params = {key: value[0] for key, value in parse_qs(urlsplit(url).query).items()}
            target = params.pop("target")
            critical = params.pop("critical", None) == "1"
            review = params.pop("review", None) == "1"
            assert critical == (label == "Review critical findings")
            assert review == critical
            query = {**params, **({"severity": "critical"} if critical else {"all": "true"})}
            if review:
                query["review"] = "true"
            result = fetch(target, query)
            assert str(result["evaluation"]) == params["evaluation"]
            assert str(result["target"]) == target
            assert result["counts"]["critical"] == (8 if target == "1" else 1)
            assert result["severity"] == ("critical" if critical else None)
            assert len(result["matches"]) == (8 + int(not critical) if target == "1" else 1)
            if target == "1":
                primary = next(row for row in result["matches"] if row["id"] == 7)
                assert primary["priority"] == "p0" and primary["reachable"] is True
                assert primary["fixed_version"] == "2.0.0"
                assert primary["source_url"] == f"https://github.com/lodash/lodash/blob/{REVISION}/package.json"
                group = fetch(target, {**params, "severity": "critical", "finding": "7"})
                assert {row["id"] for row in group["matches"]} == {7, 8}
            fetch(target, query, token=None, expected=401)
            fetch(target, query, token=AUDITOR, expected=200 if target == "1" else 403)
            fetch("2" if target == "1" else "1", query, expected=404)
            pages[url] = result
    return pages


def render(outputs, payloads, pages):
    filenames = {url: f"evidence-{i}.html" for i, url in enumerate(pages, 1)}
    styles = """body{margin:40px auto;max-width:760px;padding:0 20px;background:#f4f6f9;color:#17243a;
    font:16px/1.55 system-ui}article{background:white;border:1px solid #d5deea;border-radius:12px;
    padding:24px;margin:20px 0}section{padding:10px 0;border-top:1px solid #e6ebf2}h1,h2{line-height:1.18}
    a{color:#145989}.review{display:inline-block;padding:8px 14px;background:#14685b;color:white;
    font-weight:600;border-radius:5px}pre{white-space:pre-wrap;overflow-wrap:anywhere}"""
    def document(title, body):
        return f'<!doctype html><html lang="en"><meta charset="utf-8"><title>{escape(title)}</title><style>{styles}</style>{body}</html>'

    def markup(value):
        output, position = [], 0
        for token in re.finditer(r"<([^>]+)\|([^>]+)>|\*([^*]+)\*", value):
            output.append(escape(value[position:token.start()]))
            if token[3]:
                output.append(f"<strong>{escape(token[3])}</strong>")
            else:
                output.append(f'<a href="{escape(filenames.get(token[1], token[1]), quote=True)}">{escape(token[2])}</a>')
            position = token.end()
        output.append(escape(value[position:]))
        return "".join(output).replace("\n", "<br>")

    cards = []
    for payload in payloads:
        blocks = []
        for block in payload["blocks"]:
            if block["type"] == "header":
                blocks.append(f'<h2>{escape(block["text"]["text"])}</h2>')
            elif block["type"] == "section":
                content = [field["text"] for field in block.get("fields", [])]
                if "text" in block:
                    content.insert(0, block["text"]["text"])
                blocks.append('<section>' + ''.join(f'<div>{markup(value)}</div>' for value in content) + '</section>')
            elif block["type"] == "divider":
                blocks.append("<hr>")
            elif block["type"] == "context":
                blocks.append(f'<footer>{escape(block["elements"][0]["text"])}</footer>')
        cards.append("<article>" + "".join(blocks) + "</article>")
    (outputs / "slack-triage.html").write_text(document("A.S.E. Slack triage preview",
        "<h1>A.S.E. Slack triage preview</h1><p>Captured Block Kit messages from synthetic scans.</p>" + "".join(cards)))
    for url, data in pages.items():
        title = f'{data["project"]} · Scan #{data["scan"]} · Evaluation #{data["evaluation"]}'
        rows = "".join(f'<article><h2>{escape(row["advisory"])} · {escape(row["package"])}</h2>'
                       f'<pre>{escape(json.dumps(row, indent=2))}</pre></article>' for row in data["matches"])
        (outputs / filenames[url]).write_text(document(title, f'<p><a href="slack-triage.html">Back to the alert</a></p>'
            f'<h1>{escape(title)}</h1><p>Authenticated fixture evidence captured from A.S.E.</p>{rows}'))


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        capture(Path(sys.argv[1]).resolve(), Path(directory), Path(sys.argv[2]), Path(sys.argv[3]))
