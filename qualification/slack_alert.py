"""Capture the production Slack delivery in an isolated loopback TLS fixture."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import parse_qs, urlsplit


def seed_evaluation(database):
    project = "Storefront"
    source = "git+https://github.com/example/storefront.git"
    rows = []

    def match(name, advisory, versions, severity="Critical", path="/app/composer.lock", version="1.0.0"):
        rows.append({
            "vulnerability": {"id": advisory, "namespace": "github:language:php", "severity": severity,
                              "fix": {"state": "fixed", "versions": versions}},
            "artifact": {"name": name, "type": "php-composer", "version": version,
                         "purl": f"pkg:composer/{name}@{version}", "locations": [{"path": path}]},
            "match_types": ["exact-direct-match"], "direct_version_constraint": "< 2.0.0",
            "direct_package_name": name,
        })

    match("vendor/session", "CVE-2026-10001", ["1.0.1"])
    match("vendor/session", "CVE-2026-10002", ["1.0.2"])
    match("vendor/session", "CVE-2026-10001", ["1.0.1"])
    match("vendor/session", "CVE-2026-10003", ["1.1.0", "2.0.0"], severity="High")
    match("vendor/parser", "CVE-2026-10004", ["1.0.3"])
    match("vendor/http", "CVE-2026-10005", ["1.0.4"], path="/tools/composer.lock")
    match("vendor/extra", "CVE-2026-10006", ["1.0.5"], path="/scripts/composer.lock")
    match("vendor/utility", "CVE-2026-10007", ["1.0.6"], severity="Medium")
    match("vendor/cache", "CVE-2026-10008", ["1.0.7"], severity="Low")
    match("vendor/session", "CVE-2026-10009", ["1.1.1"], path="/tools/composer.lock", severity="High")
    match("vendor/session", "CVE-2026-10010", ["1.1.2"], version="1.1.0", severity="High")
    with sqlite3.connect(database) as db:
        db.execute("UPDATE targets SET name=?, source=? WHERE id=1", (project, source))
        db.execute("INSERT INTO targets (id,name,source) VALUES (2,'Other project','other-fixture')")
        osv_match = {"id": "GHSA-2222-3333-4444", "purl": "pkg:composer/vendor/session@1.0.0", "modified": "snapshot"}
        osv_id = db.execute(
            "INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(1,1,'OSV',?)",
            (json.dumps({"provider_report": {"findings": [osv_match]}}).encode(),)).lastrowid
        db.execute("INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?)", (osv_id, json.dumps({
            "advisories": [{"advisory": osv_match | {"aliases": ["CVE-2026-10002"]},
                            "assessment": {"priority": "p0", "cvss": 9.2}}]
        }).encode()))
        report = {"status": "provider_report", "provider_report": {
            "provider": "grype", "provider_version": "fixture", "distro": None,
            "database": {"schema_version": "6", "built": "2026-01-01T00:00:00Z"},
            "coverage": {"inventory_components": 6, "provider_matches": len(rows), "provider_ignored_matches": 0},
            "findings": rows,
        }}
        scan = db.execute(
            "INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(1,1,'grype',?)",
            (json.dumps(report).encode(),)).lastrowid
        evaluation = db.execute("INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?)", (scan, b"{}")).lastrowid
        db.execute("INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?)", (scan, b"{}"))
    return evaluation


def capture(binary, output, baseline, dashboard):
    assert socket.gethostbyname("hooks.slack.com") == "127.0.0.1"
    with TemporaryDirectory() as directory:
        root = Path(directory)
        ca, ca_key, csr, cert, key = [root / name for name in ("ca.pem", "ca.key", "request", "cert.pem", "server.key")]

        def openssl(*args):
            subprocess.run(["openssl", *args], check=True, capture_output=True)

        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=ASE fixture CA",
                "-keyout", ca_key, "-out", ca, "-addext", "basicConstraints=critical,CA:TRUE")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=hooks.slack.com",
                "-keyout", key, "-out", csr)
        extensions = root / "extensions"
        extensions.write_text("extendedKeyUsage=serverAuth\nsubjectAltName=DNS:hooks.slack.com")
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
                "-out", cert, "-days", "1", "-extfile", extensions)
        profile = root / "fixture.toml"
        profile.write_text('[notifications.slack]\nprovider="slack"\nallowed_host="hooks.slack.com"\n'
                           'endpoint_env="FIXTURE_SLACK"\ninclude_findings=true\n'
                           + ("" if baseline else f'dashboard_base_url="{dashboard}"\n'))
        env = os.environ | {"SSL_CERT_FILE": str(ca), "NO_PROXY": "*", "no_proxy": "*",
                            "FIXTURE_SLACK": "https://hooks.slack.com/local-fixture"}

        def run(*args):
            result = subprocess.run([binary, "--config", profile, *args], cwd=root, env=env,
                                    capture_output=True, timeout=30)
            assert result.returncode == 0, (args, result.stdout, result.stderr)
            return json.loads(result.stdout)

        run("add", "fixture", "--version", "1")
        evaluation = seed_evaluation(root / "ase.db")
        run("notify", "enqueue", "--evaluation", str(evaluation), "--destination", "slack")
        received = []

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                assert self.path == "/local-fixture"
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_):
                pass

        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        with ThreadingHTTPServer(("127.0.0.1", 443), Receiver) as receiver:
            receiver.socket = tls.wrap_socket(receiver.socket, server_side=True)
            Thread(target=receiver.serve_forever, daemon=True).start()
            run("notify", "deliver", "--destination", "slack", "--allow-notification-delivery")
            receiver.shutdown()
        payload, = received
        if not baseline:
            blocks = payload["blocks"]
            assert [block["type"] for block in blocks] == [
                "header", "section", "section", "section", "section", "section", "context", "context"
            ]
            assert blocks[0]["text"]["text"] == "Storefront"
            assert blocks[1]["text"]["text"] == (
                "6 critical matches (5 advisories, 4 identified packages) · 3 high matches · 1 medium match · 1 low match"
            )
            review = re.fullmatch(r"\*<([^<>]+)\|Review all critical matches>\*", blocks[2]["text"]["text"])
            assert review is not None
            assert parse_qs(urlsplit(review[1]).query) == {
                "target": ["1"], "evaluation": [str(evaluation)], "critical": ["1"]
            }
            grouped = blocks[3]["text"]["text"]
            assert grouped.startswith("*vendor/session 1.0.0* · 3 critical · 4 total matches · 3 advisories")
            assert "Reported fixes vary" in grouped
            assert "Reported fix 1.0." not in grouped
            assert "Evidence (all severities):" in payload["text"]
            assert parse_qs(urlsplit(re.search(r"<([^<>]+)\|Evidence \(all severities\)>", grouped)[1]).query)["group"] == ["2"]
            assert "Advisory>" in blocks[4]["text"]["text"] and "finding=5" in blocks[4]["text"]["text"]
            assert payload["text"].count("app/composer.lock") == 1
            assert "vendor/utility" not in payload["text"] and "vendor/extra" not in payload["text"]
        output.write_text(json.dumps(payload, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--dashboard", default="https://audit.example.test/")
    args = parser.parse_args()
    capture(args.ase.resolve(), args.output.resolve(), args.baseline, args.dashboard)
