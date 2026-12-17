"""Qualify all notification transports in a network-disabled container with loopback aliases."""
import argparse
from collections import defaultdict
from email import message_from_bytes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import socket
from socketserver import StreamRequestHandler, ThreadingTCPServer
import sqlite3
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time


def qualify(binary, root, outputs=None, interrupted_destination="webhook"):
    hosts = {"slack": "hooks.slack.com", "teams": "teams.test", "webhook": "audit.test", "email": "smtp.test"}
    assert all(socket.gethostbyname(host) == "127.0.0.1" for host in hosts.values())
    ca, ca_key, csr, cert, key = [root / name for name in ("ca.pem", "ca.key", "request", "cert.pem", "server.key")]
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=ASE fixture CA",
            "-keyout", ca_key, "-out", ca, "-addext", "basicConstraints=critical,CA:TRUE")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=ASE fixture", "-keyout", key, "-out", csr)
    extensions = root / "extensions"
    extensions.write_text("extendedKeyUsage=serverAuth\nsubjectAltName=" + ",".join("DNS:" + h for h in hosts.values()))
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
            "-out", cert, "-days", "1", "-extfile", extensions)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    received = defaultdict(list)
    accepted, release = Event(), Event()

    class Webhook(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            destination = self.path.removeprefix("/")
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received[destination].append((self.headers["Idempotency-Key"], body))
            if destination == "interrupted" and len(received[destination]) == 1:
                accepted.set()
                release.wait(20)
                self.close_connection = True
                return
            retry = destination == "webhook" and len(received[destination]) == 1
            self.send_response(429 if retry else 200)
            self.send_header("Content-Length", "2")
            if retry:
                self.send_header("Retry-After", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    class Relay(StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 smtp.test fixture\r\n")
            while line := self.rfile.readline():
                verb = line.split()[0].upper()
                if verb == b"EHLO":
                    response = b"250-smtp.test\r\n250 AUTH PLAIN"
                elif verb == b"AUTH":
                    response = b"235 authenticated"
                elif verb == b"DATA":
                    self.wfile.write(b"354 Send message\r\n")
                    body = b"".join(iter(self.rfile.readline, b".\r\n"))
                    received["email"].append(message_from_bytes(body))
                    response = b"250 queued"
                elif verb == b"QUIT":
                    self.wfile.write(b"221 closing\r\n")
                    return
                else:
                    response = b"250 OK"
                self.wfile.write(response + b"\r\n")

    env = dict(os.environ, SSL_CERT_FILE=str(ca), NO_PROXY="*", no_proxy="*", FIXTURE_USER="demo", FIXTURE_PASSWORD="demo")
    base = "http://127.0.0.1:18788/"
    env["ASE_API_TOKEN"] = secrets.token_urlsafe(32)
    profile = root / "fixture.toml"
    with profile.open("w") as file:
        for name, host in hosts.items():
            print(f'[notifications.{name}]\nprovider = "{name}"', file=file)
            if name == "email":
                print('smtp_host="smtp.test"\ntls="implicit"\nfrom="fixture@example.test"\nto="inbox@example.test"\n'
                      'username_env="FIXTURE_USER"\npassword_env="FIXTURE_PASSWORD"', file=file)
            else:
                variable = "FIXTURE_" + name.upper()
                env[variable] = f"https://{host}/{name}"
                print(f'allowed_host="{host}"\nendpoint_env="{variable}"\ninclude_findings=true', file=file)
                if name == "slack":
                    print(f'dashboard_base_url="{base}"', file=file)
    def run(*args, success=True):
        result = subprocess.run([binary, "--config", profile, *args], cwd=root, env=env, capture_output=True, timeout=45)
        assert (result.returncode == 0) == success, (args, result.stdout, result.stderr)
        return json.loads(result.stdout)

    run("add", "fixture", "--version", "1")
    with sqlite3.connect(root / "ase.db") as db:
        db.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(1,1,'OSV',?)",
                   (json.dumps({"status": "queried", "coverage": {"package_queries": 0, "skipped": []},
                                "provider_report": {"findings": []}}).encode(),))
    prior = run("evaluate", "--target", "1", "--allow-advisory-lookup")["evaluation_id"]
    evaluation = str(run("evaluate", "--target", "1", "--allow-advisory-lookup")["evaluation_id"])
    destinations = [arg for name in hosts for arg in ("--destination", name)]
    queue = ["notify", "enqueue", "--evaluation", evaluation, *destinations]
    queued = run(*queue)
    with sqlite3.connect(root / "ase.db") as db:
        now = int(time.time())
        db.execute("UPDATE advisory_evaluations SET report=? WHERE id=?",
                   (json.dumps({"observed_at_unix_seconds": now - 60,
                                "advisories": [{"advisory": {"id": "DETECTED-BEFORE"}}]}).encode(), prior))
        report = {"observed_at_unix_seconds": now, "advisories": []}
        from datetime import datetime, timezone
        for name, delay in (("PREVIOUSLY-PUBLISHED", 90), ("NEWLY-PUBLISHED", 30),
                            ("PUBLICATION-UNKNOWN", None), ("DETECTED-BEFORE", None)):
            advisory = {"id": name}
            if delay:
                advisory["published"] = datetime.fromtimestamp(now - delay, timezone.utc).isoformat()
            report["advisories"].append({"advisory": advisory})
        db.execute("UPDATE advisory_evaluations SET report=? WHERE id=?",
                   (json.dumps(report).encode(), evaluation))
        changes = [{"advisory": entry["advisory"]["id"], "purl": None, "reasons": ["discovered"]}
                   for entry in report["advisories"]]
        db.execute("UPDATE notification_deliveries SET change_report=? WHERE evaluation_id=? AND destination='slack'",
                   (json.dumps(changes).encode(), evaluation))
    deliver = ["notify", "deliver", *destinations, "--allow-notification-delivery"]
    with ThreadingHTTPServer(("127.0.0.1", 443), Webhook) as web, ThreadingTCPServer(("127.0.0.1", 465), Relay) as relay:
        for server in [web, relay]:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            Thread(target=server.serve_forever, daemon=True).start()
        run(*deliver, success=False)
        rows = {row["destination"]: row for row in run("notify", "status", "--evaluation", evaluation)}
        assert {name: row["state"] for name, row in rows.items()} == {
            "email": "delivered", "slack": "delivered", "teams": "delivered", "webhook": "retry_wait"}, rows
        assert not run(*deliver)["attempts"]
        delay = max(0, rows["webhook"]["next_attempt_at"] - time.time() + 0.2)
        assert delay <= 120
        time.sleep(delay)
        attempts = run(*deliver)["attempts"]
        assert len(attempts) == 1 and attempts[0]["destination"] == "webhook"
        assert run(*queue) == queued
        final = run("notify", "status", "--evaluation", evaluation)
        assert all(row["state"] == "delivered" and row["attempts"] == (2 if row["destination"] == "webhook" else 1)
                   for row in final)
        assert len(received["slack"]) == len(received["teams"]) == len(received["email"]) == 1
        assert len(received["webhook"]) == 2 and received["webhook"][0] == received["webhook"][1]
        assert received["webhook"][0][0] and received["webhook"][0][1]["evaluation_id"] == int(evaluation)
        assert "Security assessment available for review" in received["slack"][0][1]["text"]
        assert "3 security advisories newly detected for this project" in received["slack"][0][1]["text"]
        assert "1 previously detected advisory now meets the notification criteria" in received["slack"][0][1]["text"]
        assert "1 published since the previous assessment · 1 already published" in received["slack"][0][1]["text"]
        assert "1 with unverified publication timing" in received["slack"][0][1]["text"]
        assert received["teams"][0][1]["attachments"][0]["content"]["type"] == "AdaptiveCard"
        assert received["email"][0]["To"] == "inbox@example.test" and received["email"][0]["Message-ID"]
        # The lifecycle fixture exercises verification. Replay its persisted
        # evidence shape here to exercise every transport through its real client.
        with sqlite3.connect(root / "ase.db") as db:
            db.execute("PRAGMA foreign_keys=ON")
            scan, = db.execute("SELECT scan_id FROM advisory_evaluations WHERE id=?", (evaluation,)).fetchone()
            occurrence = db.execute(
                "INSERT INTO advisory_occurrences(target_id,provider,purl,advisory_id,state,"
                "first_evaluation_id,last_match_evaluation_id,state_evaluation_id) "
                "VALUES (1,'OSV','pkg:npm/fixture@1.0.0','FIXTURE-1','observed',?,?,?)", (evaluation,) * 3
            ).lastrowid
            remediation = db.execute(
                "INSERT INTO advisory_remediations(occurrence_id,package_key,affected_evaluation_id,"
                "fixed_scan_id,advisory_modified,fixed_purls) VALUES (?,'npm:0:fixture',?,?,'fixture',?)",
                (occurrence, evaluation, scan, b'["pkg:npm/fixture@2.0.0"]'),
            ).lastrowid
            db.executemany(
                "INSERT INTO notification_deliveries(evaluation_id,destination,remediation_id,queued_at,next_attempt_at)"
                " VALUES (?,?,?,unixepoch(),unixepoch())",
                [(evaluation, name, remediation) for name in hosts],
            )
        confirmation = run(*deliver)["attempts"]
        assert len(confirmation) == 4 and all(row["kind"] == "verified_remediation"
                                              and row["status"] == "delivered" for row in confirmation)
        assert not run(*deliver)["attempts"]
        _, payload = received["webhook"][-1]
        assert payload == {"type": "ase.remediation.verified", "schema_version": 1, "target_id": 1,
                           "evaluation_id": int(evaluation), "remediation_id": remediation,
                           "advisory": "FIXTURE-1", "affected_purl": "pkg:npm/fixture@1.0.0",
                           "fixed_purls": ["pkg:npm/fixture@2.0.0"]}
        assert "Verified remediation" in received["slack"][-1][1]["text"]
        messages = [payload for _, payload in received["slack"]]
        browser_targets = ["Saved evaluation records", "Verification history"]
        links = [re.search(r"<([^>]+)\|View (?:technical report|verification evidence)>",
                           "\n".join(block["text"]["text"] for block in payload["blocks"] if block["type"] == "section"))[1]
                 for payload in messages]
        for payload in messages:
            assert payload["blocks"][0]["text"]["text"] == "Security update: fixture"
            assert all(secret not in payload["text"] for secret in
                       ("FIXTURE-1", "PREVIOUSLY-PUBLISHED", "NEWLY-PUBLISHED", "pkg:npm", "Scan #", "Evaluation #"))
        if outputs:
            from slack_grype_triage import render
            from playwright.sync_api import expect, sync_playwright
            env["ASE_BROWSER_AUTH_DB"] = str(root / "browser-auth.db")
            password = secrets.token_urlsafe(30)
            command = [binary, "--config", profile]
            subprocess.run(command + ["auth", "init", "--username", "fixture-operator"], cwd=root, env=env,
                           input=password + "\n", text=True, capture_output=True, check=True, timeout=30)
            render(outputs, messages, {})
            (outputs / "captured-slack.json").write_text(json.dumps(messages, indent=2) + "\n")
            with subprocess.Popen(command + ["serve", "--port", "18788"], cwd=root, env=env, text=True,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as dashboard:
                try:
                    assert "18788" in dashboard.stderr.readline()
                    with sync_playwright() as playwright:
                        browser = playwright.chromium.launch(executable_path=os.environ.get("ASE_FIXTURE_CHROMIUM"))
                        page = browser.new_page()
                        page.goto(base)
                        login = page.locator("#login")
                        login.get_by_label("Username or email").fill("fixture-operator")
                        login.get_by_label("Password", exact=True).fill(password)
                        with page.expect_response(lambda response: response.url.endswith("/api/auth/login")) as signed_in:
                            login.get_by_role("button", name="Sign in", exact=True).click()
                        assert signed_in.value.status == 204, (signed_in.value.status, page.locator("#status").inner_text())
                        page.locator("#workspace").wait_for()
                        for index, (url, heading) in enumerate(zip(links, browser_targets), 1):
                            page.goto(url)
                            expect(page.get_by_text(heading, exact=True)).to_be_visible()
                            page.screenshot(path=outputs / f"dashboard-{index}.png", full_page=True)
                        expect(page.get_by_text("pkg:npm/fixture@2.0.0", exact=True)).to_be_visible()
                        page.goto((outputs / "slack-triage.html").as_uri())
                        expect(page.get_by_role("heading", name="Security update: fixture")).to_have_count(2)
                        page.screenshot(path=outputs / "slack-alerts.png", full_page=True)
                        browser.close()
                finally:
                    dashboard.terminate()
                    dashboard.wait(timeout=15)
        assert "pkg:npm/fixture@2.0.0" in received["teams"][-1][1]["attachments"][0]["content"]["body"][0]["text"]
        assert "verified remediation" in received["email"][-1]["Subject"]
        assert received["email"][-1]["Message-ID"] != received["email"][0]["Message-ID"]
        # Kill a separate sender after the receiver records the request and before it replies.
        second = str(run("evaluate", "--target", "1", "--allow-advisory-lookup")["evaluation_id"])
        run("notify", "enqueue", "--evaluation", second, "--destination", interrupted_destination)
        host = hosts[interrupted_destination]
        env["FIXTURE_" + interrupted_destination.upper()] = f"https://{host}/interrupted"
        retry = ["notify", "deliver", "--destination", interrupted_destination, "--allow-notification-delivery"]
        with subprocess.Popen([binary, "--config", profile, *retry], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as sender:
            try:
                assert accepted.wait(15)
            finally:
                sender.kill()
                sender.wait()
                release.set()
        row, = run("notify", "status", "--evaluation", second)
        assert row["state"] == "leased" and row["attempts"] == 1 and not run(*retry)["attempts"]
        delay = max(0, row["lease_expires_at"] - time.time() + 0.2)
        assert delay <= 121
        time.sleep(delay)
        run(*retry)
        row, = run("notify", "status", "--evaluation", second)
        assert row["state"] == "delivered" and row["attempts"] == 2
        assert len(received["interrupted"]) == 2 and received["interrupted"][0] == received["interrupted"][1]
        assert received["interrupted"][0][0]
        web.shutdown()
        relay.shutdown()
    print("Four advisory and four verified-remediation deliveries accepted. HTTPS retried with the same key "
          "after worker restart. An interrupted sender was reclaimed after lease expiry.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("outputs", nargs="?", type=Path)
    parser.add_argument("--interrupt", choices=("webhook", "slack"), default="webhook")
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        qualify(args.binary.resolve(), Path(directory), args.outputs.resolve() if args.outputs else None, args.interrupt)
