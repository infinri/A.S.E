"""Qualify all notification transports in a network-disabled container with loopback aliases."""
import argparse
from base64 import b64encode
from collections import defaultdict
from email import message_from_bytes, policy
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
from select import select
import socket
from socketserver import StreamRequestHandler, ThreadingTCPServer
import sqlite3
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time
from urllib.parse import parse_qs, urlsplit


def qualify_recovery(binary, root, profile, env, received, delivered, legacy, capture):
    recipient = "operator@example.test"
    password = secrets.token_urlsafe(24)
    env = env | {"ASE_BROWSER_AUTH_DB": str(root / "auth.db")}
    command = [binary, "--config", profile]
    subprocess.run(command + ["init"], cwd=root, env=env, stdout=subprocess.DEVNULL, check=True, timeout=15)
    subprocess.run(command + ["auth", "init", "--username", "admin", "--email", recipient],
                   cwd=root, env=env, stdout=subprocess.DEVNULL, input=password, text=True, check=True, timeout=15)
    with subprocess.Popen(command + ["serve", "--port", "0"], cwd=root, env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as dashboard:
        try:
            assert select([dashboard.stderr], [], [], 10)[0], "dashboard startup timed out"
            origin = dashboard.stderr.readline().decode().strip().removeprefix("A.S.E. dashboard listening at ")
            assert re.fullmatch(r"http://127\.0\.0\.1:\d+", origin), origin
            port = int(origin.rsplit(":", 1)[1])

            def request(login):
                connection = HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    connection.request("POST", "/api/auth/request-password-recovery", json.dumps({"login": login}),
                                       {"Content-Type": "application/json", "Origin": origin})
                    with connection.getresponse() as response:
                        return response.status, response.read()
                finally:
                    connection.close()

            assert request("admin") == (204, b"")
            assert select([dashboard.stderr], [], [], 10)[0], "relay refusal was not reported"
            assert b"could not deliver a password recovery email" in dashboard.stderr.readline()
            assert not received
            assert request("unknown-account") == (204, b"")
            assert request(recipient) == (204, b"")
            assert delivered.wait(10), "recovery retry did not reach the relay"
            message, = received
            assert message["To"] == recipient
            plain = next(part for part in message.walk() if part.get_content_type() == "text/plain")
            assert re.search(re.escape(origin) + r"/#reset=[a-f0-9]{64}", plain.get_payload(decode=True).decode())
            if not legacy:
                html = verify_branded_email(message)
                assert re.search(re.escape(origin) + r"/#reset=[a-f0-9]{64}", html), "recovery link missing in HTML"
            if capture:
                capture_email(capture, "password-recovery", message, redact_recovery=True)
        finally:
            dashboard.terminate()
            dashboard.wait(timeout=5)
    print("Password recovery accepted after a temporary SMTP refusal, with a neutral dashboard response.")


def qualify(binary, root, outputs=None, interrupted_destination="webhook", metrics=None,
            foreground_outage=False, recovery_only=False, capture=None, legacy=False, previous_branding=False):
    hosts = {"slack": "hooks.slack.com", "teams": "teams.test", "webhook": "audit.test", "email": "smtp.test"}
    providers = ("api.osv.dev", "api.first.org", "www.cisa.gov") if capture and not recovery_only else ()
    advisories = {
        "fixture-priority-p0": ("CVE-2099-9000101", "N"),
        "fixture-priority-p1": ("CVE-2099-9000102", "L"),
    }
    revision = "2025-01-01T00:00:00Z"
    if recovery_only:
        hosts = {"email": hosts["email"]}
    receiver_names = (*hosts.values(), *providers)
    assert all(socket.gethostbyname(host) == "127.0.0.1" for host in receiver_names)
    ca, ca_key, csr, cert, key = [root / name for name in ("ca.pem", "ca.key", "request", "cert.pem", "server.key")]
    def openssl(*args):
        return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=ASE fixture CA",
            "-keyout", ca_key, "-out", ca, "-addext", "basicConstraints=critical,CA:TRUE")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=ASE fixture", "-keyout", key, "-out", csr)
    extensions = root / "extensions"
    extensions.write_text("extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,"
                          + ",".join("DNS:" + h for h in receiver_names))
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
            "-out", cert, "-days", "1", "-extfile", extensions)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    received = defaultdict(list)
    receive_times = defaultdict(list)
    received_sizes = defaultdict(list)
    timings = {}
    accepted, release = Event(), Event()
    refused, recovery_delivered = Event(), Event()
    dashboard_address = ("127.0.0.1", 18788)
    dashboard_origin = "https://127.0.0.1"

    class Webhook(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply_json(self, value):
            body = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def dashboard(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            upstream = HTTPConnection(*dashboard_address, timeout=10)
            try:
                headers = {name: value for name, value in self.headers.items()
                           if name.lower() not in {"connection", "host"}}
                upstream.request(self.command, self.path, body=body or None, headers=headers)
                with upstream.getresponse() as response:
                    data = response.read()
                    self.send_response_only(response.status)
                    for name, value in response.getheaders():
                        if name.lower() not in {"connection", "content-length", "transfer-encoding"}:
                            self.send_header(name, value)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
            finally:
                upstream.close()

        def do_GET(self):
            host = self.headers.get("Host")
            if host == "api.osv.dev":
                advisory = self.path.removeprefix("/v1/vulns/")
                package, privileges = next((name, privileges) for name, (cve, privileges) in advisories.items()
                                           if cve == advisory)
                self.reply_json({
                    "id": advisory, "modified": revision, "summary": "Synthetic publisher advisory",
                    "severity": [{"type": "CVSS_V3", "score": f"CVSS:3.1/AV:N/AC:L/PR:{privileges}/UI:N/S:U/C:H/I:H/A:H"}],
                    "affected": [{"package": {"ecosystem": "npm", "name": package},
                                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
                })
            elif host == "api.first.org":
                cve, = parse_qs(urlsplit(self.path).query)["cve"]
                self.reply_json({"status-code": 200, "offset": 0, "total": 1,
                                 "data": [{"cve": cve, "epss": "0.95", "date": "2026-12-01"}]})
            elif host == "www.cisa.gov":
                self.reply_json({"catalogVersion": "fixture", "dateReleased": revision, "count": 1,
                                 "vulnerabilities": [{"cveID": advisories["fixture-priority-p0"][0]}]})
            elif outputs and host == "127.0.0.1":
                self.dashboard()
            else:
                self.send_error(404)

        def do_POST(self):
            if outputs and self.headers.get("Host") == "127.0.0.1":
                self.dashboard()
                return
            destination = self.path.removeprefix("/")
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if self.headers.get("Host") == "api.osv.dev":
                assert self.path == "/v1/querybatch"
                by_purl = {f"pkg:npm/{name}@1.0.0": cve for name, (cve, _) in advisories.items()}
                self.reply_json({"results": [
                    {"vulns": [{"id": cve, "modified": revision}]} if (cve := by_purl.get(query["package"]["purl"])) else {}
                    for query in json.loads(body)["queries"]]})
                return
            received[destination].append((self.headers["Idempotency-Key"], json.loads(body)))
            received_sizes[destination].append(len(body))
            receive_times[destination].append(time.perf_counter())
            if destination == "interrupted" and len(received[destination]) == 1:
                accepted.set()
                release.wait(20)
                self.close_connection = True
                return
            first = len(received[destination]) == 1
            retry = destination == "webhook" and first
            unavailable = destination == "outage" and first
            self.send_response(429 if retry else 503 if unavailable else 200)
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
                    if recovery_only and not refused.is_set():
                        refused.set()
                        response = b"451 temporary refusal"
                    else:
                        received["email"].append(message_from_bytes(body))
                        received_sizes["email"].append(len(body))
                        receive_times["email"].append(time.perf_counter())
                        response = b"250 queued"
                elif verb == b"QUIT":
                    self.wfile.write(b"221 closing\r\n")
                    return
                else:
                    response = b"250 OK"
                self.wfile.write(response + b"\r\n")
                if recovery_only and response == b"250 queued":
                    recovery_delivered.set()

    env = dict(os.environ, SSL_CERT_FILE=str(ca), NO_PROXY="*", no_proxy="*", FIXTURE_USER="demo", FIXTURE_PASSWORD="demo")
    base = dashboard_origin + "/" if outputs else "http://127.0.0.1:18788/"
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
                print(f'allowed_host="{host}"\nendpoint_env="{variable}"\ninclude_findings={str(name != "slack").lower()}', file=file)
                if name == "slack" or (name == "teams" and not legacy):
                    print(f'dashboard_base_url="{base}"', file=file)
        if not recovery_only:
            print(f'[notification_routes.fixture]\np1 = {json.dumps(list(hosts))}\nverified_remediation = {json.dumps(list(hosts))}', file=file)
    if recovery_only:
        with ThreadingTCPServer(("127.0.0.1", 465), Relay) as relay:
            relay.socket = tls.wrap_socket(relay.socket, server_side=True)
            Thread(target=relay.serve_forever, daemon=True).start()
            try:
                qualify_recovery(binary, root, profile, env, received["email"], recovery_delivered, legacy, capture)
            finally:
                relay.shutdown()
        return

    def run(*args, success=True, prefix=()):
        result = subprocess.run([*prefix, binary, "--config", profile, *args], cwd=root, env=env,
                                capture_output=True, timeout=45)
        assert (result.returncode == 0) == success, (args, result.stdout, result.stderr)
        return json.loads(result.stdout) if result.stdout else None

    def timed_delivery(label, *args, success=True):
        before = {name: len(values) for name, values in receive_times.items()}
        usage = root / "command-usage"
        timer = Path("/usr/bin/time")
        prefix = (timer, "-f", "%M %U %S", "-o", usage) if timer.exists() else ()
        started = time.perf_counter()
        result = run(*args, success=success, prefix=prefix)
        timings[label] = {
            "command_ms": (time.perf_counter() - started) * 1000,
            "receiver_ms": {name: [(value - started) * 1000 for value in values[before.get(name, 0):]]
                            for name, values in receive_times.items() if len(values) > before.get(name, 0)},
            "payload_bytes": {name: values[before.get(name, 0):] for name, values in received_sizes.items()
                              if len(values) > before.get(name, 0)},
        }
        if prefix:
            peak, user, system = usage.read_text().splitlines()[-1].split()
            timings[label].update(peak_rss_kib=int(peak), user_cpu_s=float(user), system_cpu_s=float(system))
        return result

    run("add", "fixture", "--version", "1")
    with sqlite3.connect(root / "ase.db") as db:
        db.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(1,1,'OSV',?)",
                   (json.dumps({"status": "queried", "coverage": {"package_queries": 0, "skipped": []},
                                "provider_report": {"findings": []}}).encode(),))
    prior = run("evaluate", "--target", "1", "--allow-advisory-lookup")["evaluation_id"]
    evaluation = str(run("evaluate", "--target", "1", "--allow-advisory-lookup")["evaluation_id"])
    destinations = [arg for name in hosts for arg in ("--destination", name)]
    queue = ["notify", "enqueue", "--evaluation", evaluation, *destinations]
    started = time.perf_counter()
    queued = run(*queue)
    timings["enqueue_ms"] = (time.perf_counter() - started) * 1000
    with sqlite3.connect(root / "ase.db") as db:
        now = int(time.time())
        db.execute("UPDATE advisory_evaluations SET report=? WHERE id=?",
                   (json.dumps({"observed_at_unix_seconds": now - 60,
                                "advisories": [{"advisory": {"id": "DETECTED-BEFORE"}}]}).encode(), prior))
        report = {"observed_at_unix_seconds": now, "advisories": [], "matched_packages_and_advisories": 4,
                  "match_coverage": {"status": "queried", "package_queries": 1, "skipped_components": 0}}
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
        timed_delivery("initial_delivery", *deliver, success=False)
        rows = {row["destination"]: row for row in run("notify", "status", "--evaluation", evaluation)}
        assert {name: row["state"] for name, row in rows.items()} == {
            "email": "delivered", "slack": "delivered", "teams": "delivered", "webhook": "retry_wait"}, rows
        assert not run(*deliver)["attempts"]
        delay = max(0, rows["webhook"]["next_attempt_at"] - time.time() + 0.2)
        assert delay <= 120
        time.sleep(delay)
        attempts = timed_delivery("rate_limit_retry", *deliver)["attempts"]
        assert len(attempts) == 1 and attempts[0]["destination"] == "webhook"
        assert run(*queue) == queued
        final = run("notify", "status", "--evaluation", evaluation)
        assert all(row["state"] == "delivered" and row["attempts"] == (2 if row["destination"] == "webhook" else 1)
                   for row in final)
        assert len(received["slack"]) == len(received["teams"]) == len(received["email"]) == 1
        assert len(received["webhook"]) == 2 and received["webhook"][0] == received["webhook"][1]
        assert received["webhook"][0][0] and received["webhook"][0][1]["evaluation_id"] == int(evaluation)
        timings["rate_limit_retry"]["retry_seconds"] = receive_times["webhook"][1] - receive_times["webhook"][0]
        assert ("Security assessment available for review" if legacy else "Security assessment recorded") in received["slack"][0][1]["text"]
        assert "3 security advisories newly detected for this project" in received["slack"][0][1]["text"]
        assert "1 previously detected advisory now meets the notification criteria" in received["slack"][0][1]["text"]
        assert "1 published since the previous assessment · 1 already published" in received["slack"][0][1]["text"]
        assert "1 with unverified publication timing" in received["slack"][0][1]["text"]
        assert received["teams"][0][1]["attachments"][0]["content"]["type"] == "AdaptiveCard"
        assert received["email"][0]["To"] == "inbox@example.test" and received["email"][0]["Message-ID"]
        from data_lifecycle import record
        from slack_grype_triage import scanner_match
        remediation_target = run("add", "fixture:remediation", "--name", "Synthetic remediation fixture",
                                 "--owner", "fixture")["id"]
        advisory = "CVE-2099-9000201"
        built = datetime.now(timezone.utc).isoformat()
        inventory_path = root / "remediation-inventory.json"

        def persist_grype(version, affected):
            package = {"type": "library", "name": "fixture-deb", "version": version, "bom-ref": "fixture-deb",
                       "purl": f"pkg:deb/debian/fixture-deb@{version}?arch=amd64&distro=debian-12"}
            record(inventory_path, [package])
            run("import", str(inventory_path), "--target", str(remediation_target), "--context", "deployed")
            match = scanner_match(package, advisory, "/fixture-dpkg", "2.0.0", "High")
            match["artifact"]["type"] = "deb"
            match["vulnerability"]["namespace"] = "debian:distro:debian:12"
            match["match_types"] = ["exact-direct-match"]
            report = {"status": "provider_report", "provider_report": {"provider": "grype", "provider_version": "fixture",
                      "distro": {"name": "debian", "version": "12"}, "database": {"schema_version": "6", "built": built},
                      "coverage": {"inventory_components": 1, "provider_matches": int(affected), "provider_ignored_matches": 0},
                      "findings": [match] if affected else []}}
            with sqlite3.connect(root / "ase.db") as db:
                snapshot, observation = db.execute(
                    "SELECT o.snapshot_id, h.observation_id FROM inventory_heads h JOIN inventory_observations o "
                    "ON o.id=h.observation_id WHERE h.target_id=?", (remediation_target,)).fetchone()
                scan = db.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,'grype',?)",
                                  (snapshot, observation, json.dumps(report).encode())).lastrowid
            evaluated = run("evaluate", "--target", str(remediation_target), "--provider", "grype")["evaluation_id"]
            return evaluated, scan, package["purl"]

        affected_evaluation, _, affected_purl = persist_grype("1.0.0", True)
        occurrence, = run("lifecycle", "--target", str(remediation_target))["occurrences"]
        _, fixed_scan, fixed_purl = persist_grype("2.0.0", False)
        proof = run("remediate", "--target", str(remediation_target), "--provider", "grype",
                    "--occurrence", str(occurrence["id"]))
        assert proof["fixed_scan_id"] == fixed_scan and proof["fixed_purls"] == [fixed_purl], proof
        remediation = proof["id"]
        if capture and not previous_branding:
            profile.write_text(profile.read_text().replace('include_findings=false', 'include_findings=true', 1))
        if capture and not previous_branding and not legacy:
            plain = next(part for part in received["email"][0].walk() if part.get_content_type() == "text/plain")
            text = plain.get_payload(decode=True).decode()
            assert "Saved record" in text and f"Assessment #{evaluation}" in text and base not in text
            profile.write_text(profile.read_text().replace('provider = "email"\n',
                                                          f'provider = "email"\ndashboard_base_url="{base}"\n', 1))
        confirmation = timed_delivery("remediation_delivery", *deliver)["attempts"]
        assert len(confirmation) == 4 and all(row["kind"] == "verified_remediation"
                                              and row["status"] == "delivered" for row in confirmation)
        assert not run(*deliver)["attempts"]
        _, payload = received["webhook"][-1]
        assert payload == {"type": "ase.remediation.verified", "schema_version": 1, "target_id": remediation_target,
                           "evaluation_id": affected_evaluation, "remediation_id": remediation,
                           "advisory": advisory, "affected_purl": affected_purl,
                           "fixed_purls": [fixed_purl]}
        assert ("Verified remediation" if legacy else "Security remediation verified") in received["slack"][-1][1]["text"]
        messages = [payload for _, payload in received["slack"]]
        browser_targets = ["Assessment overview", "Verification history" if legacy or previous_branding else f"Verification #{remediation}"]
        links = [next(url for url in slack_links(payload)) for payload in messages]
        if not legacy:
            team_links = [next(action["url"] for action in payload["attachments"][0]["content"]["actions"]
                               if action["type"] == "Action.OpenUrl") for _, payload in received["teams"]]
            assert team_links == links
        for payload in messages:
            assert payload["unfurl_links"] is False and payload["unfurl_media"] is False
            assert "fixture" in payload["text"]
        for payload in messages[:1] if capture and not previous_branding else messages:
            assert all(secret not in payload["text"] for secret in
                       (advisory, "PREVIOUSLY-PUBLISHED", "NEWLY-PUBLISHED", "pkg:npm", "pkg:deb", "Evaluation #"))
        if capture and not previous_branding and not legacy:
            assert all(value in messages[-1]["text"] for value in
                       (advisory, "fixture-deb 1.0.0", "fixture-deb 2.0.0", f"Grype scan #{fixed_scan}")), messages[-1]["text"]
            plain = next(part for part in received["email"][-1].walk() if part.get_content_type() == "text/plain")
            assert links[-1] in plain.get_payload(decode=True).decode()
        else:
            assert "/fixture-deb@2.0.0" in json.dumps(received["teams"][-1][1])
        if capture and not previous_branding and not legacy:
            assert "fixture-deb 2.0.0" in json.dumps(received["teams"][-1][1])
        assert "remediation" in str(received["email"][-1]["Subject"]).lower()
        assert received["email"][-1]["Message-ID"] != received["email"][0]["Message-ID"]
        if not legacy:
            for message in received["email"]:
                assert "A.S.E. by Infinri" in str(message["Subject"])
                assert "#reset=" not in verify_branded_email(message)
        if capture:
            capture_deliveries(capture, "assessment", received, index=0)
            capture_deliveries(capture, "remediation", received)
            profile.write_text(profile.read_text().replace('include_findings=false', 'include_findings=true', 1))
            extended_captures(root, capture, received, hosts, run, timed_delivery, legacy, previous_branding)
            behavior = json.loads((capture / "behavior-slack.json").read_text())
            links.append(next(slack_links(behavior)))
            browser_targets.append("pkg:pypi/ase-fixture@1.2.3")
            for event in ("p0", "p1", "no-findings"):
                digest = json.loads((capture / f"{event}-slack.json").read_text())
                links.append(next(slack_links(digest)))
                browser_targets.append("Assessment overview")
            if not legacy and not previous_branding:
                grype = json.loads((capture / "grype-first-slack.json").read_text())
                _, complete, exact = slack_links(grype)
                links.extend((complete, exact))
                browser_targets.extend(("80 recorded matches", "CVE-2099-10000"))
        if outputs:
            from slack_grype_triage import render
            from playwright.sync_api import expect, sync_playwright
            env.update(ASE_BROWSER_AUTH_DB=str(root / "browser-auth.db"), ASE_BROWSER_ORIGIN=dashboard_origin,
                       ASE_TRUSTED_LOCAL="0")
            password = secrets.token_urlsafe(30)
            command = [binary, "--config", profile]
            subprocess.run(command + ["auth", "init", "--username", "fixture-operator"], cwd=root, env=env,
                           input=password + "\n", text=True, capture_output=True, check=True, timeout=30)
            render(outputs, messages, {})
            (outputs / "captured-slack.json").write_text(json.dumps(messages, indent=2) + "\n")
            with subprocess.Popen(command + ["serve", "--port", str(dashboard_address[1])], cwd=root, env=env, text=True,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as dashboard:
                try:
                    ready, _, _ = select([dashboard.stderr], [], [], 10)
                    assert ready and str(dashboard_address[1]) in dashboard.stderr.readline(), "dashboard did not start"
                    public_key = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
                    pin = b64encode(sha256(public_key).digest()).decode()
                    with sync_playwright() as playwright:
                        browser = playwright.chromium.launch(executable_path=os.environ.get("ASE_FIXTURE_CHROMIUM"),
                                                            args=[f"--ignore-certificate-errors-spki-list={pin}"])
                        page = browser.new_page()
                        session_url = base + "api/session"
                        home = page.goto(base)
                        assert home.status == 200, (home.status, home.url)
                        assert page.evaluate("async (url) => (await fetch(url)).status", session_url) == 401
                        login = page.locator("#login")
                        login.get_by_label("Username or email").fill("fixture-operator")
                        login.get_by_label("Password", exact=True).fill(password)
                        with page.expect_response(lambda response: response.url == session_url) as session:
                            with page.expect_response(lambda response: response.url == base + "api/auth/login") as signed_in:
                                login.get_by_role("button", name="Sign in", exact=True).click()
                            assert signed_in.value.status == 204, signed_in.value.status
                        assert session.value.status == 200, session.value.status
                        assert session.value.json()["auth_method"] == "password"
                        cookie, = [item for item in page.context.cookies(base) if item["name"] == "__Host-ase-session"]
                        assert cookie["secure"] and cookie["httpOnly"] and cookie["sameSite"] == "Strict"
                        assert cookie["path"] == "/"
                        page.locator("#workspace").wait_for()
                        for index, (url, heading) in enumerate(zip(links, browser_targets), 1):
                            started = time.perf_counter()
                            page.goto(url)
                            expect(page.get_by_text(heading, exact=heading != "80 recorded matches").first).to_be_visible()
                            if index == 2:
                                if legacy or previous_branding:
                                    expect(page.get_by_text(fixed_purl, exact=True)).to_be_visible()
                                else:
                                    expect(page.get_by_text("Verified resolution", exact=True)).to_be_visible()
                                    api_path = f"/api/targets/{remediation_target}/remediations/{occurrence['id']}?verification={remediation}"
                                    record, = page.evaluate("async path => (await (await fetch(path)).json()).remediations", api_path)
                                    assert record["id"] == remediation and record["fixed_purls"] == [fixed_purl], record
                            timings[f"dashboard_link_{index}_visible_ms"] = (time.perf_counter() - started) * 1000
                            page.screenshot(path=outputs / f"dashboard-{index}.png", full_page=True)
                            page.set_viewport_size({"width": 390, "height": 844})
                            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                            page.screenshot(path=outputs / f"dashboard-{index}-mobile.png", full_page=True)
                            page.set_viewport_size({"width": 1280, "height": 900})
                        page.goto((outputs / "slack-triage.html").as_uri())
                        page.screenshot(path=outputs / "slack-alerts.png", full_page=True)
                        browser.close()
                finally:
                    dashboard.terminate()
                    dashboard.wait(timeout=15)
        if foreground_outage:
            outage = str(run("evaluate", "--target", "1", "--allow-advisory-lookup")["evaluation_id"])
            run("notify", "enqueue", "--evaluation", outage, "--destination", "webhook")
            worker_env = env | {"FIXTURE_WEBHOOK": "https://audit.test/outage"}
            with subprocess.Popen(
                    [binary, "--config", profile, "start", "--poll-seconds", "5", "--deliver-to", "webhook"],
                    cwd=root, env=worker_env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as worker:
                try:
                    deadline = time.monotonic() + 50
                    saw_retry = False
                    while time.monotonic() < deadline:
                        row, = run("notify", "status", "--evaluation", outage)
                        saw_retry |= row["state"] == "retry_wait" and row["attempts"] == 1
                        if row["state"] == "delivered":
                            break
                        assert worker.poll() is None
                        time.sleep(0.2)
                    assert saw_retry and row["state"] == "delivered" and row["attempts"] == 2, row
                    assert len(received["outage"]) == 2 and received["outage"][0] == received["outage"][1]
                    timings["foreground_outage"] = {
                        "retry_seconds": receive_times["outage"][1] - receive_times["outage"][0],
                        "receiver_posts": len(received["outage"]),
                        "delivered_outbox_rows": 1,
                    }
                finally:
                    worker.terminate()
                    worker.wait(timeout=5)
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
        timings["interrupted_delivery"] = {
            "destination": interrupted_destination,
            "receiver_posts": len(received["interrupted"]),
            "delivered_outbox_rows": 1,
            "retry_seconds": receive_times["interrupted"][1] - receive_times["interrupted"][0],
        }
        web.shutdown()
        relay.shutdown()
    if metrics:
        metrics.write_text(json.dumps(timings, indent=2) + "\n")
    print("Four advisory and four verified-remediation deliveries accepted. HTTPS retried with the same key "
          "after worker restart. An interrupted sender was reclaimed after lease expiry.")


def capture_deliveries(output, event, received, index=-1):
    output.mkdir(parents=True, exist_ok=True)
    for channel in ("slack", "teams", "webhook"):
        payload = received[channel][index][1]
        (output / f"{event}-{channel}.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    capture_email(output, event, received["email"][index])


def capture_email(output, event, received, redact_recovery=False):
    message = message_from_bytes(received.as_bytes(), policy=policy.default)
    for header in ("Message-ID", "Date"):
        del message[header]
    output.mkdir(parents=True, exist_ok=True)
    for part in message.walk():
        extension = {"text/plain": "txt", "text/html": "html"}.get(part.get_content_type())
        if extension:
            content = part.get_content()
            if redact_recovery:
                content = re.sub(r"#reset=[a-f0-9]{64}", "#reset=REDACTED", content)
                part.set_content(content, subtype=part.get_content_subtype())
            (output / f"{event}-email.{extension}").write_text(content)
    (output / f"{event}-email.eml").write_bytes(message.as_bytes())


def verify_branded_email(message):
    assert message.get_content_type() == "multipart/alternative"
    parts = {part.get_content_type(): part for part in message.walk()}
    html = parts["text/html"].get_payload(decode=True).decode()
    plain = parts["text/plain"].get_payload(decode=True).decode()
    assert "A.S.E. by Infinri" in html and "A.S.E. by Infinri" in plain
    logo = parts["image/png"].get_payload(decode=True)
    assert logo.startswith(b"\x89PNG\r\n\x1a\n") and len(logo) < 12000
    assert parts["image/png"]["Content-ID"] == "<infinri-ram@ase.invalid>"
    assert 'src="cid:infinri-ram@ase.invalid"' in html
    assert not re.search(r'\b(?:src|srcset)=["\']https?://', html)
    return html


def slack_links(payload):
    blocks = [*payload.get("blocks", []), *(block for attachment in payload.get("attachments", [])
                                          for block in attachment.get("blocks", []))]
    for block in blocks:
        if block["type"] == "section":
            yield from re.findall(r"<(https?://[^>|]+)\|[^>]+>", block.get("text", {}).get("text", ""))
        if block["type"] == "actions":
            yield from (element["url"] for element in block["elements"] if "url" in element)


def extended_captures(root, output, received, hosts, run, timed_delivery, legacy, previous_branding):
    from data_lifecycle import component, record
    from package_behavior import PURL, REPORT
    from slack_grype_triage import scanner_match

    destinations = [arg for name in hosts for arg in ("--destination", name)]
    inventory = root / "inventory.json"
    database = root / "ase.db"

    def target_for(event, packages, context="declared"):
        target = run("add", f"fixture:{event}", "--name", f"Synthetic {event}", "--owner", "fixture")["id"]
        record(inventory, packages)
        run("import", inventory, "--target", str(target), "--context", context)
        return target

    def deliver(event, kind="advisory", target=None):
        before = {name: len(received[name]) for name in hosts}
        attempts = timed_delivery(event, "notify", "deliver", *destinations,
                                  "--allow-notification-delivery")["attempts"]
        assert {row["destination"] for row in attempts} == hosts.keys(), attempts
        assert all(row["kind"] == kind and row["status"] == "delivered" and row["target_id"] == target
                   for row in attempts), attempts
        assert all(len(received[name]) == before[name] + 1 for name in hosts)
        if not legacy:
            html = verify_branded_email(received["email"][-1])
            assert "#reset=" not in html
        if not legacy and not previous_branding:
            slack = received["slack"][-1][1]
            assert len(slack["blocks"]) <= 50
            assert [block["type"] for block in slack["blocks"][:2]] == ["section", "header"]
            for block in slack["blocks"]:
                if block["type"] == "section":
                    assert len(block.get("text", {}).get("text", "")) <= 3000
                    assert len(block.get("fields", [])) <= 10
                    assert all(len(field["text"]) <= 2000 for field in block.get("fields", []))
            assert len(received["email"][-1].as_bytes()) < 24000
        capture_deliveries(output, event, received)
        return received["webhook"][-1][1]

    now = int(time.time())
    for event in ("p0", "p1", "no-findings"):
        name = f"fixture-priority-{event}"
        package = {"type": "library", "name": name, "version": "1.0.0", "bom-ref": name,
                   "purl": f"pkg:npm/{name}@1.0.0"}
        packages = [package]
        if event == "p1":
            packages.append({"type": "library", "name": "unsupported-selector", "bom-ref": "unsupported"})
        target = target_for(event, packages)
        scan = run("scan", "--target", str(target), "--allow-provider-upload")
        assert scan["report"]["coverage"]["package_queries"] == 1, scan
        if event == "no-findings":
            evaluation = run("evaluate", "--target", str(target), "--allow-advisory-lookup")["evaluation_id"]
            run("notify", "enqueue", "--evaluation", str(evaluation), *destinations)
        else:
            run("schedule", "set", "--target", str(target), "--every-seconds", "300", "--allow-advisory-lookup")
            attempt, = run("run-due", "--allow-advisory-lookup")["attempts"]
            assert attempt["target"] == target and attempt["status"] == "succeeded", attempt
            evaluation = attempt["evaluation_id"]
        rows = run("notify", "status", "--evaluation", str(evaluation))
        assert len(rows) == len(hosts) and all(row["state"] == "pending" for row in rows), rows
        webhook = deliver(event, target=target)
        assert webhook.get("priority") == (event.upper() if event != "no-findings" else None), webhook
        if not legacy and not previous_branding:
            text = received["slack"][-1][1]["text"]
            if event == "no-findings":
                assert "No advisory matches within the recorded assessment scope" in text, text
            else:
                assert f"{name} 1.0.0 (npm)" in text and "Publisher-reported fix: 2.0.0" in text, text
                assert "EPSS probability (0–1): 0.95" in text, text
                assert text.index(f"{name} 1.0.0") < text.index("Assessment coverage"), text
                assert "1 package selector assessed" in text and "1 recorded package-advisory match" in text, text
                assert ("Known Exploited Vulnerabilities" if event == "p0" else "High severity with a high EPSS probability") in text, text
                assert ("Partial" if event == "p1" else "Complete for the recorded provider scope") in text, text
                assert name not in received["email"][-1].as_string()

    unsupported = {"type": "library", "name": "unsupported-selector", "bom-ref": "unsupported"}
    zero = target_for("no-eligible-selectors", [unsupported])
    scan = run("scan", "--target", str(zero), "--allow-provider-upload")
    assert scan["status"] == "no_eligible_components" and scan["coverage"]["package_queries"] == 0, scan
    run("evaluate", "--target", str(zero), "--allow-advisory-lookup", success=False)

    for event, priority, coverage in (("reopened", 1, "queried"), ("coverage-zero-legacy", None, "queried"),
                                      ("legacy-priority-conflict", 2, "queried"),
                                      ("coverage-unavailable", None, "not_queried"), ("grype-first", None, None),
                                      ("grype-comparable", None, None)):
        grype = event.startswith("grype-")
        packages = [component(i) for i in range(1, 81 if grype else 2)]
        target = target_for(event, packages) if event != "grype-comparable" else grype_target
        purl = packages[0]["purl"]
        with sqlite3.connect(database) as db:
            snapshot, observation = db.execute(
                "SELECT o.snapshot_id, h.observation_id FROM inventory_heads h "
                "JOIN inventory_observations o ON o.id=h.observation_id WHERE h.target_id=?", (target,)
            ).fetchone()
            if grype:
                provider = "grype"
                grype_target = target
                findings = [scanner_match(item, f"CVE-2099-{10000 + i}", "/fixture.lock", None)
                            for i, item in enumerate(packages)]
                for row in findings:
                    row["match_types"] = ["exact-direct-match"]
                if not legacy and not previous_branding:
                    findings[-2]["vulnerability"]["severity"] = "High"
                    findings[-1]["vulnerability"]["severity"] = "Medium"
                if event == "grype-comparable":
                    findings[0]["vulnerability"]["fix"] = {"state": "fixed", "versions": ["2.0.0"]}
                result = {"status": "provider_report", "provider_report": {"provider": provider,
                          "provider_version": "fixture", "database": {"schema_version": "6", "built": "2026-01-01T00:00:00Z"},
                          "coverage": {"inventory_components": len(packages), "provider_matches": len(findings),
                                       "provider_ignored_matches": 0}, "findings": findings}}
                evaluation_report = {"inventory_components": len(packages), "provider_matches": len(findings)}
                reason = "fix_available" if event == "grype-comparable" else "discovered"
                changes = [{"advisory": row["vulnerability"]["id"], "purl": row["artifact"]["purl"], "reasons": [reason]}
                           for row in (findings[:1] if event == "grype-comparable" else findings)]
            else:
                provider = "OSV"
                advisory = {"id": f"FIXTURE-{event.upper()}", "modified": "2026-01-01T00:00:00Z",
                            "summary": "Synthetic dependency finding for renderer qualification."}
                matched = event == "reopened"
                findings = [advisory | {"purl": purl}] if matched else []
                result = {"status": coverage, "coverage": {"package_queries": int(matched), "skipped": []},
                          "provider_report": {"findings": findings} if coverage == "queried" else None}
                assessment = {"priority": f"p{2 - priority}", "cvss": 9.1 if priority == 2 else 8.0,
                              "reason": "listed in CISA KEV" if priority == 2 else "high severity and high EPSS"} if priority else {}
                evaluation_report = {"observed_at_unix_seconds": now,
                                     "advisories": [{"advisory": advisory, "assessment": assessment}] if matched else [],
                                     "match_coverage": {"status": coverage, "package_queries": int(matched),
                                                        "skipped_components": int(coverage == "partial")}}
                if coverage == "not_queried":
                    del evaluation_report["match_coverage"]["package_queries"]
                if coverage == "queried":
                    evaluation_report["matched_packages_and_advisories"] = len(findings)
                changes = [{"advisory": advisory["id"], "purl": purl, "reasons": ["reopened"]}] if matched else None
            scan = db.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,?,?)",
                              (snapshot, observation, provider, json.dumps(result).encode())).lastrowid
            evaluation = db.execute("INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?)",
                                    (scan, json.dumps(evaluation_report).encode())).lastrowid
        run("notify", "enqueue", "--evaluation", str(evaluation), *destinations)
        if priority or changes:
            with sqlite3.connect(database) as db:
                db.execute("UPDATE notification_deliveries SET urgent_priority=?,change_report=? WHERE evaluation_id=?",
                           (priority, json.dumps(changes).encode() if changes else None, evaluation))
        payload = deliver(event, target=target)
        assert payload["evaluation_id"] == evaluation and payload["type"] == "ase.evaluation.saved", payload
        assert payload.get("priority") == (f"P{2 - priority}" if priority else None), payload
        slack = received["slack"][-1][1]
        assert slack["unfurl_links"] is False and slack["unfurl_media"] is False
        links = list(slack_links(slack))
        assert links
        for link in links:
            parsed = urlsplit(link)
            params = parse_qs(parsed.query if grype else parsed.fragment.partition("?")[2])
            assert params["target"] == [str(target)] and params["evaluation"] == [str(evaluation)], link
        if grype:
            for channel in ("slack", "teams", "webhook"):
                assert len(json.dumps(received[channel][-1][1]).encode()) < 18000, (event, channel)
        if not legacy and not previous_branding:
            text = slack["text"]
            expected = {
                "reopened": ("reopened after verified remediation",),
                "coverage-zero-legacy": ("No package selectors assessed",),
                "legacy-priority-conflict": ("Priority alert needs evidence review", "No package selectors assessed"),
                "coverage-unavailable": ("Assessment coverage", "Unknown"),
                "grype-first": ("Vulnerability assessment summary", "First comparable assessment",
                                "78 critical · 1 high · 1 medium", "Showing 3 findings"),
                "grype-comparable": ("Compared with the previous assessment", "new fix available"),
            }[event]
            assert all(phrase in text for phrase in expected), (event, text)
            if event in ("coverage-zero-legacy", "legacy-priority-conflict"):
                assert "No advisory matches" not in text and "Complete" not in text, text
            card = received["teams"][-1][1]["attachments"][0]["content"]
            assert card["actions"][0]["url"] in links

    package = {"type": "library", "name": "ase-fixture", "bom-ref": "fixture", "version": "1.2.3", "purl": PURL}
    target = target_for("behavior", [package], "deployed")
    report = root / "guarddog.json"
    report.write_text(json.dumps(REPORT))
    evidence = run("package-behavior-review", "import", "--provider", "guarddog", "--purl", PURL, "--report", report)["id"]
    queued = run("package-behavior-review", "queue", "--evidence", str(evidence))
    assert queued["queued"] == len(hosts), queued
    assert run("package-behavior-review", "queue", "--evidence", str(evidence))["queued"] == 0
    payload = deliver("behavior", "package_behavior", target)
    assert payload["evidence_id"] == evidence and payload["maliciousness"] == "unconfirmed", payload
    for artifact in output.glob("behavior-*"):
        assert "provider-private-value" not in artifact.read_text(), artifact


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("outputs", nargs="?", type=Path)
    parser.add_argument("--interrupt", choices=("webhook", "slack"), default="webhook")
    parser.add_argument("--metrics", type=Path)
    parser.add_argument("--foreground-outage", action="store_true")
    parser.add_argument("--recovery-only", action="store_true")
    parser.add_argument("--capture", type=Path, help="write captured synthetic messages from each transport")
    parser.add_argument("--legacy", action="store_true", help="verify the prior presentation when capturing a baseline")
    parser.add_argument("--previous-branding", action="store_true", help="capture the previous branded release candidate")
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        qualify(args.binary.resolve(), Path(directory), args.outputs.resolve() if args.outputs else None,
                args.interrupt, args.metrics, args.foreground_outage, args.recovery_only, args.capture, args.legacy,
                args.previous_branding)
