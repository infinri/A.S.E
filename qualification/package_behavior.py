"""Verify the package behavior operator workflow against disposable A.S.E. profiles."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import socket
import secrets
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import subprocess
import tempfile
from threading import Thread
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener


PURL = "pkg:pypi/ase-fixture@1.2.3"
REPORT = {
    "package": "ase-fixture", "package_version": "1.2.3", "issues": 1,
    "errors": {}, "results": {"fixture-rule": [{"private": "provider-private-value"}]},
}
DYNAMIC = {
    "Package": {"Ecosystem": "pypi", "Name": "ase-fixture", "Version": "1.2.3"},
    "CreatedTimestamp": 1760000000,
    "Analysis": {
        "install": {
            "Status": "completed",
            "Commands": [{"Command": ["private-fixture-command"]}],
        },
        "execute": {"Status": "error_timeout"},
    },
}
ROUTES = '''
[notifications.ops]
provider = "webhook"
allowed_host = "audit.test"
endpoint_env = "ASE_BEHAVIOR_FIXTURE_WEBHOOK"

[notification_routes.team]
p1 = ["ops"]
'''


@contextmanager
def local_https_fixture(root, env, hostname, handler, direct=False):
    # CONNECT tunnels terminate at this disposable fixture. Nothing is forwarded.
    hostnames = (hostname,) if isinstance(hostname, str) else tuple(hostname)
    assert hostnames
    ca, key = root / "fixture-ca.pem", root / "fixture-ca.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=ASE local qualification CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-keyout", key, "-out", ca], check=True, capture_output=True,
    )
    cert, leaf_key, request = root / "webhook.pem", root / "webhook.key", root / "webhook.csr"
    subprocess.run(
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={hostnames[0]}",
         "-keyout", leaf_key, "-out", request], check=True, capture_output=True,
    )
    extensions = root / "webhook.extensions"
    names = ",".join(f"DNS:{name}" for name in hostnames)
    extensions.write_text(f"extendedKeyUsage=serverAuth\nsubjectAltName={names}\n")
    subprocess.run(
        ["openssl", "x509", "-req", "-in", request, "-CA", ca, "-CAkey", key, "-CAcreateserial",
         "-out", cert, "-days", "1", "-extfile", extensions], check=True, capture_output=True,
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, leaf_key)

    if direct:
        assert all(socket.gethostbyname(name) == "127.0.0.1" for name in hostnames)
        from http.server import ThreadingHTTPServer
        with ThreadingHTTPServer(("127.0.0.1", 443), handler) as server:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            env.update(SSL_CERT_FILE=str(ca), NO_PROXY="*", no_proxy="*")
            try:
                yield
            finally:
                server.shutdown()
                worker.join()
        return

    class Tunnel(BaseRequestHandler):
        def handle(self):
            with self.request.makefile("rb", buffering=0) as stream:
                header = stream.readline(8192)
                assert any(header.startswith(f"CONNECT {name}:443 HTTP/".encode()) for name in hostnames)
                for _ in range(32):
                    if stream.readline(8192) == b"\r\n":
                        break
                else:
                    raise AssertionError("unterminated fixture proxy request")
            self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            with tls.wrap_socket(self.request, server_side=True) as target:
                handler(target, self.client_address, self.server)

    with ThreadingTCPServer(("127.0.0.1", 0), Tunnel) as proxy:
        proxy.daemon_threads = True
        worker = Thread(target=proxy.serve_forever, daemon=True)
        worker.start()
        endpoint = "http://127.0.0.1:" + str(proxy.server_address[1])
        env.update(SSL_CERT_FILE=str(ca),
                   HTTPS_PROXY=endpoint, https_proxy=endpoint, NO_PROXY="", no_proxy="")
        try:
            yield
        finally:
            proxy.shutdown()
            worker.join()


@contextmanager
def local_webhook(root, env, slack=False):
    receipts = []

    class Webhook(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            assert self.path == "/behavior"
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            receipts.append((self.headers["Idempotency-Key"], body))
            self.send_response(200 if slack else 204)
            if slack:
                self.send_header("Content-Length", "2")
            self.end_headers()
            if slack:
                self.wfile.write(b"ok")

    host = "hooks.slack.com" if slack else "audit.test"
    env["ASE_BEHAVIOR_FIXTURE_WEBHOOK"] = f"https://{host}/behavior"
    with local_https_fixture(root, env, host, Webhook, direct=slack):
        yield receipts


def exercise_dashboard(url, password, guarddog, executable, slack_url=None, outputs=None):
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=executable)
        try:
            page = browser.new_page()
            page.goto(url)
            login = page.locator("#login")
            login.get_by_label("Username or email").fill("fixture-operator")
            login.get_by_label("Password", exact=True).fill(password)
            with page.expect_response(lambda response: response.url.endswith("/api/auth/login")) as signed_in:
                login.get_by_role("button", name="Sign in", exact=True).click()
            assert signed_in.value.status == 204, (signed_in.value.status, page.locator("#status").inner_text())
            page.locator("#workspace").wait_for()
            if slack_url:
                page.goto(slack_url)
                expect(page.get_by_role("heading", name=PURL, exact=True)).to_be_visible()
                page.screenshot(path=outputs / "dashboard.png", full_page=True)
                page.get_by_role("button", name="Sign out", exact=True).click()
                expect(page.get_by_role("heading", name=PURL, exact=True)).to_have_count(0)
                return
            page.get_by_role("link", name="Evidence", exact=True).click()
            page.get_by_role("link", name="Package Reviews", exact=True).click()
            page.get_by_role("link", name="Import Evidence", exact=True).click()
            page.get_by_label("Exact package URL").fill(PURL)
            page.get_by_label("Provider JSON receipt").set_input_files(str(guarddog))
            page.get_by_role("button", name="Import evidence").click()
            expect(page.get_by_role("heading", name=PURL, exact=True)).to_be_visible()
            page.get_by_label("Decision", exact=True).select_option("dismiss")
            page.get_by_label("Reason", exact=True).fill("dashboard review contract")
            page.get_by_role("button", name="Record decision").click()
            expect(page.get_by_role("cell", name="dashboard review contract")).to_be_visible()
            expect(page.get_by_text("Dismissed", exact=True)).to_be_visible()
            page.get_by_role("button", name="Sign out", exact=True).click()
            expect(page.get_by_role("heading", name=PURL, exact=True)).to_have_count(0)
        finally:
            browser.close()


def exercise(binary, root, database, transport, dashboard, browser_executable, slack_outputs=None):
    profile = root / "behavior.toml"
    routes = ROUTES
    port = "0"
    if slack_outputs:
        port = "18789"
        routes = routes.replace('provider = "webhook"', 'provider = "slack"\ndashboard_base_url = "http://127.0.0.1:18789/"')
        routes = routes.replace('allowed_host = "audit.test"', 'allowed_host = "hooks.slack.com"')
    profile.write_text(database + routes, encoding="utf-8")
    operator, auditor = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    environment = dict(os.environ, ASE_API_TOKEN=operator, ASE_AUDITOR_TOKEN=auditor)
    command = [binary, "--config", profile]
    if dashboard:
        password = secrets.token_urlsafe(30)
        environment["ASE_BROWSER_AUTH_DB"] = str(root / "browser-auth.db")
        subprocess.run(command + ["auth", "init", "--username", "fixture-operator"], cwd=root,
                       env=environment, input=password + "\n", text=True,
                       capture_output=True, check=True, timeout=30)

    def run(*args):
        result = subprocess.run(command + list(args), cwd=root, env=environment,
                                capture_output=True, timeout=30)
        assert result.returncode == 0, (args, result.stderr.decode(), result.stdout.decode())
        return json.loads(result.stdout)

    def behavior(*args):
        return run("package-behavior-review", *args)

    def inventory(value, *scopes):
        target_file = root / "inventory.json"
        components = []
        for index, scope in enumerate(scopes or (None,)):
            component = {"type": "library", "name": "ase-fixture", "bom-ref": f"component-{index}",
                         "version": value.split("@")[1].split("?")[0], "purl": value}
            if scope == "lockfile-development":
                component["properties"] = [
                    {"name": "ase:lockfile:path", "value": "Pipfile.lock"},
                    {"name": "ase:lockfile:scope", "value": "development"},
                ]
            elif scope == "test-fixture":
                component["properties"] = [
                    {"name": "syft:location:0:path", "value": "/tests/fixtures/example/Pipfile.lock"},
                ]
            elif scope:
                component["scope"] = scope
            components.append(component)
        target_file.write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": components,
        }), encoding="utf-8")
        return target_file

    run("init")
    assert behavior("list")["evidence"] == [], "fixture requires an empty dedicated database"
    deployed = str(run("add", "fixture:deployed", "--owner", "team")["id"])
    declared = str(run("add", "fixture:declared", "--owner", "team")["id"])
    different = str(run("add", "fixture:other-registry", "--owner", "team")["id"])
    run("import", inventory(PURL), "--target", deployed, "--context", "deployed")
    run("import", inventory(PURL), "--target", declared, "--context", "declared")
    run("import", inventory(PURL + "?repository_url=https%3A%2F%2Fother.test"),
        "--target", different, "--context", "deployed")

    guarddog = root / "guarddog.json"
    guarddog.write_text(json.dumps(REPORT), encoding="utf-8")
    import_args = ("import", "--provider", "guarddog", "--purl", PURL, "--report", guarddog)
    with ThreadPoolExecutor(max_workers=2) as pool:
        imported = list(pool.map(lambda _: behavior(*import_args), range(2)))
    ident = str(imported[0]["id"])
    assert imported[0]["id"] == imported[1]["id"]
    args = ("--evidence", ident)
    initial = behavior("show", *args)
    assert initial["correlation"]["matched_targets"] == 2
    assert initial["correlation"]["matched_deployed_targets"] == 1
    assert initial["correlation"]["artifact_binding"] == "unknown"
    assert initial["policy"]["maliciousness"] == "unconfirmed"
    assert initial["policy"]["priority"] == "P1"
    assert "provider-private-value" not in json.dumps(initial)

    dynamic = root / "dynamic.json"
    dynamic.write_text(json.dumps(DYNAMIC), encoding="utf-8")
    record = behavior("import", "--provider", "openssf", "--purl", PURL, "--report", dynamic)
    observed = behavior("show", "--evidence", str(record["id"]))
    assert observed["evidence"]["phases"]["execute"]["status"] == "error_timeout"
    assert observed["policy"]["priority"] == "P2"
    assert observed["related_receipts"][0]["id"] == int(ident)
    assert "private-fixture-command" not in json.dumps(observed)
    dynamic.write_text(json.dumps({**DYNAMIC, "Analysis": {"execute": {"Status": "error_timeout"}}}), encoding="utf-8")
    failed = behavior("import", "--provider", "openssf", "--purl", PURL, "--report", dynamic)
    assert behavior("show", "--evidence", str(failed["id"]))["policy"]["priority"] == "unknown"

    def decide(action, *extra):
        return behavior("decide", *args, "--action", action, "--actor", "fixture",
                        "--reason", "qualification", *extra)

    decide("dismiss")
    assert behavior("queue", *args)["queued"] == 0
    decide("reopen")
    grant = decide("except", "--for-seconds", "5")
    assert behavior("show", *args)["policy"]["active_exception"]["action"] == "except"
    assert behavior("queue", *args)["queued"] == 0
    time.sleep(max(0, grant["expires_at"] - time.time() + 0.15))
    assert behavior("show", *args)["policy"]["active_exception"] is None
    assert behavior("queue", *args)["queued"] == 1
    assert behavior("queue", *args)["queued"] == 0
    queued = behavior("show", *args)
    assert len(queued["deliveries"]) == 1 and queued["deliveries"][0]["state"] == "pending"
    assert str(queued["deliveries"][0]["target_id"]) == deployed

    deliver = ("notify", "deliver", "--destination", "ops", "--allow-notification-delivery")
    slack_url = None
    with (local_webhook(root, environment, bool(slack_outputs)) if transport else nullcontext([])) as receipts:
        run("import", inventory(PURL, "test-fixture"), "--target", deployed, "--context", "deployed")
        selected = behavior("show", *args)["correlation"]["targets"]
        assert next(row for row in selected if str(row["target_id"]) == deployed)["applicability"] == "inactive_test_data"
        assert behavior("queue", *args)["queued"] == 0
        run("import", inventory(PURL.replace("1.2.3", "1.2.4")), "--target", deployed, "--context", "deployed")
        assert behavior("show", *args)["correlation"]["matched_deployed_targets"] == 0
        if transport:
            assert run(*deliver)["attempts"] == [] and not receipts
        run("import", inventory(PURL), "--target", deployed, "--context", "deployed")
        assert behavior("show", *args)["correlation"]["matched_deployed_targets"] == 1
        if transport:
            run("assign-owner", "--target", deployed, "--owner", "other")
            assert run(*deliver)["attempts"] == [] and not receipts
            run("assign-owner", "--target", deployed, "--owner", "team")
            decide("except", "--for-seconds", "60")
            assert run(*deliver)["attempts"] == [] and not receipts
            decide("revoke")
            try:
                assert run(*deliver)["attempts"][0]["status"] == "delivered"
            except AssertionError as error:
                raise AssertionError(f"{len(receipts)} captured HTTP requests", error) from error
            assert run(*deliver)["attempts"] == []
            assert behavior("show", *args)["deliveries"][0]["state"] == "delivered"
            (key, payload), = receipts
            assert len(key) == 32
            if slack_outputs:
                from slack_grype_triage import render
                assert "package behavior" in payload["text"].lower()
                assert "unconfirmed" in payload["text"].lower()
                assert all(detail not in payload["text"] for detail in (PURL, "1.2.3", "Evidence #"))
                slack_url = re.search(r"<([^>]+)\|View package behavior evidence>",
                    "\n".join(block["text"]["text"] for block in payload["blocks"] if block["type"] == "section"))[1]
                (slack_outputs / "captured-slack.json").write_text(json.dumps([payload], indent=2) + "\n")
                render(slack_outputs, [payload], {})
            else:
                assert payload == {
                "type": "ase.package_behavior.review", "schema_version": 1, "target_id": int(deployed),
                "evidence_id": int(ident), "maliciousness": "unconfirmed", "priority": "P1",
                }

    with subprocess.Popen(command + ["serve", "--port", port], cwd=root, env=environment,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) as server:
        try:
            url = server.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
            assert url.startswith("http://127.0.0.1:")
            browser = build_opener(ProxyHandler({}))

            def request(path, credential, body=None):
                headers = {"Authorization": "Bearer " + credential, "Content-Type": "application/json"}
                payload = body if isinstance(body, bytes) else (None if body is None else json.dumps(body).encode())
                try:
                    with browser.open(Request(url + path, data=payload, headers=headers), timeout=15) as response:
                        return response.status, response.read()
                except HTTPError as error:
                    return error.code, error.read()

            path = "/api/package-behavior/" + ident
            assert request(path, secrets.token_urlsafe(32))[0] == 401
            # Use one live process to exercise cached results across selection and context changes.
            for release, context, total, deployed_count in [
                (PURL, "deployed", 2, 1),
                (PURL, "declared", 2, 0),
                (PURL.replace("1.2.3", "1.2.4"), "deployed", 1, 0),
                (PURL, "deployed", 2, 1),
            ]:
                run("import", inventory(release), "--target", deployed, "--context", context)
                status, data = request(path, auditor)
                assert status == 200
                matches = json.loads(data)["correlation"]
                assert (matches["matched_targets"], matches["matched_deployed_targets"]) == (total, deployed_count)
            assert request(path + "/review", auditor, {"action": "dismiss", "reason": "denied"})[0] == 403
            assert request(path + "/review", operator, {"action": "escalate", "reason": "checked"})[0] == 200
            receipt = json.loads(request(path, operator)[1])
            assert receipt["policy"]["review"]["principal"] == "operator"
            assert len(receipt["events"]) == (6 if transport else 4)
            assert request("/api/package-behavior?" + urlencode({"provider": "guarddog", "purl": PURL}),
                           operator, guarddog.read_bytes())[0] == 200
            assert b"Package behavior reviews" in request("/app.js", operator)[1]
            assert b"showBehavior" in request("/app.js", operator)[1]
            assert request("/view-api/package-behavior", operator)[0] == 404
            if dashboard:
                exercise_dashboard(url, password, guarddog, browser_executable, slack_url, slack_outputs)
            events = json.loads(request("/api/audit", auditor)[1])["events"]
            reviews = [event for event in events if event["route_template"].endswith("/review")]
            assert any(event["principal"] == "operator" and event["http_status"] == 200 for event in reviews)
            assert any(event["principal"] == "auditor" and event["http_status"] == 403 for event in reviews)
        finally:
            server.terminate()
            server.wait(timeout=15)

    guarddog.write_text(json.dumps({**REPORT, "results": {"scope-rule": "fixture signal"}}), encoding="utf-8")
    scoped_id = behavior(*import_args)["id"]
    scoped_args = ("--evidence", str(scoped_id))
    expected = {}
    for label, scopes, scope, jobs in [
        ("dev", ("lockfile-development",), "development_only", []),
        ("excluded", ("excluded",), "excluded", []),
        ("shared", ("lockfile-development", "required"), "mixed", ["ops"]),
    ]:
        target = run("add", f"fixture:{label}", "--owner", "team")["id"]
        run("import", inventory(PURL, *scopes), "--target", str(target), "--context", "deployed")
        expected[target] = (scope, jobs)

    scoped = behavior("show", *scoped_args)
    assert scoped["correlation"]["matched_targets"] == 5
    assert scoped["correlation"]["matched_deployed_targets"] == 4
    assert scoped["correlation"]["eligible_deployed_targets"] == 2
    observed_scopes = {item["target_id"]: item["dependency_scope"] for item in scoped["correlation"]["targets"]}
    observed_routes = {item["target_id"]: item["eligible_destinations"] for item in scoped["policy"]["route_preview"]}
    assert {target: (observed_scopes[target], observed_routes[target]) for target in expected} == expected
    assert behavior("queue", *scoped_args)["queued"] == 2
    assert behavior("queue", *scoped_args)["queued"] == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("profiles", type=Path, nargs="*", help="dedicated empty database profiles with absolute TLS paths")
    parser.add_argument("--transport", action="store_true", help="exercise a loopback TLS webhook with OpenSSL")
    parser.add_argument("--dashboard", action="store_true", help="exercise the operator review form with Playwright Chromium")
    parser.add_argument("--browser-executable", type=Path, help="use a preinstalled Chromium executable")
    parser.add_argument("--slack-outputs", type=Path, help="capture Slack delivery and test its dashboard link")
    args = parser.parse_args()
    binary = args.binary.resolve()
    profiles = [("sqlite", '[database]\npath = "behavior.db"\n')]
    profiles.extend((path.name, path.read_text(encoding="utf-8")) for path in args.profiles)
    for label, profile in profiles:
        with tempfile.TemporaryDirectory() as directory:
            exercise(binary, Path(directory), profile, args.transport or bool(args.slack_outputs),
                     args.dashboard or bool(args.slack_outputs), args.browser_executable, args.slack_outputs)
        print(f"{label}: package behavior provider, scoped inventory, review, queue and API contracts passed")


if __name__ == "__main__":
    main()
