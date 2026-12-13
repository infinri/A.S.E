"""Verify the package behavior operator workflow against disposable A.S.E. profiles."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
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
def local_https_fixture(root, env, hostname, handler):
    # CONNECT tunnels terminate at this disposable fixture. Nothing is forwarded.
    ca, key = root / "fixture-ca.pem", root / "fixture-ca.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=ASE local qualification CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-keyout", key, "-out", ca], check=True, capture_output=True,
    )
    cert, leaf_key, request = root / "webhook.pem", root / "webhook.key", root / "webhook.csr"
    subprocess.run(
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={hostname}",
         "-keyout", leaf_key, "-out", request], check=True, capture_output=True,
    )
    extensions = root / "webhook.extensions"
    extensions.write_text(f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{hostname}\n")
    subprocess.run(
        ["openssl", "x509", "-req", "-in", request, "-CA", ca, "-CAkey", key, "-CAcreateserial",
         "-out", cert, "-days", "1", "-extfile", extensions], check=True, capture_output=True,
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, leaf_key)

    class Tunnel(BaseRequestHandler):
        def handle(self):
            with self.request.makefile("rb", buffering=0) as stream:
                header = stream.readline(8192)
                assert header.startswith(f"CONNECT {hostname}:443 HTTP/".encode())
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
def local_webhook(root, env):
    receipts = []

    class Webhook(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            assert self.path == "/behavior"
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            receipts.append((self.headers["Idempotency-Key"], body))
            self.send_response(204)
            self.end_headers()

    env["ASE_BEHAVIOR_FIXTURE_WEBHOOK"] = "https://audit.test/behavior"
    with local_https_fixture(root, env, "audit.test", Webhook):
        yield receipts


def exercise_dashboard(url, operator, guarddog, executable):
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=executable)
        try:
            page = browser.new_page()
            page.goto(url)
            page.get_by_label("API token").fill(operator)
            page.get_by_role("button", name="Connect").click()
            page.get_by_text("Package behavior reviews", exact=True).click()
            page.get_by_label("Exact package URL").fill(PURL)
            page.get_by_label("Provider JSON receipt").set_input_files(str(guarddog))
            page.get_by_role("button", name="Import evidence").click()
            expect(page.get_by_role("heading", name=PURL, exact=True)).to_be_visible()
            page.get_by_label("Decision", exact=True).select_option("dismiss")
            page.get_by_label("Reason", exact=True).fill("dashboard review contract")
            page.get_by_role("button", name="Record decision").click()
            expect(page.get_by_role("cell", name="dashboard review contract")).to_be_visible()
            expect(page.get_by_role("cell", name="dismissed", exact=True)).to_be_visible()
            page.get_by_role("button", name="Disconnect").click()
            expect(page.get_by_role("heading", name=PURL, exact=True)).to_have_count(0)
        finally:
            browser.close()


def exercise(binary, root, database, transport, dashboard, browser_executable):
    profile = root / "behavior.toml"
    profile.write_text(database + ROUTES, encoding="utf-8")
    operator, auditor = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    environment = dict(os.environ, ASE_API_TOKEN=operator, ASE_AUDITOR_TOKEN=auditor)
    command = [binary, "--config", profile]

    def run(*args):
        result = subprocess.run(command + list(args), cwd=root, env=environment,
                                capture_output=True, timeout=30)
        assert result.returncode == 0, (args, result.stderr.decode())
        return json.loads(result.stdout)

    def behavior(*args):
        return run("package-behavior-review", *args)

    def inventory(value):
        target_file = root / "inventory.json"
        target_file.write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": [{"type": "library", "name": "ase-fixture",
                            "version": value.split("@")[1].split("?")[0], "purl": value}],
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
    with (local_webhook(root, environment) if transport else nullcontext([])) as receipts:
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
            assert run(*deliver)["attempts"][0]["status"] == "delivered"
            assert run(*deliver)["attempts"] == []
            assert behavior("show", *args)["deliveries"][0]["state"] == "delivered"
            (key, payload), = receipts
            assert len(key) == 32 and payload == {
                "type": "ase.package_behavior.review", "schema_version": 1, "target_id": int(deployed),
                "evidence_id": int(ident), "maliciousness": "unconfirmed", "priority": "P1",
            }

    with subprocess.Popen(command + ["serve", "--port", "0"], cwd=root, env=environment,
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
            assert b"Package behavior reviews" in request("/", operator)[1]
            assert b"showBehavior" in request("/app.js", operator)[1]
            if dashboard:
                exercise_dashboard(url, operator, guarddog, browser_executable)
            events = json.loads(request("/api/audit", auditor)[1])["events"]
            reviews = [event for event in events if event["route_template"].endswith("/review")]
            assert any(event["principal"] == "operator" and event["http_status"] == 200 for event in reviews)
            assert any(event["principal"] == "auditor" and event["http_status"] == 403 for event in reviews)
        finally:
            server.terminate()
            server.wait(timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("profiles", type=Path, nargs="*", help="dedicated empty database profiles with absolute TLS paths")
    parser.add_argument("--transport", action="store_true", help="exercise a loopback TLS webhook with OpenSSL")
    parser.add_argument("--dashboard", action="store_true", help="exercise form submission with Playwright Chromium")
    parser.add_argument("--browser-executable", type=Path, help="use a preinstalled Chromium executable")
    args = parser.parse_args()
    binary = args.binary.resolve()
    profiles = [("sqlite", '[database]\npath = "behavior.db"\n')]
    profiles.extend((path.name, path.read_text(encoding="utf-8")) for path in args.profiles)
    for label, profile in profiles:
        with tempfile.TemporaryDirectory() as directory:
            exercise(binary, Path(directory), profile, args.transport, args.dashboard, args.browser_executable)
        print(f"{label}: package behavior provider, policy, inventory, review, queue and API contracts passed")


if __name__ == "__main__":
    main()
