"""Qualify oauth2-proxy OIDC login against a temporary issuer and the real A.S.E. API."""
import argparse
import base64
import hashlib
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
from threading import Thread
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor, ProxyHandler, Request

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


def b64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def qualify(ase, proxy, operator_mode=False, slack=None, chromium=None, redis_url=None):
    customer_mode = slack is not None
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = signing_key.public_key().public_numbers()
    group = "ase-operators" if operator_mode else "ase-auditors"
    operator, reader, gateway_token = (secrets.token_hex(32) for _ in range(3))
    browser_origin = "https://operators.example.invalid"
    codes = {}
    mode = "allowed"

    class Issuer(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send_json(self, data):
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urlsplit(self.path)
            if path.path == "/.well-known/openid-configuration":
                self.send_json({"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
                                "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
                                "id_token_signing_alg_values_supported": ["RS256"],
                                "code_challenge_methods_supported": ["S256"]})
            elif path.path == "/keys":
                self.send_json({"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "test",
                                          "n": b64url(public.n.to_bytes(256, "big")), "e": "AQAB"}]})
            elif path.path == "/authorize":
                params = parse_qs(path.query)
                assert params["client_id"] == ["ase-fixture"]
                assert params["redirect_uri"] == [gateway + "/oauth2/callback"]
                assert params["code_challenge_method"] == ["S256"] and params["nonce"]
                code = secrets.token_urlsafe(32)
                codes[code] = params
                self.send_response(302)
                self.send_header("Location", params["redirect_uri"][0] + "?" + urlencode(
                    {"code": code, "state": params["state"][0]}))
                self.end_headers()
            else:
                self.send_error(404)

        def do_POST(self):
            if self.path != "/token":
                return self.send_error(404)
            params = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            authorization = codes.pop(params["code"][0])
            assert b64url(hashlib.sha256(params["code_verifier"][0].encode()).digest()) == authorization["code_challenge"][0]
            now = int(time.time())
            claims = {"iss": issuer if mode != "wrong-issuer" else "https://other.invalid",
                      "sub": "second-subject" if mode == "second-operator" else "fixture", "iat": now - 3600, "exp": now - 1800 if mode == "expired" else now + 120,
                      "aud": "wrong-api" if mode == "wrong-audience" else "ase-fixture",
                      "nonce": "other" if mode == "wrong-nonce" else authorization["nonce"][0], "email": "tester@example.invalid",
                      "email_verified": True, "groups": [group] if mode != "wrong-group" else ["ase-auditors" if operator_mode else "other"]}
            token = jwt.encode(claims, other_key if mode == "wrong-key" else signing_key, algorithm="RS256", headers={"kid": "test"})
            self.send_json({"id_token": token, "access_token": "opaque-test-token",
                            "token_type": "Bearer", "expires_in": 120})

    with tempfile.TemporaryDirectory() as directory, ThreadingHTTPServer(("127.0.0.1", 0), Issuer) as idp:
        issuer = f"http://127.0.0.1:{idp.server_port}"
        Thread(target=idp.serve_forever, daemon=True).start()
        root = Path(directory)
        env = os.environ | {"ASE_API_TOKEN": operator, "ASE_AUDITOR_TOKEN": reader}
        if customer_mode:
            from slack_alert import seed_evaluation

            database = root / "test.db"
            subprocess.run([ase, "--database", database, "add", "fixture", "--version", "1"],
                           check=True, capture_output=True, timeout=10)
            evaluation = seed_evaluation(database)
            settings = root / "customer-policy.json"
            settings.write_text(json.dumps({"issuer": issuer, "group": group, "origin": browser_origin, "targets": [1]}))
            env.update(ASE_CUSTOMER_GATEWAY_CONFIG=str(settings), ASE_CUSTOMER_GATEWAY_TOKEN=gateway_token)
            project_token = secrets.token_hex(32)
            accounts = root / "machine-projects.json"
            accounts.write_text(json.dumps([{"name": "machine", "token_env": "FIXTURE_PROJECT_TOKEN", "targets": [1]}]))
            env.update(ASE_PROJECT_ACCOUNTS=str(accounts), FIXTURE_PROJECT_TOKEN=project_token)
        if operator_mode:
            settings = root / "operator-policy.json"
            settings.write_text(json.dumps({"issuer":issuer, "group":group, "origin":browser_origin}))
            env.update(ASE_OPERATOR_GATEWAY_CONFIG=str(settings), ASE_OPERATOR_GATEWAY_TOKEN=gateway_token)
            collision = subprocess.run([ase, "--database", root / "test.db", "serve", "--port", "0"],
                env=env | {"ASE_OPERATOR_GATEWAY_TOKEN":reader}, capture_output=True, timeout=5)
            assert collision.returncode != 0 and b"distinct tokens" in collision.stderr
        with (root / "ase.log").open("w+") as log:
            api = subprocess.Popen([ase, "--database", root / "test.db", "serve", "--port", "0"],
                                   env=env, stderr=log)
            try:
                for _ in range(200):
                    text = (root / "ase.log").read_text()
                    if "listening at " in text:
                        break
                    assert api.poll() is None, text
                    time.sleep(0.05)
                upstream = text.split("listening at ")[1].splitlines()[0]
                with socket.socket() as s:
                    s.bind(("127.0.0.1", 0))
                    gateway = f"http://127.0.0.1:{s.getsockname()[1]}"
                name = ("oauth2-proxy-customer.yaml" if customer_mode else
                        "oauth2-proxy-operator.yaml" if operator_mode else "oauth2-proxy.yaml")
                shipped = Path(__file__).resolve().parents[1] / "integrations" / name
                config = root / "proxy.yaml"
                config.write_text(shipped.read_text().replace("127.0.0.1:4181" if operator_mode else "127.0.0.1:4180", urlsplit(gateway).netloc)
                                  .replace("http://127.0.0.1:8787", upstream))
                env = os.environ | {"ASE_OIDC_CLIENT_ID": "ase-fixture", "ASE_OIDC_CLIENT_SECRET": secrets.token_hex(32),
                                    "ASE_OIDC_ISSUER": issuer, "ASE_OIDC_GROUP": group,
                                    "ASE_GATEWAY_AUTHORIZATION": "Bearer " + reader,
                                    "ASE_OIDC_OPERATOR_GROUP": group,
                                    "ASE_OPERATOR_GATEWAY_AUTHORIZATION": "Bearer " + gateway_token,
                                    "ASE_CUSTOMER_GATEWAY_AUTHORIZATION": "Bearer " + gateway_token,
                                    "OAUTH2_PROXY_COOKIE_SECRET": b64url(secrets.token_bytes(32))}
                session_flags = []
                if customer_mode and redis_url:
                    env["OAUTH2_PROXY_REDIS_CONNECTION_URL"] = redis_url
                    session_flags.append("--session-store-type=redis")
                dashboard_config = shipped.with_name("oauth2-proxy-dashboard.cfg")
                with (root / "proxy.log").open("w") as output:
                    service = subprocess.Popen([proxy, "--config", dashboard_config, "--alpha-config", config,
                        "--redirect-url", gateway + "/oauth2/callback", "--email-domain", "example.invalid",
                        "--cookie-secure=false", "--cookie-samesite=lax", "--api-route=^/api/",
                        "--request-logging=false", "--skip-provider-button=" + str(customer_mode).lower(),
                        *session_flags], env=env, stdout=output, stderr=output)
                    try:
                        def request(client, path, base=gateway, **kwargs):
                            try:
                                with client.open(Request(base + path, **kwargs), timeout=5) as response:
                                    return response.status, response.read()
                            except HTTPError as error:
                                return error.code, error.read()

                        for _ in range(200):
                            assert service.poll() is None, (root / "proxy.log").read_text()
                            try:
                                if request(build_opener(ProxyHandler({})), "/ready")[0] == 200:
                                    break
                            except URLError:
                                pass
                            time.sleep(0.05)
                        if customer_mode:
                            customer_checks(request, gateway, upstream, issuer, group, operator,
                                            reader, gateway_token, project_token, slack, evaluation, chromium)
                            mode = "wrong-group"
                            unauthorized = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
                            assert request(unauthorized, "/oauth2/start?rd=/api/session")[0] == 403
                            assert request(unauthorized, "/?target=1&evaluation=" + str(evaluation))[0] == 200
                            assert request(unauthorized, "/api/session")[0] == 401
                            logs = (root / "proxy.log").read_text() + (root / "ase.log").read_text()
                            assert all(secret not in logs for secret in [operator, reader, gateway_token, project_token, "opaque-test-token"])
                            print("Anonymous dashboard and Slack reads, plus OIDC project scope and machine bearer authorization passed")
                            return
                        for mode in ["allowed", "wrong-group", "wrong-audience", "wrong-issuer",
                                     "expired", "wrong-key", "wrong-nonce"]:
                            client = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
                            assert request(client, "/api/targets", headers={"Authorization": "Bearer " + operator})[0] == 401
                            status, body = request(client, "/oauth2/start?rd=/api/targets")
                            if mode == "allowed":
                                assert status == 200 and json.loads(body) == [], (status, (root / "proxy.log").read_text().splitlines()[-4:])
                                if operator_mode:
                                    body = b'{"source":"gateway-fixture","name":"SSO registration"}'
                                    headers = {"Authorization":"Bearer " + reader, "X-Ase-Oidc-Subject":"forged",
                                               "X-Ase-Oidc-Group":"forged", "X-Ase-Oidc-Issuer":"forged",
                                               "Content-Type":"application/json"}
                                    for origin in [None, "null", "https://other.example.invalid", browser_origin + ".bad"]:
                                        attempted = headers if origin is None else headers | {"Origin":origin}
                                        assert request(client, "/api/targets", data=body, headers=attempted)[0] == 403
                                    assert json.loads(request(client, "/api/targets")[1]) == []
                                    assert request(client, "/api/targets", data=body,
                                        headers=headers | {"Origin":browser_origin})[0] == 200
                                    assert len(json.loads(request(client, "/api/targets")[1])) == 1
                                    events = json.loads(request(client, "/api/audit")[1])["events"]
                                    assert [e["http_status"] for e in events] == [403]*4+[200], events
                                    assert all(e["principal"] == "oidc:" + issuer + "#fixture" for e in events), events
                                    mode = "second-operator"
                                    second = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
                                    assert request(second, "/oauth2/start?rd=/api/targets")[0] == 200
                                    assert request(second, "/api/targets", data=b'{"source":"second-target"}',
                                        headers=headers | {"Origin":browser_origin})[0] == 200
                                    second_event = json.loads(request(second, "/api/audit")[1])["events"][-1]
                                    assert second_event["principal"] == "oidc:" + issuer + "#second-subject"
                                    assert second_event["http_status"] == 200
                                else:
                                    assert request(client, "/api/targets", data=b"{}",
                                        headers={"Authorization": "Bearer " + operator, "Content-Type": "application/json"})[0] == 403
                                assert request(client, "/api/targets")[0] == 200
                                assert b"Monitoring dashboard" in request(client, "/")[1]
                                assert b"/view-api/" in request(client, "/app.js")[1]
                                request(client, "/oauth2/sign_out?rd=/oauth2/sign_in")
                                assert request(client, "/api/targets")[0] == 401
                            else:
                                assert status != 200 or body.strip() != b"[]"
                                assert request(client, "/api/targets")[0] == 401
                        print("OIDC login and token restrictions passed:", "per-user operator audit and exact-origin writes" if operator_mode else "read-only auditor")
                    finally:
                        service.terminate()
                        service.wait(timeout=10)
            finally:
                api.terminate()
                api.wait(timeout=10)
                idp.shutdown()


def customer_checks(request, gateway, upstream, issuer, group, operator, reader,
                    gateway_token, project_token, slack, evaluation, chromium):
    from playwright.sync_api import sync_playwright

    def local_link(url):
        original = urlsplit(url)
        return original.path + "?" + original.query

    blocks = json.loads(slack.read_text())["blocks"]
    content = "\n".join(block["text"]["text"] for block in blocks if "text" in block)
    review = local_link(re.search(r"<([^<>]+)\|Review critical findings>", content)[1])
    report = local_link(re.search(r"<([^<>]+)\|View technical report>", content)[1])
    # Historical Slack links must still preserve exact package and finding scopes.
    grouped = report + "&group=2"
    single = report + "&finding=5"
    prefix = "/api/targets/1/evaluation-evidence?"
    evidence = prefix + urlsplit(grouped).query
    denied = evidence.replace("/targets/1/", "/targets/2/")
    public = build_opener(ProxyHandler({}))
    forge = {"X-Ase-Oidc-Issuer": issuer, "X-Ase-Oidc-Group": group, "X-Ase-Oidc-Subject": "forged"}
    assert request(public, grouped, base=upstream)[0] == 200
    assert request(public, "/app.js", base=upstream)[0] == 200
    assert request(public, "/view-api/targets", base=upstream)[0] == 200
    assert request(public, "/view-api/targets", base=upstream, method="POST")[0] == 405
    assert request(public, evidence, base=upstream, headers=forge)[0] == 401
    assert request(public, evidence, base=upstream, headers={"Authorization": "Bearer " + gateway_token})[0] == 403
    assert request(public, evidence, base=upstream, headers=forge | {"Authorization": "Bearer bad"})[0] == 401
    for token, role in [(operator, "operator"), (reader, "auditor"), (project_token, "project_auditor")]:
        headers = {"Authorization": "Bearer " + token}
        status, body = request(public, "/api/session", base=upstream, headers=headers)
        assert status == 200 and json.loads(body)["role"] == role
        assert request(public, evidence, base=upstream, headers=headers)[0] == 200
    assert request(public, denied, base=upstream, headers={"Authorization": "Bearer " + project_token})[0] == 403

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=chromium, args=["--no-sandbox"])
        context = browser.new_context()
        page = context.new_page()
        requests = []
        page.on("request", requests.append)
        page.goto(gateway + grouped)
        page.get_by_role("heading", name=f"Storefront · Evaluation #{evaluation}").wait_for()
        assert page.url == gateway + grouped and page.locator("#login").is_hidden()
        assert not any(urlsplit(request.url).path == "/authorize" for request in requests), [
            urlsplit(request.url).path for request in requests
        ]
        assert not context.cookies()
        panel = page.locator("#evaluationEvidence")
        assert panel.get_by_role("heading", level=3).count() == 4
        assert panel.get_by_role("link", name="Advisory CVE-2026-10002").get_attribute("href") == "https://www.cve.org/CVERecord?id=CVE-2026-10002"
        assert panel.get_by_text("Reported fixes 1.0.1", exact=False).count() == 2
        for fix in ("Reported fixes 1.0.2", "Reported fixes 1.1.0, 2.0.0"):
            assert panel.get_by_text(fix, exact=False).count() == 1
        requests.clear()
        page.goto(gateway + single)
        page.get_by_role("heading", name="vendor/parser · 1.0.0 · CVE-2026-10004").wait_for()
        assert page.url == gateway + single and page.locator("#login").is_hidden()
        assert not any(urlsplit(request.url).path == "/authorize" for request in requests), [
            urlsplit(request.url).path for request in requests
        ]
        page.goto(gateway + report)
        page.get_by_role("heading", name=f"Storefront · Evaluation #{evaluation}").wait_for()
        assert page.url == gateway + report
        assert panel.get_by_role("heading", level=3).count() == 11
        page.goto(gateway + review)
        page.get_by_role("heading", name=f"Storefront · Evaluation #{evaluation}").wait_for()
        assert page.url == gateway + review
        assert panel.get_by_role("heading", level=3).count() == 6
        critical_matches = context.request.get(gateway + prefix.replace("/api/", "/view-api/") + urlsplit(review).query)
        assert critical_matches.ok
        selected = critical_matches.json()
        assert selected["evaluation"] == evaluation and selected["counts"]["critical"] == 6
        assert [match["index"] for match in selected["findings"]] == [1, 2, 3, 5, 6, 7]
        assert {match["severity"] for match in selected["findings"]} == {"critical"}
        assert all("authorization" not in request.headers for request in requests)
        assert page.evaluate("localStorage.length + sessionStorage.length") == 0
        assert not context.cookies()
        assert context.request.post(gateway + "/view-api/targets", data={"source": "denied"},
                                    max_redirects=0).status in (401, 302, 403, 405)
        authenticated = context.request.get(gateway + "/oauth2/start?rd=/api/session")
        assert authenticated.ok and authenticated.json()["role"] == "project_auditor"
        response = context.request.get(gateway + evidence, headers=forge | {"Authorization": "Bearer " + operator,
            "X-Ase-Oidc-Group": "forged-group", "X-Ase-Oidc-Issuer": "https://forged.invalid"})
        assert response.ok
        group_matches = response.json()
        assert group_matches["evaluation"] == evaluation
        assert [match["index"] for match in group_matches["findings"]] == [1, 2, 3, 4]
        assert {match["severity"] for match in group_matches["findings"]} == {"critical", "high"}
        assert context.request.get(gateway + denied).status == 403
        assert context.request.post(gateway + "/api/targets", data={"source": "denied"}).status == 403
        assert context.request.get(gateway + evidence.replace("evaluation=" + str(evaluation), "evaluation=999")).status == 404
        page.goto(gateway + grouped.replace("target=1", "target=2"))
        page.get_by_text("Request failed (HTTP 404).", exact=True).wait_for()
        assert page.locator("#login").is_hidden()
        browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("proxy", type=Path)
    parser.add_argument("--slack", type=Path, help="captured production Slack alert for the customer fixture")
    parser.add_argument("--browser-executable", type=Path)
    parser.add_argument("--redis-url", help="disposable Redis URL for the customer session store")
    args = parser.parse_args()
    for operator_mode in (False, True):
        qualify(args.ase.resolve(), args.proxy.resolve(), operator_mode)
    if args.slack:
        qualify(args.ase.resolve(), args.proxy.resolve(), slack=args.slack, chromium=args.browser_executable, redis_url=args.redis_url)
