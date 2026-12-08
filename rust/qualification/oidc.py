"""Qualify oauth2-proxy OIDC login against a temporary issuer and the real A.S.E. API."""
import argparse
import base64
import hashlib
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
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


def qualify(ase, proxy):
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = signing_key.public_key().public_numbers()
    group, operator, reader = "ase-auditors", secrets.token_hex(32), secrets.token_hex(32)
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
                      "sub": "fixture", "iat": now - 3600, "exp": now - 1800 if mode == "expired" else now + 120,
                      "aud": "wrong-api" if mode == "wrong-audience" else "ase-fixture",
                      "nonce": "other" if mode == "wrong-nonce" else authorization["nonce"][0], "email": "tester@example.invalid",
                      "email_verified": True, "groups": [group] if mode != "wrong-group" else ["other"]}
            token = jwt.encode(claims, other_key if mode == "wrong-key" else signing_key, algorithm="RS256", headers={"kid": "test"})
            self.send_json({"id_token": token, "access_token": "opaque-test-token",
                            "token_type": "Bearer", "expires_in": 120})

    with tempfile.TemporaryDirectory() as directory, ThreadingHTTPServer(("127.0.0.1", 0), Issuer) as idp:
        issuer = f"http://127.0.0.1:{idp.server_port}"
        Thread(target=idp.serve_forever, daemon=True).start()
        root = Path(directory)
        env = os.environ | {"ASE_API_TOKEN": operator, "ASE_AUDITOR_TOKEN": reader}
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
                shipped = Path(__file__).resolve().parents[1] / "integrations" / "oauth2-proxy.yaml"
                config = root / "proxy.yaml"
                config.write_text(shipped.read_text().replace("127.0.0.1:4180", urlsplit(gateway).netloc)
                                  .replace("http://127.0.0.1:8787", upstream))
                env = os.environ | {"ASE_OIDC_CLIENT_ID": "ase-fixture", "ASE_OIDC_CLIENT_SECRET": secrets.token_hex(32),
                                    "ASE_OIDC_ISSUER": issuer, "ASE_OIDC_GROUP": group,
                                    "ASE_GATEWAY_AUTHORIZATION": "Bearer " + reader,
                                    "OAUTH2_PROXY_COOKIE_SECRET": b64url(secrets.token_bytes(32))}
                with (root / "proxy.log").open("w") as output:
                    service = subprocess.Popen([proxy, "--alpha-config", config,
                        "--redirect-url", gateway + "/oauth2/callback", "--email-domain", "example.invalid",
                        "--cookie-secure=false", "--cookie-samesite=lax", "--api-route=^/api/",
                        "--request-logging=false"], env=env, stdout=output, stderr=output)
                    try:
                        def request(client, path, **kwargs):
                            try:
                                with client.open(Request(gateway + path, **kwargs), timeout=5) as response:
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
                        for mode in ["allowed", "wrong-group", "wrong-audience", "wrong-issuer",
                                     "expired", "wrong-key", "wrong-nonce"]:
                            client = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
                            assert request(client, "/api/targets", headers={"Authorization": "Bearer " + operator})[0] == 401
                            status, body = request(client, "/oauth2/start?rd=/api/targets")
                            if mode == "allowed":
                                assert status == 200 and json.loads(body) == [], (status, (root / "proxy.log").read_text().splitlines()[-4:])
                                assert request(client, "/api/targets", data=b"{}",
                                    headers={"Authorization": "Bearer " + operator, "Content-Type": "application/json"})[0] == 403
                                assert request(client, "/api/targets")[0] == 200
                                assert b"Monitoring dashboard" in request(client, "/?sso=1")[1]
                                assert b"gatewaySession" in request(client, "/app.js")[1]
                                request(client, "/oauth2/sign_out?rd=/oauth2/sign_in")
                                assert request(client, "/api/targets")[0] == 401
                            else:
                                assert status != 200 or body.strip() != b"[]"
                                assert request(client, "/api/targets")[0] == 401
                        print("OIDC authorization-code/PKCE login, nonce, group and audience restrictions, and enforced read-only role passed.")
                    finally:
                        service.terminate()
                        service.wait(timeout=10)
            finally:
                api.terminate()
                api.wait(timeout=10)
                idp.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("proxy", type=Path)
    args = parser.parse_args()
    qualify(args.ase.resolve(), args.proxy.resolve())
