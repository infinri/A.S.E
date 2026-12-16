"""Qualify all notification transports in a network-disabled container with loopback aliases."""
import argparse
from collections import defaultdict
from email import message_from_bytes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
from socketserver import StreamRequestHandler, ThreadingTCPServer
import sqlite3
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time


def qualify(binary, root, interrupted_destination):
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
                print(f'allowed_host="{host}"\nendpoint_env="{variable}"', file=file)
    def run(*args, success=True):
        result = subprocess.run([binary, "--config", profile, *args], cwd=root, env=env, capture_output=True, timeout=45)
        assert (result.returncode == 0) == success, (args, result.stdout, result.stderr)
        return json.loads(result.stdout)

    run("add", "fixture", "--version", "1")
    with sqlite3.connect(root / "ase.db") as db:
        db.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(1,1,'OSV',?)",
                   (json.dumps({"status": "queried", "coverage": {"package_queries": 0, "skipped": []},
                                "provider_report": {"findings": []}}).encode(),))
    evaluation = str(run("evaluate", "--target", "1", "--allow-advisory-lookup")["evaluation_id"])
    destinations = [arg for name in hosts for arg in ("--destination", name)]
    queue = ["notify", "enqueue", "--evaluation", evaluation, *destinations]
    queued = run(*queue)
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
        assert "text" in received["slack"][0][1]
        assert received["teams"][0][1]["attachments"][0]["content"]["type"] == "AdaptiveCard"
        assert received["email"][0]["To"] == "inbox@example.test" and received["email"][0]["Message-ID"]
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
    print("Four synthetic transports verified, including HTTP 429 retry.")
    print(f"Local {interrupted_destination} receiver accepted two identical requests with the same nonempty idempotency key after sender interruption.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--interrupt", choices=("webhook", "slack"), default="webhook")
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        qualify(args.binary.resolve(), Path(directory), args.interrupt)
