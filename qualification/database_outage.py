"""Interrupt a disposable SQL server after HTTPS acceptance but before the sender commits its receipt."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import tempfile
from threading import Thread
import time


def await_file(path, timeout):
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError(path.name)
        time.sleep(0.1)


def exercise(root, driver):
    def cli(profile, *command, success=True):
        result = subprocess.run(["/ase", "--config", root / profile, *command], cwd=root,
                                capture_output=True, timeout=45)
        if success:
            assert result.returncode == 0, result.stderr.decode()
            return json.loads(result.stdout)
        assert result.returncode != 0, "sender reported success during database outage"

    (root / "src.toml").write_text('[database]\npath="src.db"\n')
    section = "postgresql" if driver == "postgresql" else "mysql"
    (root / "db.toml").write_text(
        f'[database]\ndriver="{driver}"\n[database.{section}]\nurl_env="FIXTURE_DB"\ntls_ca="/tls/ca.pem"\n'
        '[notifications.ops]\nprovider="webhook"\nendpoint_env="FIXTURE_ENDPOINT"\nallowed_host="receiver.test"\n'
    )
    cli("src.toml", "add", "demo", "--version", "1")
    with sqlite3.connect(root / "src.db") as db:
        db.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(1,1,'OSV',?)",
                   (json.dumps({"status": "queried", "coverage": {"package_queries": 0, "skipped": []},
                                "provider_report": {"findings": []}}).encode(),))
    evaluation = str(cli("src.toml", "evaluate", "--target", "1", "--allow-advisory-lookup")["evaluation_id"])
    cli("src.toml", "migrate-database", "--to-config", root / "db.toml")
    for owner in ["operations", "operations"]:
        cli("db.toml", "assign-owner", "--target", "1", "--owner", owner)
        assert cli("db.toml", "targets")[0]["owner"] == owner
    cli("db.toml", "notify", "enqueue", "--evaluation", evaluation, "--destination", "ops")
    receipts = []
    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            receipts.append((self.headers["Idempotency-Key"], self.rfile.read(int(self.headers["Content-Length"]))))
            if len(receipts) == 1:
                (root / "accepted").touch()
                await_file(root / "db-down", 20)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    with ThreadingHTTPServer(("127.0.0.1", 443), Receiver) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain("/tls/server.pem", "/tls/server.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        Thread(target=server.serve_forever, daemon=True).start()
        send = ["notify", "deliver", "--destination", "ops", "--allow-notification-delivery"]
        status = ["notify", "status", "--evaluation", evaluation]
        cli("db.toml", *send, success=False)
        (root / "sender-failed").touch()
        await_file(root / "db-up", 90)
        row, = cli("db.toml", *status)
        assert row["state"] == "leased" and row["attempts"] == 1, row
        assert not cli("db.toml", *send)["attempts"]
        delay = row["lease_expires_at"] - time.time()
        assert 0 < delay <= 121, delay
        time.sleep(delay + 0.2)
        cli("db.toml", *send)
        row, = cli("db.toml", *status)
        assert row["state"] == "delivered" and row["attempts"] == 2, row
        assert len(receipts) == 2 and receipts[0] == receipts[1] and receipts[0][0]
        assert not cli("db.toml", *send)["attempts"]
        print(json.dumps({"driver": driver, "attempts": 2, "identical_receipts": True,
                          "state": row["state"], "evaluation": evaluation}), flush=True)
        server.shutdown()


def docker(*args, **kw):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True, **kw).stdout.strip()


def qualify(binary, driver, image):
    with tempfile.TemporaryDirectory(prefix="ase-db-outage-") as temp:
        work = Path(temp)
        name = work.name
        tls = work / "tls"
        tls.mkdir()
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=tls, check=True, capture_output=True)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=ASE test CA",
                "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=db.test", "-keyout", "server.key", "-out", "req")
        (tls / "extensions").write_text("extendedKeyUsage=serverAuth\nsubjectAltName=DNS:db.test,DNS:receiver.test")
        openssl("x509", "-req", "-in", "req", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", "server.pem", "-days", "1", "-extfile", "extensions")
        # Only the fixture server files are visible to the database process.
        mount = []
        for file in ("server.pem", "server.key", "ca.pem"):
            (tls / file).chmod(0o444)
            mount.extend(["-v", f"{tls / file}:/tls/{file}:ro"])
        pw = secrets.token_hex(24)
        pg = driver == "postgresql"
        port = 5432 if pg else 3306
        server_env = work / "server.env"
        server_env.write_text(f"POSTGRES_PASSWORD={pw}\nPOSTGRES_DB=ase\nPOSTGRES_USER=ase\n" if pg else
                              f"MYSQL_DATABASE=ase\nMYSQL_USER=ase\nMYSQL_PASSWORD={pw}\nMYSQL_ROOT_PASSWORD={secrets.token_hex(24)}\n")
        server_env.chmod(0o600)
        env_file = work / "client.env"
        env_file.write_text(f"FIXTURE_DB={'postgresql' if pg else 'mysql'}://ase:{pw}@db.test:{port}/ase\n"
                            "SSL_CERT_FILE=/tls/ca.pem\nFIXTURE_ENDPOINT=https://receiver.test/ops\nNO_PROXY=*\n")
        env_file.chmod(0o600)
        state = work / "state"
        state.mkdir()
        settings = ["--entrypoint", "sh", image, "-ec",
                    "cp /tls/server.key /tmp/ase.key && chown postgres /tmp/ase.key && chmod 600 /tmp/ase.key && "
                    "exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tls/server.pem -c ssl_key_file=/tmp/ase.key"] if pg else [
            image, "--require-secure-transport=ON", "--ssl-ca=/tls/ca.pem", "--ssl-cert=/tls/server.pem", "--ssl-key=/tls/server.key"]
        db = client = None
        network = docker("network", "create", "--internal", name)
        try:
            db = docker("run", "-d", "--network", network, "--network-alias", "db.test", "--env-file",
                        server_env, *mount, *settings)
            def ready():
                probe = ["pg_isready", "-h", "127.0.0.1", "-U", "ase"] if pg else [
                    "sh", "-c", f'exec {driver} -uase -p"$MYSQL_PASSWORD" -h127.0.0.1 -e "SELECT 1"']
                for _ in range(60):
                    try:
                        docker("exec", db, *probe)
                        return
                    except subprocess.CalledProcessError:
                        time.sleep(1)
                raise TimeoutError("SQL server readiness")
            ready()
            client = docker("run", "-d", "--network", network, "--add-host", "receiver.test:127.0.0.1",
                            "--user", f"{os.getuid()}:{os.getgid()}", "--env-file", env_file,
                            "-v", f"{binary}:/ase:ro", "-v", f"{Path(__file__).resolve()}:/fixture.py:ro",
                            "-v", f"{state}:/state", *mount, "mcr.microsoft.com/playwright/python:v1.51.0-noble",
                            "python3", "/fixture.py", "--inside", driver)
            await_file(state / "accepted", 65)
            docker("kill", db)
            (state / "db-down").touch()
            await_file(state / "sender-failed", 65)
            docker("start", db)
            ready()
            (state / "db-up").touch()
            code = docker("wait", client, timeout=155)
            output = subprocess.run(["docker", "logs", client], text=True, capture_output=True, check=True)
            assert code == "0", output.stderr
            print(image, output.stdout.strip(), flush=True)
        finally:
            if client:
                if not (state / "sender-failed").exists():
                    subprocess.run(["docker", "logs", client], check=True)
                docker("rm", "-fv", client)
            if db:
                docker("rm", "-fv", db)
            docker("network", "rm", network)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver", choices=["postgresql", "mysql", "mariadb"])
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--image")
    parser.add_argument("--inside", action="store_true")
    options = parser.parse_args()
    if options.inside:
        exercise(Path("/state"), options.driver)
    else:
        default = {"postgresql": "postgres:17.12", "mysql": "mysql:8.4.10", "mariadb": "mariadb:11.8.9"}
        qualify(options.binary.resolve(strict=True), options.driver, options.image or default[options.driver])
