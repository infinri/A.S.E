"""Measure authenticated portfolio reads on a disposable copy of a SQLite snapshot."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time

from deployment_summary import latency


def status(pid):
    path = Path(f"/proc/{pid}")
    ticks = (path / "stat").read_text().rsplit(")", 1)[1].split()
    cpu = (int(ticks[11]) + int(ticks[12])) / os.sysconf("SC_CLK_TCK")
    rss = next(int(line.split()[1]) for line in (path / "status").read_text().splitlines()
               if line.startswith("VmHWM:"))
    return cpu, rss


def run(binary, database, repeats):
    database = database.resolve(strict=True)
    with TemporaryDirectory(prefix="ase-portfolio-") as temp:
        copy = Path(temp) / "state.db"
        with sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True) as source, sqlite3.connect(copy) as dest:
            source.backup(dest)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        env = {"PATH": os.environ["PATH"], "HOME": temp, "ASE_API_TOKEN": secrets.token_urlsafe(32)}
        headers = {"Authorization": f"Bearer {env['ASE_API_TOKEN']}"}

        def get(connection, path):
            start = time.perf_counter()
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            body = response.read()
            if response.status != 200:
                raise RuntimeError(f"{path}: HTTP {response.status}")
            return body, {"ms": (time.perf_counter() - start) * 1000, "status": response.status, "phase": path}

        log = Path(temp) / "server.log"
        with log.open("w") as output, subprocess.Popen(
                [binary, "--database", copy, "serve", "--port", str(port)],
                cwd=temp, env=env, stdout=output, stderr=subprocess.STDOUT) as server:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                for _ in range(300):
                    try:
                        get(connection, "/api/targets")
                        break
                    except ConnectionRefusedError:
                        connection.close()
                        if server.poll() is not None:
                            raise RuntimeError(log.read_text())
                        time.sleep(0.01)
                else:
                    raise RuntimeError("A.S.E. did not start")
                samples = {}
                for path in ("/api/portfolio/overview", "/api/portfolio/overview?target=1", "/api/portfolio/technologies",
                             "/api/portfolio/vulnerabilities"):
                    body, _ = get(connection, path)
                    start_cpu, _ = status(server.pid)
                    responses = [get(connection, path)[1] for _ in range(repeats)]
                    end_cpu, rss = status(server.pid)
                    canonical = json.dumps(json.loads(body), sort_keys=True)
                    samples[path] = dict(latency(responses, path), server_cpu_seconds=round(end_cpu - start_cpu, 3),
                                         cumulative_peak_rss_kib=rss,
                                         response_sha256=hashlib.sha256(canonical.encode()).hexdigest())
                return samples
            finally:
                connection.close()
                server.terminate()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("--repeats", type=int, default=200)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    print(json.dumps(run(args.binary.resolve(strict=True), args.database, args.repeats), indent=2))
