"""Verify process-per-organization isolation with two disposable loopback instances."""

import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener


def request(url, token, path, data=None):
    body = None if data is None else json.dumps(data).encode()
    req = Request(url + "/api/" + path, data=body, headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json",
    })
    try:
        with build_opener(ProxyHandler({})).open(req, timeout=10) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


def qualify(binary):
    with tempfile.TemporaryDirectory() as temp, ExitStack() as cleanup:
        organizations = []
        for name in ("north", "south"):
            directory = Path(temp, name)
            directory.mkdir(mode=0o700)
            profile = directory / "monitor.toml"
            operator, auditor = secrets.token_urlsafe(40), secrets.token_urlsafe(40)
            env = {key: value for key, value in os.environ.items() if not key.startswith("ASE_")}
            env.update(ASE_API_TOKEN=operator, ASE_AUDITOR_TOKEN=auditor)
            command = [binary, "--config", profile]
            def run(*args):
                return json.loads(subprocess.check_output(command + list(args), env=env, cwd=directory))
            subprocess.run([binary, "init", "--setup", profile], cwd=directory, env=env,
                           check=True, stdout=subprocess.DEVNULL)
            assert run("add", "openssl", "--version", "3.0", "--owner", name)["id"] == 1
            server = subprocess.Popen(command + ["serve", "--port", "0"], cwd=directory, env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            cleanup.callback(server.wait)
            cleanup.callback(server.terminate)
            url = server.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
            assert url.startswith("http://127.0.0.1:")
            organizations.append((name, url, operator, auditor))
        for index, (name, url, operator, auditor) in enumerate(organizations):
            _, _, other_operator, other_auditor = organizations[1-index]
            status, data = request(url, auditor, "targets")
            assert status == 200 and [r["owner"] for r in json.loads(data)] == [name]
            for path in ("targets", "targets/1/schedule", "exposure?advisory=fixture", "destinations"):
                for credential in (other_operator, other_auditor):
                    assert request(url, credential, path)[0] == 401
            schedule = {"every_seconds": 3600, "scan_grype": True}
            assert request(url, other_operator, "targets/1/schedule", schedule)[0] == 401
            assert request(url, auditor, "targets/1/schedule", schedule)[0] == 403
            if index == 0:
                assert request(url, operator, "targets/1/schedule", schedule)[0] == 200
        first = json.loads(request(organizations[0][1], organizations[0][3], "targets/1/schedule")[1])
        second = json.loads(request(organizations[1][1], organizations[1][3], "targets/1/schedule")[1])
        assert first != second and "3600" in json.dumps(first)
    print("Independent organizations retained distinct targets, credentials, schedules and report access.")


if __name__ == "__main__":
    qualify(str(Path(sys.argv[1]).resolve()))
