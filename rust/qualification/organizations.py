"""Verify process-per-organization isolation with two disposable loopback instances."""

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
from contextlib import ExitStack
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener


def request(url, token, path, data=None, *, method=None):
    body = None if data is None else json.dumps(data).encode()
    req = Request(url + "/api/" + path, data=body, method=method, headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json",
    })
    try:
        with build_opener(ProxyHandler({})).open(req, timeout=10) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()
    except OSError as error:
        raise RuntimeError(f"{req.get_method()} /api/{path}: {type(error).__name__} ({error.errno})") from error


def qualify(binary, separate_users):
    with tempfile.TemporaryDirectory() as temp, ExitStack() as cleanup:
        organizations = []
        if separate_users:
            if os.geteuid() != 0:
                raise ValueError("--separate-users requires a disposable Linux container running as root")
            os.chmod(temp, 0o711)
        for index, name in enumerate(("north", "south")):
            directory = Path(temp, name)
            directory.mkdir(mode=0o700)
            identity = {}
            if separate_users:
                uid = 45001 + index
                os.chown(directory, uid, uid)
                identity = {"user": uid, "group": uid, "extra_groups": []}
            profile = directory / "monitor.toml"
            operator, auditor = secrets.token_urlsafe(40), secrets.token_urlsafe(40)
            env = {key: value for key, value in os.environ.items() if not key.startswith("ASE_")}
            env.update(ASE_API_TOKEN=operator, ASE_AUDITOR_TOKEN=auditor)
            command = [binary, "--config", profile]
            def run(*args):
                return json.loads(subprocess.check_output(command + list(args), env=env, cwd=directory, **identity))
            subprocess.run([binary, "init", "--setup", profile], cwd=directory, env=env,
                           check=True, stdout=subprocess.DEVNULL, **identity)
            assert run("add", "openssl", "--version", "3.0", "--owner", name)["id"] == 1
            server = subprocess.Popen(command + ["serve", "--port", "0"], cwd=directory, env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, **identity)
            cleanup.callback(server.wait)
            cleanup.callback(server.terminate)
            url = server.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
            assert url.startswith("http://127.0.0.1:")
            organizations.append((name, url, operator, auditor))
            if separate_users and index:
                other = Path(temp, "north")
                for path in (other / "monitor.toml", other / "ase.db"):
                    denied = subprocess.run(["cat", path], capture_output=True, cwd=directory, **identity)
                    assert denied.returncode and not denied.stdout
                forbidden = subprocess.run([binary, "--config", other / "monitor.toml", "targets"],
                                           env=env, cwd=directory, capture_output=True, **identity)
                assert forbidden.returncode and not forbidden.stdout
        for index, (name, url, operator, auditor) in enumerate(organizations):
            _, _, other_operator, other_auditor = organizations[1-index]
            status, data = request(url, auditor, "targets")
            assert status == 200 and [r["owner"] for r in json.loads(data)] == [name]
            for path in ("session", "access", "health", "audit", "profile", "targets", "destinations",
                         "exposure?advisory=fixture", "package-behavior", "package-behavior/1", "targets/1/inventory", "targets/1/graph",
                         "targets/1/lifecycle", "targets/1/risk-history", "targets/1/schedule",
                         "targets/1/remediation-plan", "targets/1/correlation", "targets/1/exceptions/1",
                         "targets/1/remediations/1", "evaluations/1/deliveries"):
                for credential in (other_operator, other_auditor):
                    assert request(url, credential, path)[0] == 401
            schedule = {"every_seconds": 3600, "scan_grype": True}
            assert request(url, other_operator, "targets/1/schedule", method="POST")[0] == 401
            for path in ("risk/simulate", "profile", "package-behavior", "package-behavior/1/review",
                         "package-behavior/1/notifications", "targets", "targets/1/inventory-policy", "targets/1/inventory",
                         "targets/1/owner", "targets/1/schedule", "targets/1/schedule/offline", "targets/1/schedule/pause",
                         "targets/1/exceptions/1", "targets/1/exception-records/1/revoke", "evaluations/1/deliveries"):
                # Authorization must decide before parsing a write payload. Use a
                # bodyless POST so an early denial leaves no unread request bytes.
                for credential, expected in ((auditor, 403), (other_operator, 401)):
                    status, _ = request(url, credential, path, method="POST")
                    assert status == expected, f"POST /api/{path}: expected {expected}, got {status}"
            if index == 0:
                assert request(url, operator, "targets/1/schedule", schedule)[0] == 200
        first = json.loads(request(organizations[0][1], organizations[0][3], "targets/1/schedule")[1])
        second = json.loads(request(organizations[1][1], organizations[1][3], "targets/1/schedule")[1])
        assert first != second and "3600" in json.dumps(first)
    print("Independent organizations retained distinct targets, credentials, schedules and report access.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--separate-users", action="store_true")
    args = parser.parse_args()
    qualify(str(args.binary.resolve()), args.separate_users)
