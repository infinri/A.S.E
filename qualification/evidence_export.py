"""Collect and verify paginated governance evidence against a disposable A.S.E. API."""
import argparse
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from threading import Thread
from zipfile import ZipFile


def qualify(binary):
    tool = Path(__file__).resolve().parents[1] / "bin/ase-export-evidence"
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        directory = root / "accounts.json"
        directory.write_text(json.dumps([{"name": "collector", "targets": [1], "token_env": "ASE_PROJECT_TEST"}]))
        auditor, project = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        env = {k: v for k, v in os.environ.items() if not k.startswith("ASE_")}
        env.update(ASE_API_TOKEN=secrets.token_urlsafe(32), ASE_AUDITOR_TOKEN=auditor,
                   ASE_PROJECT_ACCOUNTS=str(directory), ASE_PROJECT_TEST=project)
        def run(*args):
            return json.loads(subprocess.check_output([binary, *args], env=env, cwd=root))
        assert run("add", "openssl", "--version", "3.0")["id"] == 1
        assert run("add", "openssl", "--version", "1.1")["id"] == 2
        with closing(sqlite3.connect(root / "ase.db")) as db, db:
            snapshot, observation = db.execute(
                "SELECT snapshot_id,id FROM inventory_observations ORDER BY id LIMIT 1").fetchone()
            scan = db.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,'OSV',?)",
                              (snapshot, observation, b'{}')).lastrowid
            for i in range(11):
                eid = db.execute("INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?)",
                                 (scan, json.dumps({"scan_id": scan, "observation_id": observation, "advisories": []}).encode())).lastrowid
            db.executemany("INSERT INTO advisory_occurrences(target_id,provider,purl,advisory_id,state,first_evaluation_id,last_match_evaluation_id,state_evaluation_id) VALUES(1,'OSV',?,'TEST','observed',?,?,?)",
                           [(f"pkg:cargo/item{i}@1", eid, eid, eid) for i in range(101)])
            db.executemany("INSERT INTO api_audit(started_at,principal,request_method,route_template,resource_ids) VALUES(?,'operator','POST','/api/targets','{}')",
                           [(i,) for i in range(101)])

        def execute(*args, token="", ok=True):
            result = subprocess.run([binary, "export-evidence", *args], cwd=root,
                                    env={**env, "ASE_EVIDENCE_TOKEN": token}, capture_output=True)
            assert (result.returncode == 0) == ok, result.stderr.decode()
            return result
        def collect(origin, filename, token, target="1", *extra, ok=True):
            return execute("collect", "--target", target, "--origin", origin,
                           "--output", filename, *extra, token=token, ok=ok)

        with subprocess.Popen([binary, "serve", "--port", "0"], cwd=root, env=env,
                              stderr=subprocess.PIPE, text=True) as api:
            try:
                origin = api.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
                assert origin.startswith("http://127.0.0.1:")
                collect(origin, "project.zip", project)
                collect(origin, "other.zip", project, "2", ok=False)
                collect(origin, "forbidden.zip", project, "1", "--organization-wide", ok=False)
                collect(origin, "organization.zip", auditor, "1", "--organization-wide")
                saved = (root / "project.zip").read_bytes()
                collect(origin, "project.zip", auditor, ok=False)
                assert (root / "project.zip").read_bytes() == saved
                assert not (root / "other.zip").exists() and not (root / "forbidden.zip").exists()
            finally:
                api.terminate()
        for name in ["project.zip", "organization.zip"]:
            execute("verify", name)
            subprocess.run([sys.executable, tool, "--ase", binary, "verify", name], cwd=root, check=True)
            with ZipFile(root / name) as bundle:
                members = set(bundle.namelist())
                assert {"risk/after-10.json", "lifecycle/after-100.json", "inventory.json"} <= members
                assert ("organization/access.json" in members) == (name == "organization.zip")
                assert ("organization/audit/after-100.json" in members) == (name == "organization.zip")
                assert all(project.encode() not in bundle.read(path) and auditor.encode() not in bundle.read(path)
                           for path in members)
        with ZipFile(root / "project.zip") as archive, ZipFile(root / "altered.zip", "w") as altered:
            for name in archive.namelist():
                altered.writestr(name, b"{}" if name == "inventory.json" else archive.read(name))
        execute("verify", "altered.zip", ok=False)
        # Independent Python ZIP, including a same-length modification.
        payload = b'{"ok":true}'
        manifest = {"format": "ase-evidence-v1", "target": 1, "files": [{
            "member": "inventory.json", "bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }]}
        for name, data in [("legacy.zip", payload), ("changed.zip", payload.upper())]:
            with ZipFile(root / name, "w") as archive:
                archive.writestr("inventory.json", data)
                archive.writestr("manifest.json", json.dumps(manifest, indent=2) + "\n")
            execute("verify", name, ok=data == payload)
        calls = []
        class Fault(BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append(self.path)
                if self.path == "/api/session":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"role":"auditor"}')
                elif self.path == "/api/targets/2/inventory":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"snapshot":{"target_id":1}}')
                else:
                    self.send_response(302)
                    self.send_header("Location", "/unauthorized-destination")
                    self.end_headers()
            def log_message(self, *args):
                pass
        with ThreadingHTTPServer(("127.0.0.1", 0), Fault) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                origin = f"http://127.0.0.1:{server.server_port}"
                collect(origin, "redirect.zip", auditor, ok=False)
                collect(origin, "mismatch.zip", auditor, "2", ok=False)
            finally:
                server.shutdown()
                worker.join()
        assert calls == ["/api/session", "/api/targets/1/inventory",
                         "/api/session", "/api/targets/2/inventory"]
        assert not (root / "mismatch.zip").exists()
        assert not (root / "redirect.zip").exists() and not list(root.glob(".ase-evidence-*"))
    print("Live project and auditor bundles verified offline; paging, denied scope, redirection, tampering and overwrite checks passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda p: Path(p).resolve())
    qualify(parser.parse_args().binary)
