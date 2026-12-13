"""Replay governance reads and audited HTTP writes on SQLite and fresh server profiles."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import urllib.error
import urllib.request


def qualify(binary, profiles):
    def run(profile, *args):
        return json.loads(subprocess.check_output([binary, "--config", profile, *args]))

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sqlite = root / "sqlite.toml"
        sqlite.write_text('[database]\npath="seed.db"\n')
        first = run(sqlite, "add", "test:audit", "--owner", "ops")["id"]
        other = run(sqlite, "add", "test:other")["id"]
        sbom = root / "sbom.json"
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}))
        snap = run(sqlite, "import", sbom, "--target", str(first), "--context", "deployed")
        with closing(sqlite3.connect(root / "seed.db")) as db, db:
            scan = db.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,'OSV',?)",
                              (snap["id"], snap["provenance"]["id"], b'{}')).lastrowid
            for version in (None, "review-1", "review-2"):
                advisory = {"advisory": {"id": "TEST-1"}, "assessment": {"priority": "undetermined"}}
                if version:
                    advisory["business_policy"] = {"status": "evaluated", "decision": {"policy_version": version}}
                raw = json.dumps({"scan_id": scan, "observation_id": snap["provenance"]["id"],
                                  "advisories": [advisory]}).encode()
                db.execute("INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?)", (scan, raw))
        for profile in profiles:
            run(sqlite, "migrate-database", "--to-config", profile)
        for profile in [sqlite, *profiles]:
            history = run(profile, "risk-history", "--target", str(first))
            assert [e["reviews"][0]["business_policy"]["decision"]["policy_version"]
                    for e in history["evaluations"] if e["reviews"]] == ["review-1", "review-2"]
            assert not run(profile, "risk-history", "--target", str(other))["evaluations"]
            operator, auditor = secrets.token_hex(24), secrets.token_hex(24)
            env = {**os.environ, "ASE_API_TOKEN": operator, "ASE_AUDITOR_TOKEN": auditor}
            with subprocess.Popen([binary, "--config", profile, "serve", "--port", "0"],
                                  stderr=subprocess.PIPE, text=True, env=env) as server:
                try:
                    address = server.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
                    assert address.startswith("http://127.0.0.1:")
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

                    def request(token, method, path, body=None):
                        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
                        req = urllib.request.Request(address + "/api/" + path, data=body, headers=headers, method=method)
                        try:
                            with opener.open(req, timeout=10) as result:
                                return result.status, result.read()
                        except urllib.error.HTTPError as error:
                            return error.code, error.read()

                    lifecycle = f"targets/{first}/lifecycle"
                    full = json.loads(request(auditor, "GET", lifecycle)[1])
                    assert full["evaluation"]["report"]["scan_id"] == scan
                    full["evaluation"]["report"] = None
                    assert json.loads(request(auditor, "GET", lifecycle + "?report=false&after=0")[1]) == full
                    path = f"targets/{first}/owner"
                    assert request(auditor, "POST", path + "?case=private-audit-marker",
                                   b'{"owner":"private-audit-marker"}')[0] == 403
                    assert request(operator, "POST", path, b'{"owner":"updated-operator"}')[0] == 200
                    status, raw = request(auditor, "GET", "audit")
                    assert status == 200
                    assert run(profile, "audit") == json.loads(raw)
                    events = json.loads(raw)["events"]
                    assert [(e["principal"], e["http_status"]) for e in events] == [("auditor", 403), ("operator", 200)]
                    assert all(json.loads(e["resource_ids"]) == {"target": first} and e["finished_at"] for e in events)
                    assert all(x.encode() not in raw for x in [operator, auditor, "private-audit-marker", "updated-operator"])
                    assert not json.loads(request(auditor, "GET", "audit?after=" + str(events[-1]["id"]))[1])["events"]
                finally:
                    server.terminate()
            print(f"{profile.stem}: scoped policy history, denied and authorized journal outcomes, redaction and cursor passed.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda p: Path(p).resolve())
    parser.add_argument("profiles", nargs="*", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    qualify(args.binary, args.profiles)
