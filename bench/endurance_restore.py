"""Restore a SQLite endurance snapshot and verify its evidence and dashboard reads."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import time

import deployment as bench
from inventory_blob import decode_inventory


def signatures(db, query):
    return {row[0]: sha256(row[1]).hexdigest() for row in db.execute(query)}


def fingerprint(db):
    return {
        "inventories": {id: sha256(decode_inventory(raw)).hexdigest()
                        for id, raw in db.execute("SELECT id, raw FROM inventory_snapshots")},
        "scans": signatures(db, "SELECT id, report FROM provider_scans"),
        "evaluations": signatures(db, "SELECT id, report FROM advisory_evaluations"),
        "occurrences": dict(db.execute("SELECT id, state FROM advisory_occurrences")),
    }


def restore(source, baseline):
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("restore requires a disconnected namespace")
    restored = bench.WORK / "restored.db"
    if restored.exists():
        raise RuntimeError("refusing to replace the destination database")
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as original:
        with closing(sqlite3.connect(restored)) as copy:
            started = time.monotonic()
            original.backup(copy, pages=128)
            copy_seconds = time.monotonic() - started
            integrity = copy.execute("PRAGMA integrity_check").fetchall()
            foreign_keys = copy.execute("PRAGMA foreign_key_check").fetchall()
            assert integrity == [("ok",)] and not foreign_keys, (integrity, foreign_keys)
            restored_evidence = fingerprint(copy)
            projects = copy.execute("SELECT count(*) FROM targets").fetchone()[0]
            assert projects == 10 and all(restored_evidence.values()), restored_evidence
    if baseline:
        initial = json.loads(baseline.read_text())["evidence"]
        for kind, entries in initial.items():
            for identity, expected in entries.items():
                assert restored_evidence[kind].get(int(identity)) == expected, (kind, identity)

    token = secrets.token_urlsafe(32)
    env = dict(os.environ, HOME=str(bench.WORK), ASE_API_TOKEN=token)
    profile = bench.WORK / "restore.toml"
    profile.write_text('[database]\ndriver = "sqlite"\npath = "restored.db"\n')
    profile.chmod(0o600)
    command = [bench.ASE, "--config", str(profile), "serve", "--port", str(bench.PORT)]
    started = time.monotonic()
    with bench.server(command, env, "restored-api"):
        for _ in range(100):
            if bench.fetch("/api/targets", token)["status"] == 200:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("restored API failed to open")
        api_seconds = time.monotonic() - started
        api = [bench.fetch(route, token) for route in (
            "/api/targets", "/api/portfolio/overview", "/api/portfolio/vulnerabilities")]
        assert all(row["status"] == 200 for row in api), api
    print(json.dumps(dict(copy_seconds=copy_seconds, api_ready_seconds=api_seconds,
                          projects=projects, api=api, integrity=integrity,
                          foreign_keys=foreign_keys, evidence=restored_evidence), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    restore(args.source, args.baseline)
