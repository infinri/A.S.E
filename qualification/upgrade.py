"""Rehearse a SQLite binary upgrade and restore with two explicit A.S.E. executables."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile


def backup(source, destination):
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as reader:
        with closing(sqlite3.connect(destination)) as writer:
            reader.backup(writer)
            assert writer.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def run(binary, database, *args):
    return json.loads(subprocess.check_output([binary, "--database", database, *args]))


def qualify(previous, candidate, root):
    active = root / "active.db"
    snapshot = root / "pre-upgrade.db"
    restored = root / "restored.db"
    run(previous, active, "init")
    target = run(previous, active, "add", "openssl", "--version", "3.0", "--owner", "operations")
    args = ["inventory", "--target", str(target["id"])]
    baseline = run(previous, active, *args)
    backup(active, snapshot)
    assert run(candidate, active, *args) == baseline
    run(candidate, active, "add", "rollback-check")
    assert len(run(candidate, active, "targets")) == 2
    backup(snapshot, restored)
    assert run(previous, restored, "targets") == [target]
    assert run(previous, restored, *args) == baseline
    print("Candidate read prior inventory and committed new work; prior executable reopened "
          "the verified restore point with original target, provenance and inventory.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        qualify(args.previous.resolve(), args.candidate.resolve(), Path(tmp))
