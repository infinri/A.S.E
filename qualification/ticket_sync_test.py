"""Check native pagination and historical ticket identities without tracker access."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


def qualify(binary):
    wrapper = Path(__file__).resolve().parents[1] / "bin/ase-sync-tickets"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        profile = root / "profile.toml"
        profile.write_text('[database]\npath = "dev.db"\n')
        native = [binary, "--config", profile]
        subprocess.run([*native, "init"], cwd=root, check=True, capture_output=True)
        with closing(sqlite3.connect(root / "dev.db")) as db, db:
            db.executescript("""
                INSERT INTO targets(id,name,source) VALUES(1,'example','test');
                INSERT INTO inventory_snapshots(id,target_id,digest,raw,component_count) VALUES(1,1,zeroblob(32),X'7B7D',0);
                INSERT INTO inventory_observations(id,snapshot_id,origin,context) VALUES(1,1,'import','declared');
                INSERT INTO inventory_heads(target_id,digest,observation_id) VALUES(1,zeroblob(32),1);
                INSERT INTO provider_scans(id,snapshot_id,observation_id,provider,report) VALUES(1,1,1,'OSV',X'7B7D');
                INSERT INTO advisory_evaluations(id,scan_id,report) VALUES(1,1,X'7B7D');
            """)
            for number in range(1, 103):
                db.execute("""INSERT INTO advisory_occurrences(id,target_id,provider,purl,advisory_id,
                              state,first_evaluation_id,last_match_evaluation_id,state_evaluation_id)
                              VALUES (?,1,'OSV','pkg:npm/example@1',?,'observed',1,1,1)""",
                           (number, f"TEST-ñ🐈-{number}"))
                db.execute("INSERT INTO notification_watermarks VALUES(?,?,1)",
                           (number, "other" if number == 102 else "ticketing"))
        installation = "a06f3353-68e8-4d9f-b97e-066a702f23c0"
        route = root / "route.toml"
        route.write_text(f'''installation = "{installation}"
target = 1
destination = "ticketing"
provider = "github"
repository = "Example/Tracker"
token_env = "ASE_TEST_TOKEN"
''')
        state = root / "tickets.db"
        args = ["--route", route, "--state", state]
        output = subprocess.check_output([*native, "sync-tickets", *args], cwd=root)
        assert output == subprocess.check_output(
            [sys.executable, wrapper, "--ase", binary, "--profile", profile, *args], cwd=root)
        rows = [json.loads(line) for line in output.splitlines()]
        assert len(rows) == 101 and not state.exists() and not (root / "tickets.db.lock").exists()
        for number, row in enumerate(rows, 1):
            identity = [installation, "github", ["example/tracker"], 1, "ticketing", "test",
                        number, "OSV", "pkg:npm/example@1", f"TEST-ñ🐈-{number}"]
            digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
            assert row == {"occurrence": number, "binding": "ase-ticket-" + digest[:48], "status": "preview"}


if __name__ == "__main__":
    qualify(Path(sys.argv[1]).resolve())
