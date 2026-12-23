"""Verify populated transfers and abrupt interruption, optionally through empty TLS server profiles."""
import argparse
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import zlib

PURGED_TARGET = 10_000


@contextmanager
def database(path):
    with closing(sqlite3.connect(path)) as connection, connection:
        yield connection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("profiles", type=Path, nargs="*", help="empty destination profiles, in transfer order")
    parser.add_argument("--scale", action="store_true", help="include 8,192 targets and 128 MiB of synthetic snapshot data")
    args = parser.parse_args()
    binary = args.ase.resolve()

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        def profile(name):
            path = root / f"{name}.toml"
            path.write_text(f'[database]\npath = "{name}.db"\n')
            return path

        def run(profile, *cmd):
            return json.loads(subprocess.check_output([binary, "--config", profile, *cmd]))

        src = profile("original")
        dst = profile("recovered")
        run(src, "init")
        run(dst, "init")
        with database(root / "original.db") as db:
            db.executescript("""
                PRAGMA foreign_keys=ON;
                INSERT INTO targets(id,name,source,owner) VALUES (401,'fixture','demo:transfer','operator');
                INSERT INTO inventory_snapshots(id,target_id,digest,raw,component_count)
                    VALUES (402,401,zeroblob(32),zeroblob(8192),1);
                INSERT INTO inventory_observations(id,snapshot_id,origin,context)
                    VALUES (403,402,'import','deployed');
                INSERT INTO java_reachability (id,observation_id,selector_digest,recorded_at,report)
                    VALUES (414,403,zeroblob(32),1800000000,X'7b7d');
                INSERT INTO inventory_heads VALUES (401,zeroblob(32),403,7,1800000000);
                INSERT INTO provider_scans(id,snapshot_id,observation_id,provider,report)
                    VALUES (404,402,403,'osv',X'0001ff'),(405,402,403,'grype',X'ff02');
                INSERT INTO advisory_evaluations(id,scan_id,report) VALUES (406,404,X'aa00'),(407,405,X'bbff');
                INSERT INTO advisory_occurrences VALUES
                    (408,401,'osv','pkg:npm/transfer@1','EXAMPLE-1','observed',406,407,407);
                INSERT INTO advisory_occurrence_history VALUES (408,407,'observed',1);
                INSERT INTO advisory_exceptions VALUES (409,408,100,300,'one','Révisé',200,'two','closed');
                INSERT INTO evaluation_schedules VALUES (401,3600,1,600,620,100,200,200,99,3,17,403,0,1,1);
                INSERT INTO notification_deliveries
                    (id,evaluation_id,destination,idempotency_key,state,attempts,queued_at,next_attempt_at,
                     lease_expires_at,last_attempt_at,finished_at,last_outcome,urgent_priority,change_report)
                VALUES
                    (410,407,'ops','0123456789abcdef0123456789abcdef','failed',5,100,NULL,NULL,220,222,'attempts_exhausted',2,X'5b5d');
                INSERT INTO api_audit VALUES (412,1,2,'auditor','POST','/api/profile','{}',403),
                    (413,3,NULL,'operator','POST','/api/targets','{}',NULL);
                INSERT INTO package_behavior_evidence(id,evidence_key,release_key,purl,provider,report,recorded_at,principal)
                    VALUES (414,'fixture-receipt','fixture-release','pkg:npm/transfer@1','guarddog',X'7b7d',90,'fixture');
                INSERT INTO package_behavior_events(id,evidence_id,recorded_at,principal,action,reason,expires_at)
                    VALUES (415,414,100,'fixture','except','Révisé',300);
                INSERT INTO package_behavior_deliveries
                    (id,evidence_id,target_id,observation_id,requires_review,destination,idempotency_key,state,attempts,
                     queued_at,next_attempt_at,lease_expires_at,finished_at,last_outcome)
                    VALUES (416,414,401,403,1,'ops','1123456789abcdef0123456789abcdef','delivered',1,301,NULL,NULL,302,'delivered');
                INSERT INTO notification_watermarks VALUES (408,'ops',2),(408,'OPS',1);
                INSERT INTO notification_finding_watermarks VALUES (401,'ops',zeroblob(32),X'7b7d');
                INSERT INTO advisory_remediations VALUES
                    (411,408,'pkg:npm/transfer',406,405,'2026-01-01',X'5b5d','2026-01-02T12:34:56.789Z',407,405);
                INSERT INTO notification_deliveries
                    (id,evaluation_id,destination,queued_at,next_attempt_at,remediation_id)
                VALUES (417,406,'ops',304,304,411);
            """)
            db.execute("INSERT INTO project_purges VALUES (?)", (PURGED_TARGET,))

        # Change a late table after reading the first table. WAL lets the writer commit
        # while the source snapshot remains in use by the transfer.
        concurrent = profile("concurrent")
        run(concurrent, "init")
        with database(root / "original.db") as db:
            assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        with database(root / "concurrent.db") as db:
            db.execute("""
                CREATE TRIGGER wait_for_writer AFTER INSERT ON targets BEGIN
                    SELECT sum(x) FROM (
                        WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<2000000)
                        SELECT x FROM n
                    );
                END
            """)
        with subprocess.Popen([binary, "--config", src, "migrate-database", "--to-config", concurrent],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as copying:
            for _ in range(500):
                if copying.poll() is not None:
                    raise RuntimeError("concurrent transfer completed before the write")
                if (root / "concurrent.db-journal").exists():
                    break
                time.sleep(0.002)
            else:
                raise RuntimeError("concurrent destination never opened its write journal")
            with database(root / "original.db") as db:
                db.execute("UPDATE advisory_exceptions SET reason='concurrent update'")
            _, errors = copying.communicate(timeout=20)
            assert copying.returncode == 0, errors.decode()
        with database(root / "concurrent.db") as db:
            assert db.execute("SELECT reason FROM advisory_exceptions").fetchone() == ("Révisé",)
        with database(root / "original.db") as db:
            db.execute("UPDATE advisory_exceptions SET reason='Révisé'")

        # Hold the transaction after all application tables have received writes.
        with database(root / "recovered.db") as db:
            db.execute("""
                CREATE TRIGGER slow_transfer AFTER INSERT ON advisory_remediations BEGIN
                    SELECT sum(x) FROM (
                        WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<100000000)
                        SELECT x FROM n
                    );
                END
            """)
        process = subprocess.Popen([binary, "--config", src, "migrate-database", "--to-config", dst],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            for _ in range(500):
                if process.poll() is not None:
                    raise RuntimeError(process.communicate()[1].decode())
                if (root / "recovered.db-journal").exists():
                    break
                time.sleep(0.01)
            else:
                raise RuntimeError("destination never opened its write journal")
        finally:
            process.kill()
            process.wait()
        with database(root / "recovered.db") as db:
            assert db.execute("SELECT COUNT(*) FROM targets").fetchone() == (0,)
            db.execute("DROP TRIGGER slow_transfer")

        with database(root / "recovered.db") as db:
            db.execute("""
                CREATE TRIGGER reject_transfer AFTER INSERT ON advisory_remediations BEGIN
                    SELECT RAISE(ABORT, 'fixture interruption');
                END
            """)
        rejected = subprocess.run([binary, "--config", src, "migrate-database", "--to-config", dst],
                                  capture_output=True)
        assert rejected.returncode and b"copying advisory_remediations" in rejected.stderr
        with database(root / "recovered.db") as db:
            assert db.execute("SELECT COUNT(*) FROM targets").fetchone() == (0,)
            db.execute("DROP TRIGGER reject_transfer")
        if args.scale:
            with database(root / "original.db") as db:
                db.executescript("""
                    PRAGMA foreign_keys=ON;
                    WITH RECURSIVE ids(id) AS (VALUES(1000) UNION ALL SELECT id+1 FROM ids WHERE id<9191)
                    INSERT INTO targets(id,name,source) SELECT id,'scale-'||id,'fixture:'||id FROM ids;
                    INSERT INTO inventory_snapshots(id,target_id,digest,raw,component_count)
                        SELECT id,id,zeroblob(32),zeroblob(16384),0 FROM targets WHERE id>=1000;
                    INSERT INTO inventory_observations(id,snapshot_id,origin,context)
                        SELECT id,id,'import','unknown' FROM targets WHERE id>=1000;
                    INSERT INTO inventory_heads SELECT id,zeroblob(32),id,1,1800000000 FROM targets WHERE id>=1000;
                """)
        start = time.monotonic()
        expected = run(src, "migrate-database", "--to-config", dst)
        if args.scale:
            print(f"Transferred 8,192 additional targets and 128 MiB in {time.monotonic()-start:.2f}s", flush=True)
        assert all(table["rows"] for table in expected.values()), expected
        prev = dst
        for target in [*args.profiles, profile("final")]:
            evidence = run(prev, "migrate-database", "--to-config", target)
            assert evidence == expected, f"portable manifest changed for {target}"
            assert run(prev, "migrate-database", "--to-config", target, "--verify-only") == evidence
            duplicate = subprocess.run([binary, "--config", prev, "migrate-database", "--to-config", target],
                                       capture_output=True)
            assert duplicate.returncode and b"destination contains" in duplicate.stderr
            prev = target
        with database(root / "original.db") as src_db, database(root / "final.db") as final:
            tables = {row[0] for row in src_db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            assert tables - {"_sqlx_migrations"} == set(expected)
            for table in expected:
                order = "target_id" if table == "project_purges" else "1,2"
                query = f"SELECT * FROM {table} ORDER BY {order}"
                for before, after in zip(src_db.execute(query), final.execute(query), strict=True):
                    if table == "inventory_snapshots":
                        stored = after[3]
                        assert stored.startswith(b"\xffASE\x01") and len(stored) < len(before[3])
                        after = (*after[:3], zlib.decompress(stored[9:]), *after[4:])
                    assert before == after, table
            assert not final.execute("PRAGMA foreign_key_check").fetchall()
        for target in [*args.profiles, prev]:
            assert run(target, "add", "demo:after-transfer")["id"] > PURGED_TARGET
        mismatch = subprocess.run([binary, "--config", src, "migrate-database", "--to-config", prev,
                                   "--verify-only"], capture_output=True)
        assert mismatch.returncode and b"mismatch in targets" in mismatch.stderr
        print(f"{len(expected)} populated tables verified over {len(args.profiles) + 2} transfers; "
              "interrupted transaction recovered; overwrite refused; generated IDs advanced")


if __name__ == "__main__":
    main()
