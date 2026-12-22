"""Measure offline CLI correlation and first Grype evaluation against captured evidence."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time

from deployment_summary import latency


def run(binary, root, repeats):
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/regex-provider-snapshot.json"
    reports = json.loads(fixture.read_text())
    inventory = root / "inventory.json"
    inventory.write_text(json.dumps(reports["inventory"]))

    def call(database, *args):
        start = time.perf_counter()
        result = subprocess.run([binary, "--database", database, *args], cwd=root, check=True, capture_output=True)
        return json.loads(result.stdout), (time.perf_counter() - start) * 1000

    base = root / "base.db"
    call(base, "add", "fixture:regex")
    snapshot, _ = call(base, "import", inventory, "--target", "1", "--context", "deployed")
    reports["grype"]["provider_report"]["database"]["built"] = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(base) as database:
        for key, provider in (("osv", "OSV"), ("grype", "grype")):
            scan = database.execute(
                "INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,?,?)",
                (snapshot["id"], snapshot["provenance"]["id"], provider, json.dumps(reports[key]).encode()),
            )
            if key == "osv":
                database.execute("INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?)",
                                 (scan.lastrowid, json.dumps(reports["evaluation"]["report"]).encode()))
    samples = []
    for number in range(repeats):
        trial = root / f"trial-{number}.db"
        with sqlite3.connect(base) as source, sqlite3.connect(trial) as destination:
            source.backup(destination)
        report, elapsed = call(trial, "correlate", "--target", "1")
        assert report["status"] == "compared" and len(report["comparison"]["correlations"]) == 1
        samples.append({"phase": "correlate", "status": 200, "ms": elapsed})
        report, elapsed = call(trial, "evaluate", "--target", "1", "--provider", "grype")
        assert report["report"]["tracked_matches"] == 1
        samples.append({"phase": "evaluate", "status": 200, "ms": elapsed})
    return {phase: latency(samples, phase) for phase in ("correlate", "evaluate")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--repeats", type=int, default=30)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    with TemporaryDirectory(prefix="ase-assessment-") as tmp:
        print(json.dumps(run(args.binary.resolve(strict=True), Path(tmp), args.repeats), indent=2))
