#!/usr/bin/env python3
"""Measure the standalone CLI on a synthetic local inventory (Linux)."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import tempfile
import time


def measure(binary, args, directory):
    start = time.perf_counter()
    pid = os.posix_spawn(
        str(binary),
        [str(binary), "--database", str(directory / "state.db"), *args],
        os.environ,
        file_actions=[(os.POSIX_SPAWN_OPEN, 1, "/dev/null", os.O_WRONLY, 0)],
    )
    _, status, usage = os.wait4(pid, 0)
    elapsed_ms = (time.perf_counter() - start) * 1000
    if os.waitstatus_to_exitcode(status):
        raise RuntimeError(f"A.S.E. command failed: {args[0]}")
    return elapsed_ms, usage.ru_maxrss


def summarize(samples):
    times, memory = zip(*samples, strict=True)
    return {
        "runs": len(samples),
        "median_ms": round(statistics.median(times), 3),
        "max_rss_kib": max(memory),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--components", type=int, default=1000)
    parser.add_argument("--repeats", type=int, default=10)
    args = parser.parse_args()
    if args.components < 1 or args.repeats < 2:
        parser.error("request at least one component and two repeats")
    binary = args.binary.resolve(strict=True)
    components = [
        {
            "type": "library",
            "bom-ref": f"component-{number}",
            "name": f"fixture-{number}",
            "version": "1.0.0",
            "purl": f"pkg:npm/fixture-{number}@1.0.0",
        }
        for number in range(args.components)
    ]

    with tempfile.TemporaryDirectory(prefix="ase-benchmark-") as tmp:
        directory = Path(tmp)
        inventory = directory / "synthetic.cdx.json"
        inventory.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "version": 1,
                    "components": components,
                }
            ),
            encoding="utf-8",
        )

        initialization = measure(binary, ["init"], directory)
        import_args = ["import", str(inventory), "--target"]
        first_imports = []
        repeated_imports = []
        for number in range(1, args.repeats + 1):
            measure(binary, ["add", f"fixture:{number}"], directory)
            first_imports.append(measure(binary, [*import_args, str(number)], directory))
            repeated_imports.append(measure(binary, [*import_args, str(number)], directory))

        with binary.open("rb") as executable:
            binary_sha256 = hashlib.file_digest(executable, "sha256").hexdigest()
        print(json.dumps({
            "platform": platform.platform(),
            "cpu_affinity_count": len(os.sched_getaffinity(0)),
            "binary_bytes": binary.stat().st_size,
            "binary_sha256": binary_sha256,
            "components": args.components,
            "inventory_bytes": inventory.stat().st_size,
            "database_bytes": (directory / "state.db").stat().st_size,
            "initialization_ms": round(initialization[0], 3),
            "initialization_rss_kib": initialization[1],
            "first_import": summarize(first_imports),
            "repeat_import": summarize(repeated_imports),
        }, indent=2))


if __name__ == "__main__":
    main()
