"""Benchmark inventory persistence and current-inventory reads in a fresh deployment container."""

import argparse
import json
import os
import sqlite3
import subprocess
import time

from deployment import ASE, WORK, database, disk_bytes, execute


QUERY = """SELECT o.id, s.target_id, s.component_count, s.raw
FROM inventory_observations o
JOIN inventory_snapshots s ON s.id=o.snapshot_id
JOIN inventory_heads h ON h.target_id=s.target_id AND h.observation_id=o.id
WHERE s.target_id IN (1,2,3)
ORDER BY o.id DESC LIMIT 2001"""


def fixture(size):
    components = []
    for index in range(size):
        kind, prefix = (("npm", ""), ("pypi", ""), ("cargo", ""), ("composer", "bench/"),
                        ("golang", "example.test/"))[index % 5]
        name = f"sample-{index}"
        components.append({"type": "library", "name": name, "version": "1.0.0",
                           "purl": f"pkg:{kind}/{prefix}{name}@1.0.0"})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}


def read_benchmark(driver, repeats):
    if driver == "sqlite":
        with sqlite3.connect(f"file:{WORK / 'ase.db'}?mode=ro", uri=True) as connection:
            plan = connection.execute(f"EXPLAIN QUERY PLAN {QUERY}").fetchall()
            connection.execute(QUERY).fetchall()
            start = time.perf_counter()
            for _ in range(repeats):
                connection.execute(QUERY).fetchall()
            elapsed = time.perf_counter() - start
    else:
        if driver == "postgresql":
            client = ["psql", "-At", "-v", "ON_ERROR_STOP=1", "-h", str(WORK / driver), "-U", "bench", "-d", "ase"]
        else:
            client = [driver, "--no-defaults", f"--socket={WORK / driver / 'bench.sock'}",
                      "--user=root", "--batch", "--skip-column-names", "ase"]
        plan = execute(client, stdin=f"EXPLAIN {QUERY};").splitlines()
        execute(client, stdin=f"{QUERY};")
        start = time.perf_counter()
        subprocess.run(client, input=(QUERY + ";\n") * repeats, text=True, stdout=subprocess.DEVNULL,
                       cwd=WORK, check=True, timeout=120)
        elapsed = time.perf_counter() - start
    return {"repeats": repeats, "mean_ms_including_client_and_rows": elapsed * 1000 / repeats, "explain": plan}


def run(driver, repeats):
    env = dict(os.environ, HOME=str(WORK))
    with database(driver, env) as config:
        profile = WORK / "ase.toml"
        profile.write_text(config)
        profile.chmod(0o600)
        command = [ASE, "--config", str(profile)]
        execute([*command, "init"], env=env)

        def storage():
            if driver == "sqlite":
                return sum(path.stat().st_size for path in WORK.glob("ase.db*"))
            return disk_bytes(WORK / driver)

        data = {"initialized_bytes": storage(), "imports": []}
        for target, size in enumerate((30, 350, 6000), 1):
            path = WORK / f"sbom-{target}.cdx.json"
            path.write_text(json.dumps(fixture(size)))
            execute([*command, "add", f"fixture:{target}"], env=env)
            start = time.perf_counter()
            result = json.loads(execute([*command, "import", path, "--target", str(target)], env=env))
            elapsed = (time.perf_counter() - start) * 1000
            assert result["component_count"] == size, result
            data["imports"].append({"components": size, "input_bytes": path.stat().st_size,
                                    "import_ms": elapsed, "storage_bytes": storage()})
        data["current_inventory_reads"] = read_benchmark(driver, repeats)
    (WORK / "database-workload.json").write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver", choices=("sqlite", "postgresql", "mysql", "mariadb"))
    parser.add_argument("--repeats", type=int, default=100)
    options = parser.parse_args()
    if options.repeats < 1:
        parser.error("--repeats must be positive")
    run(options.driver, options.repeats)
