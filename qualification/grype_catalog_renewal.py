"""Qualify opt-in Grype catalog renewal using a pinned test double on POSIX."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib


GRYPE = r"""
import json
import os
from pathlib import Path
import sys

cache = Path(os.environ["GRYPE_DB_CACHE_DIR"])
database = cache / "6" / "vulnerability.db"
command = sys.argv[2] if sys.argv[1] == "db" else "scan"
with (root / "commands").open("a") as log:
    log.write(json.dumps([command, str(cache), (root / "profile.toml").read_text()]) + "\n")

if command == "check":
    if scenario == "network-check":
        sys.exit(1)
    update = scenario != "unchanged"
    print(json.dumps({"currentDb": {"built": old}, "updateAvailable": update}))
    sys.exit(100 if update else 0)

if command == "update":
    assert cache != root / "active"
    database.parent.mkdir()
    database.write_bytes(b"replacement catalog")
    if scenario == "network-update":
        sys.exit(1)
    print("Updated")
    sys.exit(0)

staged = cache != root / "active"
status = {
    "schemaVersion": "5.0.0" if staged and scenario == "wrong-schema" else "6.1.11",
    "path": str(database),
    "valid": database.is_file() and not (staged and scenario == "invalid"),
    "built": (older if scenario == "older" else new) if staged else old,
}
if command == "status":
    print(json.dumps(status))
    sys.exit(0)

assert sys.argv[1].startswith("sbom:")
print(json.dumps({"matches": [], "descriptor": {
    "name": "grype",
    "version": "catalog-fixture",
    "db": {"status": status},
    "configuration": {
        "check-for-app-update": False,
        "externalSources": {"enable": False},
        "db": {"auto-update": False, "require-update-check": False,
               "validate-by-hash-on-start": True, "validate-age": True},
    },
}}))
"""


def qualify(binary, root, scenario, commands):
    root.mkdir()
    profile = root / "profile.toml"
    active = root / "active"
    payload = active / "6" / "vulnerability.db"
    payload.parent.mkdir(parents=True)
    payload.write_bytes(b"active catalog")
    now = datetime.now(timezone.utc)
    values = {
        "root": str(root),
        "scenario": scenario,
        "old": (now - timedelta(hours=2)).isoformat(),
        "new": now.isoformat(),
        "older": (now - timedelta(days=1)).isoformat(),
    }
    scanner = root / "fixture-grype"
    scanner.write_text(f"#!{sys.executable}\nfrom pathlib import Path\n"
                       + "".join(f"{key} = {value!r}\n" for key, value in values.items())
                       + "root = Path(root)\n" + GRYPE)
    scanner.chmod(0o700)
    pin = hashlib.sha256(scanner.read_bytes()).hexdigest()
    profile.write_text(f"""# Keep unrelated settings.
[database]
path = "fixture.db"

[providers.grype]
executable = {json.dumps(str(scanner))}
sha256 = "{pin}"
db_cache = {json.dumps(str(active))}

[worker]
trusted_local_providers = false
""")
    original = profile.read_bytes()
    environment = {key: value for key, value in os.environ.items() if not key.startswith("ASE_")}

    def run(*args, succeeds=True):
        result = subprocess.run([binary, "--config", profile, *args], cwd=root, env=environment,
                                capture_output=True, text=True, timeout=30)
        assert (result.returncode == 0) == succeeds, (args, result.stderr, result.stdout)
        return json.loads(result.stdout) if result.stdout.strip() else None

    run("init")
    if scenario in {"offline", "activate", "network-check"}:
        assert run("add", "github:qualification/catalog-fixture")["id"] == 1
        inventory = root / "inventory.json"
        inventory.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                         "version": 1, "components": [
                                             {"type": "library", "name": "catalog-fixture",
                                              "version": "1.0.0", "purl": "pkg:npm/catalog-fixture@1.0.0"},
                                         ]}))
        run("import", "--target", "1", inventory)
        run("schedule", "set", "--target", "1", "--every-seconds", "600", "--scan-grype")

    refresh = [] if scenario == "offline" else ["--refresh-grype-catalog"]
    receipt = run("start", "--once", "--trusted-local-providers", *refresh,
                  succeeds=scenario in {"offline", "unchanged", "activate"})
    actual = [json.loads(line) for line in (root / "commands").read_text().splitlines()]
    assert [item[0] for item in actual] == commands, actual
    assert payload.read_bytes() == b"active catalog"
    managed = {item for item in root.glob(".ase-grype-*/catalog-*") if item.is_dir()}
    if scenario == "activate":
        current = tomllib.loads(profile.read_text())
        replacement = Path(current["providers"]["grype"]["db_cache"])
        assert managed == {replacement}
        assert (replacement / "6/vulnerability.db").read_bytes() == b"replacement catalog"
        assert all(row[2].encode() == original for row in actual[:-1])
        assert actual[-1][1] == str(replacement)
        current["providers"]["grype"]["db_cache"] = str(active)
        assert current == tomllib.loads(original.decode())
        assert "# Keep unrelated settings." in profile.read_text()
    else:
        assert profile.read_bytes() == original
        assert not managed
    if scenario in {"offline", "activate", "network-check"}:
        attempt, = receipt["attempts"]
        assert attempt["status"] == "succeeded" and attempt["grype_evaluation_id"], attempt
    print(f"Passed {scenario}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    binary = parser.parse_args().ase.resolve(strict=True)
    cases = {
        "offline": ["scan"],
        "unchanged": ["check", "status"],
        "activate": ["check", "update", "status", "scan"],
        "network-check": ["check", "scan"],
        "network-update": ["check", "update"],
        "invalid": ["check", "update", "status"],
        "wrong-schema": ["check", "update", "status"],
        "older": ["check", "update", "status"],
    }
    with tempfile.TemporaryDirectory(prefix="ase-catalog-renewal-") as temporary:
        for scenario, commands in cases.items():
            qualify(binary, Path(temporary) / scenario, scenario, commands)


if __name__ == "__main__":
    main()
