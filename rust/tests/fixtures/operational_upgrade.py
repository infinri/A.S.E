"""Exercise monitoring migrations with two A.S.E. executables and a dedicated empty database."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("current", type=Path)
    parser.add_argument("--config", type=Path)
    args = parser.parse_args()
    previous = args.previous.resolve()
    current = args.current.resolve()
    config = ["--config", args.config.resolve()] if args.config else []
    with tempfile.TemporaryDirectory() as directory:
        def run(exe, *command, degraded=False):
            result = subprocess.run([exe, *config, *command], cwd=directory, capture_output=True)
            if result.returncode != (1 if degraded else 0):
                raise RuntimeError(f"{command[0]} exited {result.returncode}: {result.stderr.decode()}")
            return result.stdout

        def read(exe, *command, degraded=False):
            return json.loads(run(exe, *command, degraded=degraded))

        driver = read(previous, "init")["driver"]
        assert not read(previous, "targets"), "use a dedicated empty fixture database"
        target = str(read(previous, "add", "demo:upgrade")["id"])
        inventory = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                "components": [{"type": "library", "name": "upgrade", "version": "1",
                                                "purl": "pkg:npm/upgrade@1"}]}).encode()
        Path(directory, "input.json").write_bytes(inventory)
        import_args = ["import", "input.json", "--target", target, "--context", "deployed"]
        snapshot = read(previous, *import_args)
        observation = snapshot["provenance"]["id"]
        schedule_args = ["schedule", "set", "--target", target, "--every-seconds", "3600",
                         "--rematch", "--allow-provider-upload", "--allow-advisory-lookup"]
        original = read(previous, *schedule_args)
        assert original["rematch_observation_id"] == observation
        before = read(current, "doctor", degraded=True)
        assert before["database"]["migration_ledger"] == "migration_mismatch"
        read(current, "init")
        assert run(current, "inventory", "--raw", "--target", target) == inventory
        health = read(current, "doctor", degraded=True)
        assert health["database"]["migration_ledger"] == "current"
        selected = health["operations"]["targets"][0]
        assert selected["id"] == int(target) and selected["observation_id"] == observation
        assert selected["inventory"]["status"] == "unknown"
        upgraded = read(current, "schedule", "show", "--target", target)["schedule"]
        assert all(upgraded[name] == value for name, value in original.items())
        assert (upgraded["evaluate_osv"], upgraded["scan_grype"], upgraded["refresh_inventory"]) == (True, False, False)
        assert read(current, "schedule", "pause", "--target", target)["paused"]
        assert read(current, "doctor", degraded=True)["operations"]["targets"][0]["scheduler"]["status"] == "paused"
        local = read(current, "schedule", "set", "--target", target, "--every-seconds", "3600", "--scan-grype")
        assert local["scan_grype"] and not local["evaluate_osv"] and local["rematch_observation_id"] is None
        assert read(current, *import_args) == snapshot
        final = read(current, "doctor", degraded=True)["operations"]["targets"][0]
        assert final["inventory"]["status"] == "current" and final["observation_id"] == observation
        assert final["scheduler"]["status"] == "provider_unconfigured"
        print(f"{driver}: exact SBOM, observation, OSV consent, scheduler transition and refresh verified")


if __name__ == "__main__":
    main()
