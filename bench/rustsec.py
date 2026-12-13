"""Run a labelled RustSec/Grype comparison on two synthetic public Cargo lockfiles."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
import tomllib


def compare(args):
    checksums = {
        "1.5.4": "d07a8629359eb56f1e2fb1652bb04212c072a87ba68546a04065d525673ac461",
        "1.5.5": "1a11647b6b25ff05a515cb92c365cec08801e83423a235b51e231e1808747286",
    }
    reports = []
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        providers = tomllib.loads(args.config.read_text())["providers"]
        profile = root / "ase.toml"
        with profile.open("w") as out:
            for name in ("syft", "grype"):
                print(f"[providers.{name}]", file=out)
                for key, value in providers[name].items():
                    print(f"{key} = {json.dumps(value)}", file=out)
        ase = [args.ase, "--config", profile]
        def scan(*cmd):
            return json.loads(subprocess.check_output([*ase, *cmd], cwd=root))
        for version, checksum in checksums.items():
            project = root / version
            project.mkdir()
            lock = project / "Cargo.lock"
            lock.write_text('version = 3\n\n[[package]]\nname = "regex"\n'
                            f'version = "{version}"\n'
                            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                            f'checksum = "{checksum}"\n')
            start = time.monotonic()
            result = subprocess.run([args.cargo_audit, "audit", "--db", args.rustsec,
                                     "--no-fetch", "--no-yanked", "--file", lock,
                                     "--json"], capture_output=True)
            audit_ms = round(1000 * (time.monotonic() - start))
            assert result.returncode in (0, 1), result.stderr
            audited = json.loads(result.stdout)["vulnerabilities"]["list"]
            ids = sorted(v["advisory"]["id"] for v in audited)
            tid = str(scan("add", project)["id"])
            start = time.monotonic()
            captured = scan("discover", "--target", tid, "--trusted-source")
            report = scan("scan", "--target", tid, "--provider", "grype", "--trusted-provider-data")
            ase_ms = round(1000 * (time.monotonic() - start))
            inventory = scan("inventory", "--target", tid)
            assert any(c["purl"] == f"pkg:cargo/regex@{version}" for c in inventory["components"])
            findings = report["report"]["provider_report"]["findings"]
            aliases = sorted(f["vulnerability"]["id"] for f in findings
                             if f["artifact"]["name"] == "regex")
            expected = version == "1.5.4"
            assert ("RUSTSEC-2022-0013" in ids) == expected
            assert ("GHSA-m5pq-gvj9-9vr8" in aliases) == expected
            reports.append(dict(version=version, lock_sha256=hashlib.sha256(lock.read_bytes()).hexdigest(),
                                inventory_components=captured["component_count"], rustsec=ids, grype=aliases,
                                cargo_audit_ms=audit_ms, ase_discover_and_scan_ms=ase_ms))
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ase", "config", "cargo-audit", "rustsec"):
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve(), required=True)
    compare(parser.parse_args())
