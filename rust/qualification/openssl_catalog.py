"""Compare Syft and CVE Binary Tool's version scanner on labelled OpenSSL ELF files."""

import argparse
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import subprocess
import tempfile

from cve_bin_tool.checkers.openssl import OpensslChecker
from cve_bin_tool.version_scanner import VersionScanner


def qualify(ase, syft, syft_sha256, artifacts):
    assert version("cve-bin-tool") == "3.4"
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        profile = work / "monitor.toml"
        profile.write_text(
            "[providers.syft]\n"
            f"executable = {json.dumps(str(syft), ensure_ascii=False)}\n"
            f"sha256 = {json.dumps(syft_sha256)}\n",
            encoding="utf-8",
        )
        env = dict(os.environ)
        env.pop("ASE_CONFIG", None)

        def run(*args):
            result = subprocess.run([ase, "--config", profile, *args], cwd=work, env=env,
                                    check=True, capture_output=True, text=True, timeout=150)
            return json.loads(result.stdout)

        for artifact in artifacts:
            fingerprint = hashlib.sha256(artifact.read_bytes()).hexdigest()
            target = str(run("add", artifact, "--source-kind", "file")["id"])
            run("discover", "--target", target, "--trusted-source")
            inventory = run("inventory", "--target", target)
            assert inventory["subject"]["version"] == "sha256:" + fingerprint, inventory["subject"]
            scanner = VersionScanner(checkers={"openssl": OpensslChecker}, validate=False)
            labels = sorted({(hit.product_info.vendor, hit.product_info.product, hit.product_info.version)
                             for hit in scanner.scan_file(str(artifact))})
            print(json.dumps({
                "file": artifact.name,
                "sha256": fingerprint,
                "syft_purls": sorted({item["purl"] for item in inventory["components"] if item["purl"]}),
                "cve_binary_tool_version_candidates": labels,
            }))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--syft", required=True, type=Path)
    parser.add_argument("--syft-sha256", required=True)
    parser.add_argument("artifacts", type=Path, nargs="+")
    args = parser.parse_intermixed_args()
    qualify(args.ase.resolve(), args.syft.resolve(), args.syft_sha256,
            [artifact.resolve() for artifact in args.artifacts])
