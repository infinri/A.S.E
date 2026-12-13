"""Verify staged Anchore release checksums and every archive in the A.S.E. installer."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess


WORKFLOWS = {
    ("Syft", "1.57.2"): "1a72047fd46c72e0a12ee77e24b23d2316753d08",
    ("Grype", "0.122.0"): "4419483072181b643c3efde0fd15b9113d88887f",
}
TABLE = Path(__file__).resolve().parents[1] / "src" / "provider_install.rs"


def qualify(assets, cosign, trusted_root):
    source = TABLE.read_text()
    for (provider, version), workflow_sha in WORKFLOWS.items():
        if not re.search(rf'{provider}\s*=>\s*"{re.escape(version)}"', source):
            raise ValueError(f"review the new {provider} version and its workflow identity")
        name = provider.lower()
        sums = assets / f"{name}_{version}_checksums.txt"
        subprocess.run([
            str(cosign), "verify-blob", "--trusted-root", str(trusted_root),
            "--bundle", str(sums) + ".sigstore.json", "--use-signed-timestamps",
            "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
            "--certificate-identity",
            f"https://github.com/anchore/{name}/.github/workflows/release.yaml@refs/heads/main",
            "--certificate-github-workflow-sha", workflow_sha, str(sums),
        ], check=True)
        signed = {}
        for row in sums.read_text().splitlines():
            digest, filename = row.split()
            if filename in signed:
                raise ValueError(f"duplicate checksum for {filename}")
            signed[filename] = digest

        # Refuse a partial parse when the Rust installer table changes.
        arms = re.findall(rf'\({provider}\s*,\s*"[^"]+"\s*,\s*"[^"]+"\s*\)\s*=>', source)
        pins = re.findall(
            rf'\({provider}\s*,\s*"[^"]+"\s*,\s*"[^"]+"\s*\)\s*=>\s*\(\s*'
            r'"([a-z0-9_]+)"\s*,\s*"([a-f0-9]{64})"\s*,?\s*\)', source)
        if not pins or len(arms) != len(pins):
            raise ValueError(f"review changed {provider} installer table")
        for platform, pin in pins:
            extension = "zip" if platform.startswith("windows_") else "tar.gz"
            filename = f"{name}_{version}_{platform}.{extension}"
            if signed.get(filename) != pin:
                raise ValueError(f"installer pin differs from signed checksum for {filename}")
            with (assets / filename).open("rb") as archive:
                actual = hashlib.file_digest(archive, "sha256").hexdigest()
            if actual != pin:
                raise ValueError(f"archive contents differ from installer pin for {filename}")
            print(f"{actual}  {filename}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path)
    parser.add_argument("--cosign", type=Path, required=True)
    parser.add_argument("--trusted-root", type=Path, required=True)
    args = parser.parse_args()
    qualify(args.assets.resolve(), args.cosign.resolve(), args.trusted_root.resolve())
