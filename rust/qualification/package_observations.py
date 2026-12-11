"""Replay hash-pinned OpenSSF receipts without fetching or executing packages."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


RECEIPTS = [
    ("npm-axios-0.15.1.json", "pkg:npm/axios@0.15.1",
     "06dc6addbedcb1a066cc7afe81bf190719c51c72a145e9304d6f7247695779ee", {
         "install": ("completed", 869, 31, 6, None),
         "import": ("completed", 64, None, 2, None),
         "execute": None,
     }),
    ("pypi-requests-2.32.3.json", "pkg:pypi/requests@2.32.3",
     "ec92389bb346ac8f239d049625861e0140df35754b23d2a8860180930e225ab2", {
         "install": ("completed", 2145, 14, 7, 93),
         "import": ("completed", 686, 1, 2, 0),
         "execute": ("error_analysis", 699, 1, 2, 0),
     }),
    ("rubygems-rake-13.2.0.json", "pkg:gem/rake@13.2.0",
     "14b5286f854c3db7ce1250ad9d1a6199f3b0dd1189238fd4e90a2a39a3345acd", {
         "install": ("completed", 2208, 9, 4, 63),
         "import": ("completed", 602, None, 2, 0),
         "execute": None,
     }),
    ("crates.io-serde-1.0.145.json", "pkg:cargo/serde@1.0.145",
     "628b93c2336c85d35fadc559a37cdd7023cb7f7440f38d15263c390d0c0f6b28", {
         "install": ("completed", 843, 26, 25, 74),
         "import": None,
         "execute": None,
     }),
    ("packagist-monolog-monolog-2.11.0.json", "pkg:composer/monolog/monolog@2.11.0",
     "556eaac852bfcf5a793b49e8c3e068e1318cbce1cb6d7c5badc393b2908afa0c", {
         "install": ("completed", 1927, 13, 40, 7),
         "import": ("completed", 287, None, 2, 0),
         "execute": None,
     }),
]


def qualify(ase, directory):
    for filename, purl, digest, expected in RECEIPTS:
        receipt = directory / filename
        assert hashlib.sha256(receipt.read_bytes()).hexdigest() == digest, receipt
        command = [ase, "package-observations", "--report", receipt, "--purl"]
        result = subprocess.run([*command, purl], check=True, capture_output=True, text=True, timeout=30)
        output = json.loads(result.stdout)
        assert output["purl"] == purl and output["report_sha256"] == digest, output
        assert output["authority"] == "operator_supplied_unverified", output
        assert output["subject_scope"] == "package_release_identifier_only", output
        for phase, expected_values in expected.items():
            observed = output["phases"][phase]
            if expected_values is None:
                assert observed is None, observed
            else:
                keys = ("status", "file_records", "socket_records", "command_records", "file_delete_records")
                assert tuple(observed[key] for key in keys) == expected_values, observed
        wrong_version = purl.rsplit("@", 1)[0] + "@0.0.0"
        rejected = subprocess.run([*command, wrong_version], capture_output=True, text=True, timeout=30)
        assert rejected.returncode != 0 and "differ from the selected package URL" in rejected.stderr, rejected
        print(f"Verified {purl} phase coverage and mismatched-version rejection")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("receipts", type=Path)
    args = parser.parse_args()
    qualify(args.ase.resolve(), args.receipts.resolve())
