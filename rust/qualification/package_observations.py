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
