"""Compare saved Grype findings for the documented Debian OCI regression."""
import argparse
import json
from pathlib import Path


def matches(path, native):
    report = json.loads(path.read_bytes())
    rows = report["matches"] if native else report["report"]["provider_report"]["findings"]
    return {(row["vulnerability"]["namespace"], row["vulnerability"]["id"], row["artifact"]["purl"])
            for row in rows}


parser = argparse.ArgumentParser()
parser.add_argument("fixture", choices=("affected", "fixed"))
parser.add_argument("ase", type=Path)
parser.add_argument("native", type=Path)
args = parser.parse_args()
ase, native = matches(args.ase, False), matches(args.native, True)
if ase != native:
    raise SystemExit(f"Mismatch: {len(ase - native)} A.S.E.-only, {len(native - ase)} native-only")
count = sum(advisory == "CVE-2024-2511" and "/openssl@" in purl
            for _, advisory, purl in ase)
if count != int(args.fixture == "affected"):
    raise SystemExit("Debian OpenSSL regression differs from expected fixture state")
print(f"{args.fixture}: {len(ase)} identical namespace/advisory/package keys, {count} expected OpenSSL matches")
