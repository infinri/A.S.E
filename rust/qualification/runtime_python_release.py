"""Replay original idna wheels with CPython profiling and compare direct cProfile call counts."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


RELEASES = {
    "3.6": ("affected", "c05567e9c24a6b9faaa835c4821bad0590fbb9d5779e7caa6e1cc4978e7eb24f"),
    "3.7": ("patched", "82fee1fc78add43492d3a1898bfa6d8a904cc97d8427f683ed8e798d07761aa0"),
}
ADVISORY = "GHSA-jjg7-2v4v-x38h"
REFERENCE = "https://github.com/kjd/idna/security/advisories/" + ADVISORY
APPLICATION = """import idna
import sys

def dispatch():
    if sys.argv[1] == "call":
        assert idna.encode("example.org") == b"example.org"

dispatch()
"""
DIRECT = """
import cProfile, json, pstats, sys
app, wheel, mode = sys.argv[1:]
sys.path.insert(0, wheel)
sys.argv = [app, mode]
profile = cProfile.Profile()
scope = {"__name__": "__main__"}
profile.runctx(compile(open(app, "rb").read(), app, "exec"), scope, scope)
stats = pstats.Stats(profile)
print(json.dumps([{"file": file, "line": line, "function": name, "calls": data[1]}
                  for (file, line, name), data in stats.stats.items()
                  if file == wheel + "/idna/core.py" and name == "encode"]))
"""


def replay(archives, output):
    output.mkdir(parents=True, exist_ok=True)
    app = (output / "app.py").resolve()
    app.write_text(APPLICATION)
    for version, (applicability, digest) in RELEASES.items():
        wheel = (archives / f"idna-{version}-py3-none-any.whl").resolve()
        if hashlib.sha256(wheel.read_bytes()).hexdigest() != digest:
            raise ValueError(f"unexpected bytes for {wheel.name}")
        for mode, status in [("call", "observed"), ("unrelated", "unknown")]:
            case = output / wheel.stem / mode
            subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("runtime_python.py")),
                            str(app), str(wheel), "idna.core:encode", str(case), mode], check=True)
            profile = subprocess.check_output([sys.executable, "-I", "-B", "-c", DIRECT,
                                               str(app), str(wheel), mode])
            (case / "direct-cprofile.json").write_bytes(profile)
            observed = json.loads((case / "report.json").read_bytes())
            counts = sum(row["calls"] for row in json.loads(profile))
            if observed["status"] != status or counts != int(mode == "call"):
                raise ValueError(f"inconsistent provider runs for {wheel.name}, {mode}")
            (case / "comparison.json").write_text(json.dumps({
                "advisory": ADVISORY, "reference": REFERENCE, "release": applicability,
                "provider_status": status, "direct_calls": counts, "wheel_sha256": digest,
            }, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path, help="directory containing original idna 3.6 and 3.7 wheels")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    replay(args.archives, args.output)
