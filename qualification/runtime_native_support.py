"""Common evidence export for controlled native qualification builds."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


def options(strip=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--unrelated", action="store_true")
    if strip:
        modes.add_argument("--stripped", action="store_true", help="remove symbols to exercise unsupported coverage")
    args = parser.parse_args()
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    if any(args.out.iterdir()):
        parser.error("use an empty output directory to keep all inputs unambiguous")
    return args


def run(command, cwd, env=None):
    return subprocess.run(command, cwd=cwd, env=env, check=True, stdout=subprocess.PIPE,
                          timeout=180).stdout


def equal_streams(left, right):
    while True:
        block = left.read(256 * 1024)
        if block != right.read(256 * 1024):
            return False
        if not block:
            return True

def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(256 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def archive(path, files):
    with ZipFile(path, "w") as target:
        for name, data in sorted(files.items()):
            info = ZipInfo(name, (2000, 1, 1, 0, 0, 0))
            target.writestr(info, data, compress_type=ZIP_DEFLATED)


def evidence(out, provider, version, invocation, purl, entrypoint, symbol, path, scope, *, unsupported=False):
    record = dict(provider=provider, provider_version=version, invocation=list(map(str, invocation)),
                  entrypoint=entrypoint, symbol=symbol, path=path,
                  status="unsupported" if unsupported else ("observed" if path else "unknown"), scope=scope, purl=purl,
                  application_sha256=digest(out / "application.bin"),
                  library_sha256=digest(out / "library.bin"), report_sha256=digest(out / "report.raw"))
    (out / "analysis.json").write_text(json.dumps(record, indent=2) + "\n")


def callgrind_path(report, executable, entrypoint, symbol):
    lines = report.splitlines()
    if "events: Ir" not in lines or not any(re.fullmatch(r"totals: [1-9]\d*", line) for line in lines):
        raise ValueError("expected a complete Callgrind instruction-cost profile")
    image = None
    stack = []
    for line in lines:
        if line.startswith("ob="):
            image = line[3:]
            stack = []
        elif line.startswith("fn="):
            stack = line[3:].split("'") if image == str(executable) else []
        elif not line or line.startswith(("calls=", "cfn=")):
            stack = []
        elif stack and stack[0] == symbol and entrypoint in stack and re.fullmatch(r"\d+ [1-9]\d*", line):
            return list(reversed(stack[:stack.index(entrypoint) + 1]))
    return []


def collect_profile(out, purl, entrypoint, symbol, arguments):
    executable = out / "application.bin"
    tool = os.environ.get("VALGRIND", "valgrind")
    command = [tool, "--tool=callgrind", "--separate-callers=8", "--compress-strings=no",
               "--compress-pos=no", "--callgrind-out-file=" + str(out / "report.raw"),
               str(executable)]
    command.extend(arguments)
    before = digest(executable), digest(out / "library.bin")
    run(command, out)
    if before != (digest(executable), digest(out / "library.bin")):
        raise RuntimeError("analyzed artifacts changed during collection")
    sections = run(["readelf", "--wide", "--section-headers", str(executable)], out)
    (out / "elf-sections.txt").write_bytes(sections)
    unsupported = re.search(rb"\]\s+\.symtab\s+SYMTAB\s", sections) is None
    path = [] if unsupported else callgrind_path((out / "report.raw").read_text(), executable, entrypoint, symbol)
    version = run([tool, "--version"], out).decode().strip()
    scope = ("Stripped ELF lacks the symbol table required for this adapter." if unsupported else
             "Observed user-mode instructions on this invocation, exact executable and source package. "
             "Up to eight caller contexts. Missing paths remain unknown.")
    evidence(out, "callgrind", version, command, purl, entrypoint, symbol, path, scope, unsupported=unsupported)
    return path


def profile(out, unrelated, purl, entrypoint, symbol, stripped=False):
    if stripped:
        run(["strip", "--strip-all", str(out / "application.bin")], out)
    path = collect_profile(out, purl, entrypoint, symbol, ["unrelated"] if unrelated else [])
    if stripped:
        if json.loads((out / "analysis.json").read_bytes())["status"] != "unsupported":
            raise RuntimeError("expected unsupported coverage for stripped ELF")
    elif bool(path) == unrelated:
        raise RuntimeError("direct provider stack disagrees with the fixture expectation")
