"""Replay a controlled Composer deployment with phpdbg's named method breakpoint."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from artifact_integrity import write_evidence
from runtime_npm_php import artifact, new_output, verify_file_set


PACKAGE = "ase-fixture/library"
PURL = f"pkg:composer/{PACKAGE}@1.0.0"
METHOD = r"AseFixture\Library::inspect"
ENTRY = "app.php#{main}"


def observed_path(transcript, entry, library, method=METHOD):
    if "[Script ended normally]" not in transcript:
        raise ValueError("phpdbg did not complete the fixture")
    if f"[Breakpoint #0 added at {method}]" not in transcript:
        raise ValueError("phpdbg did not accept the requested breakpoint")
    if not re.search(r"^prompt> \[Breakpoint #0 in " + re.escape(method) + r"\(\) at "
                     + re.escape(str(library)) + r":\d+, hits: 1\]$", transcript, re.MULTILINE):
        return []
    frames = re.findall(r"^(?:prompt> )?frame #(\d+): (.+?) at (.+?):\d+$",
                        transcript, re.MULTILINE)
    if [index for index, _, _ in frames] != [str(i) for i in range(len(frames))]:
        raise ValueError("incomplete phpdbg backtrace")
    if (len(frames) < 2 or frames[0][1].partition("(")[0].replace("->", "::") != method
            or not frames[0][1].endswith(")")
            or frames[0][2] != str(library)
            or frames[-1][1:] != ("{main}", str(entry))):
        return []
    callers = []
    for _, name, filename in reversed(frames[1:-1]):
        function = name.partition("(")[0]
        callers.append(f"{Path(filename).name}#{function}()")
    return [entry.name + "#{main}", *callers, method]


def exercise(output, unrelated):
    source = ("<?php\nnamespace AseFixture;\nfinal class Library {\n"
              "    public static function inspect(): int {\n        return 42;\n    }\n}\n")
    app_source = ("<?php\nrequire __DIR__ . '/vendor/autoload.php';\nfunction invoke(): int {\n"
                  + ("    return 3;\n" if unrelated else "    return \\AseFixture\\Library::inspect();\n")
                  + "}\ninvoke();\n")
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        dependency = work / "dependency"
        app = work / "application"
        artifact(output / "library.zip", {
            "composer.json": json.dumps({"name": PACKAGE, "version": "1.0.0",
                                         "autoload": {"psr-4": {"AseFixture\\": "src/"}}}),
            "src/Library.php": source,
        }, dependency)
        repositories = [{"type": "path", "url": "../dependency", "options": {"symlink": False}},
                        {"packagist.org": False}]
        artifact(output / "application.zip", {
            "composer.json": json.dumps({"name": "ase-fixture/app", "version": "1.0.0",
                                         "repositories": repositories, "require": {PACKAGE: "1.0.0"}}),
            "app.php": app_source,
        }, app)
        env = {**os.environ, "COMPOSER_HOME": str(work / "composer"), "COMPOSER_DISABLE_NETWORK": "1"}
        subprocess.run(["composer", "--no-interaction", "--no-plugins", "--no-scripts", "install",
                        "--no-dev", "--no-progress"], cwd=app, env=env, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        installed = app / "vendor" / PACKAGE
        verify_file_set(installed, {Path("composer.json"), Path("src/Library.php")})
        for name in ("composer.json", "src/Library.php"):
            if (installed / name).read_bytes() != (dependency / name).read_bytes():
                raise ValueError("installed Composer library differs from selected artifact")
        commands = [f"break {METHOD}", "run", "back", "break del 0", "continue", "quit"]
        (output / "debugger.commands").write_text("\n".join(commands) + "\n")
        argv = ["phpdbg", "-nqbI", "app.php"]
        provider = subprocess.run(argv, input=(output / "debugger.commands").read_bytes(), cwd=app,
                                  check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        (output / "report.raw").write_bytes(provider.stdout)
        version = subprocess.check_output(["phpdbg", "-V"], stderr=subprocess.STDOUT).decode().splitlines()[0]
        path = observed_path(provider.stdout.decode(), app / "app.php", installed / "src/Library.php")
        result = write_evidence(output, output / "application.zip", output / "library.zip", provider="phpdbg",
                                version=version, invocation=argv, purl=PURL, entrypoint=ENTRY, symbol=METHOD, path=path,
                                scope="method breakpoint and synchronous backtrace in one controlled Composer application run")
        expected = "unknown" if unrelated else "observed"
        if result["status"] != expected:
            raise AssertionError(f"expected {expected}, got {result['status']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output")
    parser.add_argument("--unrelated", action="store_true")
    args = parser.parse_args()
    exercise(new_output(args.output), args.unrelated)
