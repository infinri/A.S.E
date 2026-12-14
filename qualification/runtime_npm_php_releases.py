"""Exercise the published lodash and Symfony patch pairs on ordinary inputs in a fresh directory."""

import argparse
from pathlib import Path
import json
import os
import re
import subprocess
import sys
from time import perf_counter

from artifact_integrity import digest
from runtime_npm_php import new_output


RELEASES = {
    "4.17.20": ("d2aa8c6afc3c8591765785a37d1c5acae482a8eb3ab9729ed28922692454f2e2", "affected", 14796),
    "4.17.21": ("6a087ac9e5702a0c9d60fbcd48696012646ec8df1491dea472b150e79fcaf804", "patched", 14838),
    "6.4.28": ("3769e22bf896849a45c04bc7f37393d42c4f1395589ceaf41ea0b6bfb2762797", "affected", None),
    "6.4.29": ("a08dabed4d60aa87c671f0b21c09a6fb6a0a45d6b71ce6fde77f690202e65612", "patched", None),
}


def direct_measurement(app, installed, output, expected):
    if app.suffix in (".ts", ".cjs"):
        coverage = output / "v8-coverage"
        env = {**os.environ, "NODE_OPTIONS": "", "NODE_V8_COVERAGE": str(coverage)}
        subprocess.run(["node", app], cwd=app.parent, env=env, check=True, timeout=60)
        frames = []
        for path in coverage.glob("*.json"):
            for script in json.loads(path.read_bytes())["result"]:
                if script["url"] == (installed / "lodash.js").as_uri():
                    frames.extend(f for f in script["functions"] if f["functionName"] == "template")
        if len(frames) != 1:
            raise ValueError("direct V8 coverage did not uniquely identify lodash.template")
        count = frames[0]["ranges"][0]["count"]
        assert count == (15000 if expected else 0), count
        return {"direct_provider": "Node V8 precise code coverage", "function_calls": count}
    method = r"Symfony\Component\HttpFoundation\Request::preparePathInfo"
    commands = f"break {method}\nrun\nbreak del 0\ncontinue\nquit\n"
    result = subprocess.run(["phpdbg", "-nqbI", app], cwd=app.parent, input=commands.encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True, timeout=60)
    (output / "direct-phpdbg.txt").write_bytes(result.stdout)
    transcript = result.stdout.decode()
    assert f"[Breakpoint #0 added at {method}]" in transcript and "[Script ended normally]" in transcript
    match = re.search(r"\[Breakpoint #0 in " + re.escape(method)
                      + r"\(\) at " + re.escape(str(installed / "Request.php")) + r":\d+, hits: 1\]", transcript)
    assert bool(match) == expected
    return {"direct_provider": "phpdbg method breakpoint", "breakpoint_hit": bool(match)}


def qualify(args):
    sha, role, line = RELEASES[args.version]
    archive = args.archive.resolve(strict=True)
    installed = args.installed.resolve(strict=True)
    root = new_output(args.output)
    if digest(archive) != sha:
        raise ValueError("original release archive differs from the qualification input")
    collector = Path(__file__).with_name("runtime_npm_php_deployment.py")
    replay = Path(__file__).with_name("function_reachability.py")
    if line:
        (root / "node_modules").symlink_to(installed.parent, target_is_directory=True)
        provider, advisory = "npm", "GHSA-35jh-r3h4-6jhm"
        member = "lodash.js"
        opts = ["--entry-function", "main:2:14", "--function", f"template:{line}:22"]
        languages = ["cjs", "ts"]
    else:
        (root / "vendor").symlink_to(installed.parents[1], target_is_directory=True)
        provider, advisory = "composer", "GHSA-3rg7-wf37-54rm"
        member = "Request.php"
        opts = ["--method", r"Symfony\Component\HttpFoundation\Request::preparePathInfo",
                "--installed-json", installed.parents[1] / "composer/installed.json",
                "--release-index", Path(__file__).with_name("runtime_php_release_index.json"),
                "--release-index-sha256", "fe3b0e4eb579feaf90d309457b7d37397076d6e13b40758b3fc432151f470d6c"]
        languages = ["php"]
    for language in languages:
        for variant in ("call", "unrelated"):
            app = root / f"{variant}.{language}"
            out = root / f"{variant}-{language}"
            if line:
                annotation = ": void" if language == "ts" else ""
                body = ("for (let i = 0; i < 15000; i++) lodash.template('Hello <%= name %>')({name: 'reader'});"
                        if variant == "call" else "lodash.add(1, 2);")
                app.write_text(f"const lodash = require('lodash');\nfunction main(){annotation} {{\n  {body}\n}}\nmain();\n")
            else:
                body = (r"$request = Symfony\Component\HttpFoundation\Request::create('/products');" + "\n$request->getPathInfo();"
                        if variant == "call" else "echo 'Healthy';")
                app.write_text("<?php\nrequire __DIR__.'/vendor/autoload.php';\n" + body + "\n")
            start = perf_counter()
            subprocess.run([sys.executable, collector, provider, app, archive, installed, member, out, *opts], check=True)
            collection_seconds = perf_counter() - start
            start = perf_counter()
            comparison = direct_measurement(app, installed, out, variant == "call")
            comparison.update(direct_seconds=perf_counter() - start, collection_seconds=collection_seconds)
            analysis = json.loads((out / "analysis.json").read_bytes())
            comparison.update(application_sha256=digest(app), library_sha256=digest(archive),
                              collector_status=analysis["status"], purl=analysis["purl"],
                              provider_version=analysis["provider_version"])
            (out / "comparison.json").write_text(json.dumps(comparison, indent=2) + "\n")
            assert analysis["status"] == ("observed" if variant == "call" else "unknown"), analysis
            if args.ase:
                for profile in [(), *(("--profile", p.resolve()) for p in args.profile)]:
                    subprocess.run([sys.executable, replay, args.ase.resolve(), app, archive,
                                    out / "report.raw", out / "analysis.json", "--release-role", role,
                                    "--advisory", advisory, "--advisory-reference",
                                    "https://github.com/advisories/" + advisory, "--expect",
                                    "reachable" if variant == "call" else "unknown", *profile], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", choices=tuple(RELEASES))
    parser.add_argument("archive", type=Path)
    parser.add_argument("installed", type=Path, help="corresponding npm or Composer package directory")
    parser.add_argument("output", type=Path, help="new fixture directory")
    parser.add_argument("--ase", type=Path, help="also run signed SQLite deployment replay")
    parser.add_argument("--profile", type=Path, action="append", default=[], help="additional disposable DB profile")
    qualify(parser.parse_args())
