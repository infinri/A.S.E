"""Collect V8 CPU samples for a controlled npm application and its exact installed package."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from artifact_integrity import write_evidence
from runtime_npm_php import artifact, new_output, verify_file_set


PACKAGE = "ase-runtime-fixture"
PURL = f"pkg:npm/{PACKAGE}@1.0.0"


def observed_path(profile, application_frame, target_frame):
    nodes = {node["id"]: node for node in profile["nodes"]}
    if len(nodes) != len(profile["nodes"]):
        raise ValueError("duplicate V8 profile node")
    parents = {}
    for node in nodes.values():
        for child in node.get("children", []):
            if child not in nodes or child in parents:
                raise ValueError("invalid V8 calling context tree")
            parents[child] = node["id"]
    for leaf in set(profile["samples"]):
        seen = set()
        chain = []
        while leaf is not None:
            if leaf in seen:
                raise ValueError("cycle in V8 calling context tree")
            seen.add(leaf)
            frame = nodes[leaf]["callFrame"]
            identity = (frame["url"], frame["functionName"], frame["lineNumber"], frame["columnNumber"])
            if identity == target_frame:
                chain = [identity]
            elif chain:
                chain.append(identity)
                if identity == application_frame:
                    return list(reversed(chain))
            leaf = parents.get(leaf)
    return []


def exercise(output, language, unrelated):
    entry = "app.ts" if language == "ts" else "app.cjs"
    # Erasable types preserve original script offsets in Node's native type-stripping mode.
    annotation = ": void" if language == "ts" else ""
    entry_source = (f"const library = require('{PACKAGE}');\n"
                    f"function main(){annotation} {{\n"
                    + ("  return;\n" if unrelated else "  library.measured();\n")
                    + "}\nmain();\n")
    lib_source = ("function measured() {\n"
                  "  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 250);\n"
                  "}\nmodule.exports = { measured };\n")
    env = {**os.environ, "NODE_OPTIONS": "", "npm_config_offline": "true"}
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        env["npm_config_cache"] = str(work / "npm-cache")
        dependency = work / "dependency"
        app = work / "application"
        artifact(output / "library.zip", {
            "package.json": json.dumps({"name": PACKAGE, "version": "1.0.0", "main": "index.cjs"}),
            "index.cjs": lib_source,
        }, dependency)
        artifact(output / "application.zip", {
            "package.json": json.dumps({"name": "ase-runtime-app", "version": "1.0.0",
                                        "type": "commonjs", "dependencies": {PACKAGE: "file:../dependency"}}),
            entry: entry_source,
        }, app)
        subprocess.run(["npm", "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund",
                        "--install-links", "--package-lock=false"], cwd=app, env=env, check=True,
                       stdout=subprocess.PIPE, timeout=30)
        installed = app / "node_modules" / PACKAGE
        verify_file_set(installed, {Path("package.json"), Path("index.cjs")})
        for name in ("package.json", "index.cjs"):
            if (installed / name).read_bytes() != (dependency / name).read_bytes():
                raise ValueError("installed npm library differs from selected artifact")
        version = subprocess.check_output(["node", "-p", "JSON.stringify(process.versions)"], env=env)
        versions = json.loads(version)
        command = ["node", "--cpu-prof", "--cpu-prof-interval=250", "--cpu-prof-name=report.raw", entry]
        subprocess.run(command, cwd=app, env=env, check=True, timeout=30)
        (output / "report.raw").write_bytes((app / "report.raw").read_bytes())
        application_frame = ((app / entry).as_uri(), "main", 1, 13)
        target_frame = ((installed / "index.cjs").as_uri(), "measured", 0, 17)
        frames = observed_path(json.loads((output / "report.raw").read_bytes()), application_frame, target_frame)
        entrypoint = f"{entry}:2:14#main"
        symbol = "index.cjs:1:18#measured"
        path = []
        if frames:
            path = [entrypoint, *[f"{url}:{line+1}:{col+1}#{name}" for url, name, line, col in frames[1:-1]], symbol]
        result = write_evidence(output, output / "application.zip", output / "library.zip",
                                provider="node-v8-cpu-profiler", version=f"Node {versions['node']} / V8 {versions['v8']}",
                                invocation=command, purl=PURL, entrypoint=entrypoint, symbol=symbol, path=path,
                                scope="sampled synchronous stack in one controlled Node.js main-thread run")
        expected = "unknown" if unrelated else "observed"
        if result["status"] != expected:
            raise AssertionError(f"expected {expected}, got {result['status']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output")
    parser.add_argument("--language", choices=("js", "ts"), required=True)
    parser.add_argument("--unrelated", action="store_true")
    args = parser.parse_args()
    exercise(new_output(args.output), args.language, args.unrelated)
