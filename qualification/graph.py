"""Verify the dependency graph CLI against a fresh target on any supported database."""
import argparse
import json
import os
import secrets
import time
from pathlib import Path
import subprocess
import tempfile
import uuid
import urllib.error
import urllib.request


def qualify(binary, config, api):
    with tempfile.TemporaryDirectory() as tmp:
        base = [binary, "--config", config] if config else [binary, "--database", Path(tmp) / "ase.db"]

        def run(*args):
            return json.loads(subprocess.check_output([*base, *args]))

        target = str(run("add", "graph-fixture-" + uuid.uuid4().hex)["id"])
        raw = Path(tmp) / "graph.json"
        components = [{"type": "library", "name": name, "bom-ref": name} for name in ("app", "a", "b", "leaf")]
        components.append({"type": "library", "name": "no-ref"})
        raw.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components, "dependencies": [
                {"ref": "app", "dependsOn": ["b", "a"]}, {"ref": "a", "dependsOn": ["leaf"]},
                {"ref": "b", "dependsOn": ["leaf"]}, {"ref": "leaf", "dependsOn": ["b", "unknown"]}]}))
        snapshot = run("import", raw, "--target", target)
        graph = ["graph", "--target", target]
        overview = run(*graph, "--limit", "2")
        assert overview["snapshot"]["id"] == snapshot["id"]
        summary = overview["graph"]["summary"]
        assert summary["dependency_edges"] == 6 and summary["cyclic_groups"] == 1
        assert summary["components_without_reference"] == 1 and summary["unresolved_references"] == 1
        cursor = overview["graph"]["next_after"]
        assert [node["reference"] for node in overview["graph"]["nodes"]] == ["a", "app"]
        assert cursor == "app"
        last = run(*graph, "--limit", "3", "--after", cursor)["graph"]
        assert [node["reference"] for node in last["nodes"]] == ["b", "leaf", "unknown"]
        assert last["next_after"] is None
        forward = run(*graph, "--root", "app")["graph"]
        paths = {n["reference"]: [forward["nodes"][i]["reference"] for i in n["path"]] for n in forward["nodes"]}
        assert paths["leaf"] == ["app", "a", "leaf"] and paths["unknown"][-2:] == ["leaf", "unknown"]
        assert {n["reference"] for n in forward["nodes"] if n["cycle_group"]} == {"b", "leaf"}
        assert forward["runtime_reachability"] == "unknown"
        reverse = run(*graph, "--root", "leaf", "--direction", "dependents", "--depth", "1")["graph"]
        assert {n["reference"] for n in reverse["nodes"]} == {"a", "b", "leaf"} and reverse["depth_limited"]
        assert run(*graph, "--root", "app", "--limit", "1")["graph"]["node_limited"]
        if api:
            token = secrets.token_urlsafe(32)
            log = Path(tmp) / "serve.log"
            with log.open("w") as stream:
                server = subprocess.Popen([*base, "serve", "--port", "0"], stderr=stream,
                                          env=os.environ | {"ASE_API_TOKEN": token})
            try:
                deadline = time.monotonic() + 10
                while "listening at " not in log.read_text():
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("fixture dashboard failed to start")
                    time.sleep(0.05)
                address = log.read_text().split("listening at ")[-1].splitlines()[0]
                url = f"{address}/api/targets/{target}/graph?root=app"
                client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    client.open(url, timeout=5)
                    raise AssertionError("graph API accepted an unauthenticated request")
                except urllib.error.HTTPError as error:
                    assert error.code == 401
                request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
                with client.open(request, timeout=5) as response:
                    assert json.load(response) == run(*graph, "--root", "app")
                print("Authenticated graph API matches CLI, and missing credentials are rejected.")
            finally:
                server.terminate()
                server.wait(timeout=5)
        print("Graph snapshot, deterministic paths, reverse traversal, cycles, limits, and missing references passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda p: Path(p).resolve())
    parser.add_argument("--config", type=lambda p: Path(p).resolve())
    parser.add_argument("--api", action="store_true", help="also validate the loopback API")
    args = parser.parse_args()
    qualify(args.binary, args.config, args.api)
