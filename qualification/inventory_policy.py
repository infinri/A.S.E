"""Exercise the local inventory policy CLI with an isolated database or a dedicated server profile."""
import argparse
import json
import os
import secrets
import time
import urllib.request
import urllib.error
from pathlib import Path
import subprocess
import tempfile


def qualify(binary, config, api=False):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        profile = ["--config", config] if config else ["--database", root / "ase.db"]
        def run(*args, fail=False):
            result = subprocess.run([binary, *profile, *args], cwd=root, capture_output=True)
            assert (result.returncode != 0) == fail, result.stderr
            if result.stdout:
                return json.loads(result.stdout)

        purl = "pkg:cargo/example@1.0.0"
        policy = {"allow": ["MIT"], "deny": ["ISC"], "lifecycle": [{
            "purl": purl, "source": "fixture-owner/decision-17", "observed_on": "2026-12-01",
            "end_of_support": "2027-01-01"}]}
        (root / "policy.json").write_text(json.dumps(policy))
        if not config:
            run("inventory-policy", "--target", "1", "--policy", "policy.json", "--as-of", "2026-12-15", fail=True)
            assert not (root / "ase.db").exists()
        target = str(run("add", "fixture:license-and-lifecycle")["id"])
        def evaluate(date, scope=None, fail=False):
            return run("inventory-policy", "--target", target, "--policy", "policy.json", "--as-of", date,
                       *(["--gate", scope] if scope else []), fail=fail)
        manifest = {"bomFormat":"CycloneDX","specVersion":"1.6","version":1, "components":[
            {"type":"library","name":"example","version":"1.0.0","purl":purl,"licenses":[{"expression":"MIT OR ISC"}]},
            {"type":"library","name":"ambiguous","licenses":[{"license":{"id":"MIT"}},{"license":{"id":"ISC"}}]},
            {"type":"library","name":"unidentified","licenses":[{"license":{"name":"MIT"}}]},
        ]}
        (root / "sbom.json").write_text(json.dumps(manifest))
        imported = run("import", "sbom.json", "--target", target)
        report = evaluate("2026-12-15")
        assert report["inventory_digest"] == imported["digest"] and report["snapshot_id"] == imported["id"]
        first, second, third = report["components"]
        assert [row["license"]["status"] for row in (first, second, third)] == ["allowed", "unknown", "unknown"]
        assert first["lifecycle"]["status"] == "before_reported_end" and second["lifecycle"]["status"] == "unknown"
        assert evaluate("2026-11-30")["components"][0]["lifecycle"]["status"] == "unknown"
        assert evaluate("2027-01-01")["components"][0]["lifecycle"]["status"] == "end_reached"

        for scope in ("combined", "license", "lifecycle"):
            assert evaluate("2026-12-15", scope, True)["gate"]["blocking_components"] == 2
        manifest["components"] = [manifest["components"][0]]
        (root / "sbom.json").write_text(json.dumps(manifest))
        run("import", "sbom.json", "--target", target)
        assert evaluate("2026-12-15", "combined")["gate"]["passed"]
        assert evaluate("2027-01-01", "license")["gate"]["passed"]
        assert not evaluate("2027-01-01", "lifecycle", True)["gate"]["passed"]

        product = {"schema_version":"1.2.1", "generated_at":"2026-12-08T06:00:00+00:00",
            "result":{"name":"example-product","releases":[{"name":"1","eolFrom":"2027-01-01"}]}}
        (root / "product.json").write_text(json.dumps(product))
        def imported_cycle(product_name, cycle, reviewed_on="2026-12-08", fail=False):
            return run("lifecycle-evidence", "--document", "product.json", "--product", product_name,
                       "--cycle", cycle, "--purl", purl, "--reviewed-on", reviewed_on, fail=fail)
        imported = imported_cycle("example-product", "1")
        assert imported["status"] == "dated_end" and imported["lifecycle"][0]["end_of_support"] == "2027-01-01"
        imported_cycle("other-product", "1", fail=True)
        assert imported_cycle("example-product","2")["status"] == "unknown"
        imported_cycle("example-product", "1", "2026-12-07", fail=True)
        releases = product["result"]["releases"]
        releases.append({"name":"1", "eolFrom":"2026-01-01"})
        (root / "product.json").write_text(json.dumps(product))
        imported_cycle("example-product","1", fail=True)
        product["result"]["releases"] = [{"name":"1","eolFrom":None}]
        (root / "product.json").write_text(json.dumps(product))
        assert imported_cycle("example-product","1")["status"] == "unknown"
        policy["lifecycle"] = imported["lifecycle"]
        (root / "policy.json").write_text(json.dumps(policy))
        assert evaluate("2026-12-15", "combined")["gate"]["passed"]
        assert not evaluate("2026-12-07", "combined", True)["gate"]["passed"]
        if api:
            operator, auditor = secrets.token_hex(32), secrets.token_hex(32)
            logfile = root / "server.log"
            with logfile.open("w") as log:
                server = subprocess.Popen([binary, *profile, "serve", "--port", "0"], stderr=log,
                    env=os.environ | {"ASE_API_TOKEN":operator, "ASE_AUDITOR_TOKEN":auditor})
            try:
                for _ in range(200):
                    text = logfile.read_text()
                    if "listening at " in text:
                        break
                    assert server.poll() is None, text
                    time.sleep(0.05)
                address = text.split("listening at ")[1].splitlines()[0]
                body = json.dumps({"policy":(root / "policy.json").read_text(), "gate":"combined",
                                   "as_of":"2026-12-15"}).encode()
                client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                for token in (auditor, operator):
                    request = urllib.request.Request(f"{address}/api/targets/{target}/inventory-policy",
                        data=body, headers={"Authorization":"Bearer " + token, "Content-Type":"application/json"})
                    try:
                        with client.open(request, timeout=5) as response:
                            assert token == operator and json.load(response) == evaluate("2026-12-15","combined")
                    except urllib.error.HTTPError as error:
                        assert token == auditor and error.code == 403
            finally:
                server.terminate()
                server.wait(timeout=10)

        spdx = {"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"policy",
                "documentNamespace":"https://example.test/fixtures/policy",
                "creationInfo":{"created":"2026-12-01T00:00:00Z","creators":["Tool: fixture"]},
                "packages":[{"SPDXID":"SPDXRef-example","name":"example","versionInfo":"1.0.1",
                             "licenseDeclared":"MIT AND ISC","licenseConcluded":"NOASSERTION","downloadLocation":"NOASSERTION",
                             "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl",
                                              "referenceLocator":"pkg:cargo/example@1.0.1"}]}],
                "documentDescribes":["SPDXRef-example"]}
        (root / "sbom.json").write_text(json.dumps(spdx))
        run("import", "sbom.json", "--target", target)
        row, = evaluate("2027-01-01")["components"]
        assert row["license"]["status"] == "unknown" and row["lifecycle"]["status"] == "unknown"
        assert {entry["field"]:entry["status"] for entry in row["license"]["evidence"]} == {
            "spdx.licenseDeclared":"denied","spdx.licenseConcluded":"unknown"}
        assert run("inventory", "--target", target, "--raw") == spdx
        manifest["components"] = []
        (root / "sbom.json").write_text(json.dumps(manifest))
        run("import", "sbom.json", "--target", target)
        gate = evaluate("2026-12-15", "combined", True)["gate"]
        assert gate == {"scope":"combined","passed":False,"blocking_components":0,"evaluated_components":0}
        print("Verified license branches, ambiguous and unresolved evidence, exact lifecycle selectors, observation and cutoff dates.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--api", action="store_true", help="exercise API parity and permissions")
    args = parser.parse_args()
    qualify(args.ase.resolve(), args.config.resolve() if args.config else None, args.api)
