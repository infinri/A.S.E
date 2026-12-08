"""Exercise the local inventory policy CLI with an isolated database or a dedicated server profile."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def qualify(binary, config):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        profile = ["--config", config] if config else ["--database", root / "ase.db"]
        def run(*args, fail=False):
            result = subprocess.run([binary, *profile, *args], cwd=root, capture_output=True)
            assert (result.returncode != 0) == fail, result.stderr
            if not fail:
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
        def evaluate(date):
            return run("inventory-policy", "--target", target, "--policy", "policy.json", "--as-of", date)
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
        print("Verified license branches, ambiguous and unresolved evidence, exact lifecycle selectors, observation and cutoff dates.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--config", type=Path)
    args = parser.parse_args()
    qualify(args.ase.resolve(), args.config.resolve() if args.config else None)
