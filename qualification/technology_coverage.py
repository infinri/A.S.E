"""Qualify nested public lockfiles and declared infrastructure through the A.S.E. CLI."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def qualify(binary, syft, digest, query_osv):
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        repo = work / "monorepo"
        web = repo / "apps" / "web"
        worker = repo / "services" / "worker"
        web.mkdir(parents=True)
        worker.mkdir(parents=True)

        def run(*args, error=None):
            result = subprocess.run([binary, *args], cwd=work, capture_output=True, text=True)
            if error:
                assert result.returncode != 0 and error in result.stderr, result.stderr
                return None
            result.check_returncode()
            return json.loads(result.stdout)

        target = str(run("add", str(repo))["id"])
        for npm, cargo, affected in [("4.17.20", "1.5.4", True), ("4.17.21", "1.5.6", False)]:
            (web / "package-lock.json").write_text(json.dumps({
                "name": "example-web", "version": "1.0.0", "lockfileVersion": 3,
                "packages": {"": {"name": "example-web", "version": "1.0.0",
                                  "dependencies": {"lodash": npm, "first": "1.0.0", "second": "2.0.0"},
                                  "devDependencies": {"test-package": "3.0.0"}},
                             "node_modules/lodash": {"version": npm},
                             "node_modules/first": {"version": "1.0.0",
                                                    "dependencies": {"common": "1.2.3"}},
                             "node_modules/first/node_modules/common": {"version": "1.2.3"},
                             "node_modules/second": {"version": "2.0.0",
                                                     "dependencies": {"common": "2.3.4"}},
                             "node_modules/common": {"version": "2.3.4"},
                             "node_modules/test-package": {"version": "3.0.0", "dev": True}},
            }))
            (worker / "Cargo.lock").write_text(
                f'version = 3\n\n[[package]]\nname = "regex"\nversion = "{cargo}"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
            discovery = run("discover", "--target", target, "--trusted-source",
                            "--syft", syft, "--syft-sha256", digest)
            assert discovery["provenance"]["context"] == "unknown", discovery
            inventory = run("inventory", "--target", target, "--raw")
            selectors = {item["purl"] for item in inventory["components"] if item.get("purl")}
            cases = {f"pkg:npm/lodash@{npm}": "GHSA-35jh-r3h4-6jhm",
                     f"pkg:cargo/regex@{cargo}": "RUSTSEC-2022-0013"}
            expected = set(cases) | {"pkg:npm/example-web@1.0.0", "pkg:npm/first@1.0.0",
                                     "pkg:npm/second@2.0.0", "pkg:npm/common@1.2.3",
                                     "pkg:npm/common@2.3.4", "pkg:npm/test-package@3.0.0"}
            assert selectors == expected, (expected - selectors, selectors - expected)
            stored = run("inventory", "--target", target)
            assert {item["purl"] for item in stored["components"] if item["purl"]} == expected
            if query_osv:
                report = run("scan", "--target", target, "--allow-provider-upload")["report"]
                assert set(cases) <= set(report["queried_purls"])
                findings = {(row["purl"], row["id"]) for row in report["provider_report"]["findings"]}
                assert all(((purl, advisory) in findings) == affected for purl, advisory in cases.items())

        shrinkwrap = work / "npm-shrinkwrap.json"
        shrinkwrap.write_bytes((web / "package-lock.json").read_bytes())
        standalone = str(run("add", str(shrinkwrap), "--source-kind", "file")["id"])
        run("discover", "--target", standalone, "--trusted-source",
            "--syft", syft, "--syft-sha256", digest)
        inventory = run("inventory", "--target", standalone)
        assert inventory["subject"]["name"] == shrinkwrap.name
        assert {item["purl"] for item in inventory["components"] if item["purl"]} == (
            expected - {f"pkg:cargo/regex@{cargo}"}
        )
        shrinkwrap.write_text("{malformed")
        run("discover", "--target", standalone, "--trusted-source",
            "--syft", syft, "--syft-sha256", digest, error="invalid JSON in lockfile npm-shrinkwrap.json")
        assert run("inventory", "--target", standalone)["snapshot"]["id"] == inventory["snapshot"]["id"]

        appliance = str(run("add", "router", "--version", "7.2.8", "--owner", "infra")["id"])
        declared = run("coverage", "--target", appliance)
        assert declared["inventory"]["provenance"]["context"] == "declared"
        cpe = "cpe:2.3:o:fortinet:fortios:7.2.8:*:*:*:*:*:*:*"
        document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                    "components": [{"type": "device", "name": "router", "version": "7.2.8", "cpe": cpe}]}
        (work / "declared.json").write_text(json.dumps(document))
        run("import", "declared.json", "--target", appliance, "--context", "declared")
        assert run("inventory", "--target", appliance, "--raw") == document
        for coverage in [declared, run("coverage", "--target", appliance)]:
            osv = coverage["osv_eligibility"]
            assert osv["status"] == "no_eligible_components" and osv["distinct_eligible_selectors"] == 0
            assert len(osv["skipped"]) == 1 and osv["skipped"][0]["reason"]
        print(json.dumps({"monorepo": ["npm", "Cargo"], "expected_and_stored_selectors": len(expected),
                          "public_osv_pairs_checked": 2 if query_osv else 0,
                          "declaration": "declared", "cpe_only_osv_coverage": "ineligible"}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--syft", required=True, type=Path)
    parser.add_argument("--syft-sha256", required=True)
    parser.add_argument("--query-public-osv", action="store_true")
    options = parser.parse_args()
    qualify(options.ase.resolve(), options.syft.resolve(), options.syft_sha256, options.query_public_osv)
