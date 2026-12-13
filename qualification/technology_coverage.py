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

        def run(*args):
            result = subprocess.run([binary, *args], cwd=work, check=True, capture_output=True)
            return json.loads(result.stdout)

        target = str(run("add", str(repo))["id"])
        for npm, cargo, affected in [("4.17.20", "1.5.4", True), ("4.17.21", "1.5.6", False)]:
            (web / "package-lock.json").write_text(json.dumps({
                "name": "example-web", "version": "1.0.0", "lockfileVersion": 3,
                "packages": {"": {"name": "example-web", "version": "1.0.0",
                                  "dependencies": {"lodash": npm}},
                             "node_modules/lodash": {"version": npm}},
            }))
            (worker / "Cargo.lock").write_text(
                f'version = 3\n\n[[package]]\nname = "regex"\nversion = "{cargo}"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
            discovery = run("discover", "--target", target, "--trusted-source",
                            "--syft", syft, "--syft-sha256", digest)
            assert discovery["provenance"]["context"] == "unknown", discovery
            inventory = run("inventory", "--target", target, "--raw")
            selectors = {item.get("purl") for item in inventory["components"]}
            cases = {f"pkg:npm/lodash@{npm}": "GHSA-35jh-r3h4-6jhm",
                     f"pkg:cargo/regex@{cargo}": "RUSTSEC-2022-0013"}
            assert set(cases) <= selectors, selectors
            if query_osv:
                report = run("scan", "--target", target, "--allow-provider-upload")["report"]
                assert set(cases) <= set(report["queried_purls"])
                findings = {(row["purl"], row["id"]) for row in report["provider_report"]["findings"]}
                assert all(((purl, advisory) in findings) == affected for purl, advisory in cases.items())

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
        print(json.dumps({"monorepo": ["npm", "Cargo"], "public_osv_pairs_checked": 2 if query_osv else 0,
                          "declaration": "declared", "cpe_only_osv_coverage": "ineligible"}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--syft", required=True, type=Path)
    parser.add_argument("--syft-sha256", required=True)
    parser.add_argument("--query-public-osv", action="store_true")
    options = parser.parse_args()
    qualify(options.ase.resolve(), options.syft.resolve(), options.syft_sha256, options.query_public_osv)
