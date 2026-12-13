"""Exercise the commit gate with real Syft, Grype and a preseeded advisory database."""

import argparse
import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path


def qualify(binary, config, benchmark=False):
    with tempfile.TemporaryDirectory() as temp:
        repo = Path(temp)
        manifest = repo / "libs" / "example" / "Cargo.lock"
        manifest.parent.mkdir(parents=True)

        measurements = []

        def timed(command):
            if not benchmark:
                return command
            return ["/usr/bin/time", "-q", "-f", "%e %M", "-o", repo / "measurement", *command]

        def record(label):
            if benchmark:
                seconds, kib = (repo / "measurement").read_text().split()
                measurements.append({"command": label, "seconds": float(seconds), "max_rss_kib": int(kib)})

        def git(*args):
            return subprocess.check_output(["git", "-c", f"core.hooksPath={repo / 'no-hooks'}", *args], cwd=repo, text=True).strip()

        git("init", "--object-format=sha1", "-q")
        for version in ["1.5.5", "1.5.4"]:
            manifest.write_text(
                f'version = 3\n\n[[package]]\nname = "regex"\nversion = "{version}"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
            git("add", ".")
            git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", version)
        base, head = git("rev-parse", "HEAD^"), git("rev-parse", "HEAD")
        manifest.write_text("working-tree changes are outside the commit inventory")

        def scan(before, after, *options):
            return subprocess.run(
                timed([binary, "--config", config, "ci", "--trusted-local-providers",
                 "--repository", repo, "--base", before, "--head", after, *options]),
                capture_output=True, text=True,
            )

        archive = repo / "inventory.tar"
        failed = scan(base, head, "--inventory-archive", archive)
        record("A.S.E. two-commit gate and inventory export")
        assert failed.returncode != 0, failed
        run = json.loads(failed.stdout)["runs"][0]
        assert run["properties"]["baseCommit"] == base and run["properties"]["headCommit"] == head
        with tarfile.open(archive, mode="r:") as inputs:
            for name, revision in (("base", base), ("head", head)):
                sbom = inputs.extractfile(f"{name}-{revision}.cdx.json").read()
                assert hashlib.sha256(sbom).hexdigest() == run["properties"][name + "InventorySha256"]
                assert json.loads(sbom)["metadata"]["component"]["version"] == revision
        results = [r for r in run["results"] if r["ruleId"] == "GHSA-m5pq-gvj9-9vr8"]
        assert len(results) == 1 and results[0]["properties"]["purl"] == "pkg:cargo/regex@1.5.4", results
        assert results[0]["locations"] == [
            {"physicalLocation": {"artifactLocation": {"uri": "./libs/example/Cargo.lock"}}}
        ], results[0]
        reviewed = repo / "reviewed-plan.json"
        with tarfile.open(archive, mode="r:") as inputs:
            affected = repo / "affected.cdx.json"
            affected.write_bytes(inputs.extractfile(f"head-{head}.cdx.json").read())
        import tomllib
        settings = tomllib.loads(config.read_text())["providers"]
        grype = settings["grype"]
        def local(*args):
            return subprocess.check_output([binary, "--database", repo / "review.db", *args])
        target = str(json.loads(local("add", "github:fixture/regex"))["id"])
        local("import", affected, "--target", target)
        local("scan", "--target", target, "--provider", "grype", "--grype", grype["executable"],
              "--grype-sha256", grype["sha256"], "--grype-db-cache", grype["db_cache"], "--trusted-provider-data")
        reviewed.write_bytes(local("remediation-plan", "--target", target, "--advisory",
                                   "GHSA-m5pq-gvj9-9vr8", "--purl", "pkg:cargo/regex@1.5.4"))
        for candidate, expected in [(head, False), (base, True)]:
            checked = scan(head, candidate, "--verify-remediation", reviewed)
            receipt = json.loads(checked.stdout)["runs"][0]["properties"]["remediationVerification"]
            assert receipt["passed"] is expected and (checked.returncode == 0) is expected
            assert receipt["planSha256"] == hashlib.sha256(reviewed.read_bytes()).hexdigest()
        if benchmark:
            settings = tomllib.loads(config.read_text())["providers"]
            syft = settings["syft"]["executable"]
            grype = settings["grype"]["executable"]
            env = os.environ | {"SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                                "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_DB_REQUIRE_UPDATE_CHECK": "false",
                                "GRYPE_DB_VALIDATE_BY_HASH_ON_START": "true", "GRYPE_DB_VALIDATE_AGE": "true",
                                "GRYPE_DB_CACHE_DIR": settings["grype"]["db_cache"], "GRYPE_EXTERNAL_SOURCES_ENABLE":"false"}
            reference = []
            for label, revision in (("fixed", base), ("affected", head)):
                directory = repo / label
                path = directory / manifest.relative_to(repo)
                path.parent.mkdir(parents=True)
                path.write_bytes(subprocess.check_output(
                    ["git", "show", f"{revision}:libs/example/Cargo.lock"], cwd=repo))
                sbom = repo / f"{label}.cdx.json"
                subprocess.run(timed([syft, "scan", f"dir:{directory}", "--source-name", "ci-repository",
                                      "--source-version", revision, "-q", "-o", f"cyclonedx-json={sbom}"]),
                               cwd=directory, env=env, check=True)
                record(f"direct Syft {label}")
                direct = json.loads(subprocess.check_output(timed([grype, f"sbom:{sbom}", "-q", "-o", "json"]),
                                    cwd=directory, env=env))
                record(f"direct Grype {label}")
                keys = sorted({(m["artifact"]["purl"], m["vulnerability"]["id"]) for m in direct["matches"]})
                reference.append(keys)
            assert not reference[0] and reference[1] == [("pkg:cargo/regex@1.5.4", "GHSA-m5pq-gvj9-9vr8")]
            assert [(r["properties"]["purl"], r["ruleId"]) for r in run["results"]] == reference[1]
            repaired = scan(head, base)
            assert repaired.returncode == 0 and json.loads(repaired.stdout)["runs"][0]["results"] == []
            record("A.S.E. fixed candidate gate")
            print(json.dumps({"database": run["properties"]["database"], "provider_version":run["properties"]["providerVersion"],
                              "direct_findings": reference, "measurements":measurements}))
        unchanged = scan(head, head, "--inventory-archive", repo / "same.tar")
        assert unchanged.returncode == 0, unchanged.stderr
        same = json.loads(unchanged.stdout)["runs"][0]
        assert same["results"] == []
        with tarfile.open(repo / "same.tar", mode="r:") as inputs:
            assert inputs.extractfile(f"base-{head}.cdx.json").read() == inputs.extractfile(f"head-{head}.cdx.json").read()
        unknown = scan(base, "a" * 40)
        assert unknown.returncode != 0 and not unknown.stdout
        print("Commit-scoped passive discovery, introduced advisory with SARIF manifest location, unchanged baseline and missing revision passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--benchmark", action="store_true", help="also measure direct providers with GNU time (Linux)")
    args = parser.parse_args()
    qualify(args.binary.resolve(), args.config.resolve(), args.benchmark)
