"""Qualify ordinary file discovery with a verified Syft and harmless binary fixtures."""

import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
from zipfile import ZipFile, ZipInfo


def write_maven_archive(path, versions, class_bytes=None):
    with ZipFile(path, "w") as archive:
        archive.writestr(ZipInfo("META-INF/MANIFEST.MF"), "Manifest-Version: 1.0\n\n")
        for version in versions:
            nested = BytesIO()
            with ZipFile(nested, "w") as jar:
                jar.writestr(ZipInfo("META-INF/MANIFEST.MF"),
                             f"Manifest-Version: 1.0\nImplementation-Version: {version}\n\n")
                if class_bytes is not None:
                    jar.writestr(ZipInfo("org/example/Fixture.class"), class_bytes)
                jar.writestr(ZipInfo("META-INF/maven/org.example/binary-evidence/pom.properties"),
                             f"groupId=org.example\nartifactId=binary-evidence\nversion={version}\n")
                jar.writestr(ZipInfo("META-INF/maven/org.example/binary-evidence/pom.xml"),
                             "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>"
                             f"<artifactId>binary-evidence</artifactId><version>{version}</version></project>")
            archive.writestr(ZipInfo(f"BOOT-INF/lib/binary-evidence-{version}.jar"), nested.getvalue())


def compare_trivy(trivy, cache, work, cases):
    """Compare the providers on the exact bytes already inspected through A.S.E."""
    summaries = {}
    env = {name: value for name, value in os.environ.items() if not name.startswith("TRIVY_")}
    for label, artifact, selectors, syft_identities in cases:
        source = work / ("trivy-" + label)
        source.mkdir()
        shutil.copy2(artifact, source)
        report = work / (label + ".cdx.json")
        if label.startswith("nested-maven") and cache is None:
            summaries[label] = {"status": "not_run", "reason": "no offline Trivy Java index supplied"}
            continue
        subprocess.run([
            trivy, "--cache-dir", cache or work / "trivy-cache", "rootfs",
            "--format", "cyclonedx", "--offline-scan", "--skip-db-update",
            "--skip-java-db-update", "--skip-version-check", "--disable-telemetry",
            "--no-progress", "--output", report, source,
        ], cwd=work, env=env, check=True, timeout=120)
        document = json.loads(report.read_text(encoding="utf-8"))
        components = document.get("components", [])
        identities = {component["purl"] for component in components if component.get("purl")}
        if label == "unidentified":
            assert not identities, identities
        if label == "stripped-go" and len(selectors) > 1:
            assert selectors[1] in identities, identities
        if label.startswith("nested-maven"):
            assert all(selector in identities for selector in selectors), identities
        summaries[label] = {
            "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            "labels": {
                selector: {"syft": selector in syft_identities, "trivy": selector in identities}
                for selector in selectors
            },
            "syft_versioned_selectors": len(syft_identities),
            "trivy_purls": len(identities),
        }
    print(json.dumps(summaries, indent=2, sort_keys=True))


def qualify(binary, syft, digest, trivy=None, trivy_digest=None, trivy_cache=None):
    if trivy is not None:
        assert hashlib.sha256(trivy.read_bytes()).hexdigest() == trivy_digest.lower()
        subprocess.run([trivy, "--version"], check=True, timeout=15)
    assert hashlib.sha256(syft.read_bytes()).hexdigest() == digest.lower()
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        env = dict(os.environ)
        env.pop("ASE_CONFIG", None)
        profile = work / "monitor.toml"
        profile.write_text(
            "[providers.syft]\n"
            f"executable = {json.dumps(str(syft), ensure_ascii=False)}\n"
            f"sha256 = {json.dumps(digest)}\n",
            encoding="utf-8",
        )

        def run(*args, error=None):
            result = subprocess.run([binary, "--config", profile, *args], cwd=work, env=env,
                                    capture_output=True, text=True, timeout=150)
            if error:
                assert result.returncode != 0 and error in result.stderr, result
                return
            assert result.returncode == 0, result.stderr
            return json.loads(result.stdout)

        unlabelled = work / "unidentified-ase-fixture"
        elf_cases = []
        if platform.system() == "Linux":
            code = work / "main.c"
            code.write_text("int main(void) { return 0; }\n", encoding="ascii")
            subprocess.run(["cc", "-o", unlabelled, code], check=True)
            note = work / "package.json"
            note.write_text(json.dumps({"type": "rpm", "name": "binary-evidence", "version": "1.2.3-4",
                                       "architecture": platform.machine(), "os": "fedora"}), encoding="ascii")
            executable = work / "packaged elf"
            subprocess.run(["objcopy", "--add-section", f".note.package={note}", "--set-section-flags",
                            ".note.package=noload,readonly", unlabelled, executable], check=True)
            elf_cases.append((executable, "pkg:rpm/fedora/binary-evidence@1.2.3-4?distro=fedora",
                              "elf-binary-package-cataloger"))
        else:
            unlabelled.write_bytes(b"ASE inventory fixture with no package metadata\0")

        archive = work / "packaged.jar"
        write_maven_archive(archive, ["1.2.3"])

        def inspect(artifact):
            target = str(run("add", artifact, "--source-kind", "file")["id"])
            assert run("coverage", "--target", target)["registered_local_source_kind"] == "file"
            discovery = ["discover", "--target", target, "--syft", syft, "--syft-sha256", digest]
            run(*discovery, error="--trusted-source")
            result = run(*discovery, "--trusted-source")
            assert result["provenance"]["origin"] == "syft", result
            assert result["provenance"]["context"] == "unknown", result
            inventory = run("inventory", "--target", target)
            fingerprint = hashlib.sha256(artifact.read_bytes()).hexdigest()
            assert inventory["subject"]["component_type"] == "file", inventory["subject"]
            assert inventory["subject"]["version"] == "sha256:" + fingerprint, inventory["subject"]
            identities = {item["purl"]: item for item in inventory["components"] if item["purl"]}
            if identities:
                assert any({"algorithm": "SHA-256", "value": fingerprint} in item.get("hashes", [])
                           for item in inventory["components"] if item["component_type"] == "file"), inventory
            return identities, target

        version = json.loads(subprocess.check_output([syft, "version", "-o", "json"], timeout=15))["version"]
        comparisons = []
        for label, artifact, expected, cataloger in [
            *(("elf-note", *case) for case in elf_cases),
            ("nested-maven", archive, "pkg:maven/org.example/binary-evidence@1.2.3", "java-archive-cataloger"),
            ("stripped-go", syft, f"pkg:golang/github.com/anchore/syft@v{version}", "go-module-binary-cataloger"),
        ]:
            identities, _ = inspect(artifact)
            selectors = [expected]
            if trivy is not None and label == "stripped-go" and version == "1.57.2":
                # Label independently from the pinned release's go.mod.
                dependency = "pkg:golang/dario.cat/mergo@v1.0.2"
                assert dependency in identities, dependency
                selectors.append(dependency)
            comparisons.append((label, artifact, selectors, identities))
            evidence = identities[expected]["syft_evidence"]
            assert {"name": "syft:package:foundBy", "value": cataloger} in evidence, evidence
            assert any(item["name"].startswith("syft:location:") and artifact.name in item["value"]
                       for item in evidence), evidence
            assert "identification_evidence" not in identities[expected], identities[expected]
            if artifact == archive:
                assert any("BOOT-INF/lib/binary-evidence-1.2.3.jar" in item["value"]
                           for item in evidence), evidence

        if trivy is not None:
            mixed_archive = work / "two-versions.jar"
            versions = ["1.2.3", "2.0.0"]
            write_maven_archive(mixed_archive, versions)
            mixed_identities, _ = inspect(mixed_archive)
            labels = [f"pkg:maven/org.example/binary-evidence@{version}" for version in versions]
            for version, label in zip(versions, labels):
                evidence = mixed_identities[label]["syft_evidence"]
                assert any(f"BOOT-INF/lib/binary-evidence-{version}.jar" in item["value"]
                           for item in evidence), evidence
            comparisons.append(("nested-maven-two-versions", mixed_archive, labels, mixed_identities))

        identities, target = inspect(unlabelled)
        assert not identities, identities
        assert run("coverage", "--target", target)["osv_eligibility"]["status"] == "no_eligible_components"
        if trivy is not None:
            comparisons.append(("unidentified", unlabelled, [], identities))
            compare_trivy(trivy, trivy_cache, work, comparisons)
        with unlabelled.open("ab") as output:
            output.write(b"second observation")
        run("schedule", "set", "--target", target, "--every-seconds", "300", "--refresh-inventory")
        run("run-due", "--trusted-local-providers")
        refreshed = run("inventory", "--target", target)
        assert refreshed["subject"]["version"] == "sha256:" + hashlib.sha256(unlabelled.read_bytes()).hexdigest()
        assert all(item["purl"] is None for item in refreshed["components"]), refreshed
        print("Verified Maven and Go binary identities, unidentified file fingerprint and scheduled refresh."
              + (" Verified ELF package notes." if elf_cases else ""))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--syft", required=True, type=Path)
    parser.add_argument("--syft-sha256", required=True)
    parser.add_argument("--trivy", type=Path)
    parser.add_argument("--trivy-sha256")
    parser.add_argument("--trivy-cache", type=Path, help="Prepared Trivy Java index for the Maven comparisons")
    args = parser.parse_args()
    if bool(args.trivy) != bool(args.trivy_sha256):
        parser.error("--trivy and --trivy-sha256 must be supplied together")
    if args.trivy_cache and not args.trivy:
        parser.error("--trivy-cache requires --trivy")
    qualify(args.ase.resolve(), args.syft.resolve(), args.syft_sha256,
            args.trivy.resolve() if args.trivy else None, args.trivy_sha256,
            args.trivy_cache.resolve() if args.trivy_cache else None)
