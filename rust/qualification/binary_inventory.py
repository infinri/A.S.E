"""Qualify ordinary file discovery with a verified Syft and harmless binary fixtures."""

import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
from zipfile import ZipFile


def qualify(binary, syft, digest):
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
        nested = BytesIO()
        with ZipFile(nested, "w") as jar:
            jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Version: 1.2.3\n\n")
            jar.writestr("META-INF/maven/org.example/binary-evidence/pom.properties",
                         "groupId=org.example\nartifactId=binary-evidence\nversion=1.2.3\n")
            jar.writestr("META-INF/maven/org.example/binary-evidence/pom.xml",
                         "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>"
                         "<artifactId>binary-evidence</artifactId><version>1.2.3</version></project>")
        archive = work / "packaged.jar"
        with ZipFile(archive, "w") as jar:
            jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n\n")
            jar.writestr("BOOT-INF/lib/binary-evidence-1.2.3.jar", nested.getvalue())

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
        for artifact, expected, cataloger in [
            *elf_cases,
            (archive, "pkg:maven/org.example/binary-evidence@1.2.3", "java-archive-cataloger"),
            (syft, f"pkg:golang/github.com/anchore/syft@v{version}", "go-module-binary-cataloger"),
        ]:
            identities, _ = inspect(artifact)
            evidence = identities[expected]["syft_evidence"]
            assert {"name": "syft:package:foundBy", "value": cataloger} in evidence, evidence
            assert any(item["name"].startswith("syft:location:") and artifact.name in item["value"]
                       for item in evidence), evidence
            assert "identification_evidence" not in identities[expected], identities[expected]
            if artifact == archive:
                assert any("BOOT-INF/lib/binary-evidence-1.2.3.jar" in item["value"]
                           for item in evidence), evidence

        identities, target = inspect(unlabelled)
        assert not identities, identities
        assert run("coverage", "--target", target)["osv_eligibility"]["status"] == "no_eligible_components"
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
    args = parser.parse_args()
    qualify(args.ase.resolve(), args.syft.resolve(), args.syft_sha256)
