"""Verify A.S.E. binary signature evidence with real pinned local providers on Linux."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from binary_inventory import write_maven_archive


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def qualify(options):
    ase, syft, launcher = (path.resolve() for path in (options.ase, options.syft, options.launcher))
    assert sha256(syft) == options.syft_sha256.lower()
    assert sha256(launcher) == options.launcher_sha256.lower()
    environment = dict(os.environ, ASE_API_TOKEN=secrets.token_urlsafe(40))
    environment.pop("ASE_CONFIG", None)
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        profile = work / "ase.toml"

        def configure(launcher_sha256):
            profile.write_text(
                "[providers.syft]\n"
                f"executable = {json.dumps(str(syft), ensure_ascii=False)}\n"
                f"sha256 = {json.dumps(options.syft_sha256)}\n"
                "[providers.cve_binary_tool]\n"
                f"executable = {json.dumps(str(launcher), ensure_ascii=False)}\n"
                f"sha256 = {json.dumps(launcher_sha256)}\n",
                encoding="utf-8",
            )

        def ase_command(*args):
            return [ase, "--config", profile, *args]

        def run(*args, require_success=True):
            result = subprocess.run(ase_command(*args), cwd=work, env=environment,
                                    capture_output=True, text=True, timeout=165)
            if require_success:
                assert result.returncode == 0, (args, result.stderr, result.stdout)
            return json.loads(result.stdout)

        def compile(name, source, *flags):
            path = work / name
            code = work / "fixture.c"
            code.write_text(source, encoding="ascii")
            subprocess.run(["cc", "-o", path, code, *flags], check=True, timeout=30)
            subprocess.run(["strip", "--strip-all", path], check=True, timeout=15)
            return path

        configure(options.launcher_sha256)
        plain = "int main(void) { return 0; }\n"
        link = "#include <openssl/crypto.h>\nint main(void) { return OpenSSL_version(OPENSSL_VERSION) == 0; }\n"
        private_archive = work / "third-party" / "libcrypto.a"
        private_archive.parent.mkdir()
        shutil.copyfile(options.openssl_static, private_archive)
        extra_flags = shlex.split(subprocess.check_output(["pkg-config", "--static", "--libs", "libcrypto"],
                                                        text=True, timeout=15))
        static = compile("statically-linked", link, private_archive, *(flag for flag in extra_flags if flag != "-lcrypto"))
        dynamic = compile("dynamically-linked", link, options.openssl_shared.resolve())
        needed = lambda path: subprocess.check_output(["readelf", "-d", path], text=True, timeout=15)
        assert "libcrypto.so" not in needed(static)
        assert "libcrypto.so" in needed(dynamic)
        shared = private_archive.with_name("vendored-libcrypto.so")
        shutil.copyfile(options.openssl_shared, shared)
        subprocess.run(["strip", "--strip-all", shared], check=True, timeout=15)
        unknown = compile("libcrypto.so.unknown", plain)
        unidentified = compile("unidentified", plain)
        ambiguous = compile("ambiguous", r'''
__attribute__((used)) static const char signatures[] =
    "OpenSSL 7.8.9 LabelA\0ssl\0"
    "OpenSSL 9.8.7 LabelB\0ssl\0";
''' + plain)
        plain_input = work / "unhandled.txt"
        plain_input.write_text("Unsupported provider format fixture\n", encoding="ascii")

        cases = {}
        targets = {}
        inventories = {}

        def inspect(label, artifact):
            target = str(run("add", artifact, "--source-kind", "file")["id"])
            run("discover", "--target", target, "--trusted-source")
            inventory = run("inventory", "--target", target)
            report = inventory["binary_identification"]
            assert report["provider"] == "cve-binary-tool"
            assert report["artifact_sha256"] == sha256(artifact)
            assert report["launcher_sha256"] == options.launcher_sha256.lower()
            identities = {item["purl"] for item in inventory["components"] if item["purl"]}
            assert not any("openssl" in coordinate for coordinate in identities), identities
            openssl = [entry for entry in report["candidates"] if entry["signature"]["checker"] == "openssl"]
            if report["provider_version"]:
                assert report["provider_version"] == "3.4"
                assert report["covered_checkers"] >= 300 and "sqlite" in report["unavailable_checkers"]
            cases[label] = {
                "status": report["status"], "covered_checkers": report["covered_checkers"],
                "unavailable_checkers": report["unavailable_checkers"], "openssl_candidates": openssl,
                "syft_purls": sorted(identities), "artifact_sha256": report["artifact_sha256"],
            }
            targets[label] = target
            inventories[label] = inventory
            return cases[label]

        for label, artifact in (("stripped_static_vendor_archive", static), ("stripped_vendored_shared", shared)):
            case = inspect(label, artifact)
            assert case["status"] == "candidates_reported" and len(case["openssl_candidates"]) == 1, case
            candidate, = case["openssl_candidates"]
            assert candidate["signature"]["version"] == options.openssl_version, candidate
            assert candidate["signature"]["basis"] == "embedded_signature", candidate
            assert candidate["confidence"] == "signature_candidate", candidate

        consumer = inspect("stripped_dynamic_consumer", dynamic)
        assert consumer["status"] == "no_signatures_reported" and not consumer["openssl_candidates"]
        case = inspect("filename_only_unknown_version", unknown)
        candidate, = case["openssl_candidates"]
        assert candidate["signature"]["version"] is None and candidate["signature"]["basis"] == "filename_hint"
        case = inspect("ambiguous_embedded_versions", ambiguous)
        assert {candidate["signature"]["version"] for candidate in case["openssl_candidates"]} == {"7.8.9", "9.8.7"}
        assert all(candidate["confidence"] == "ambiguous_signature" for candidate in case["openssl_candidates"])
        assert inspect("stripped_unidentified", unidentified)["status"] == "no_signatures_reported"
        assert inspect("unsupported_input", plain_input)["status"] == "unsupported_format"
        for target in targets.values():
            assert run("coverage", "--target", target)["osv_eligibility"]["status"] == "no_eligible_components"

        class_file = work / "Fixture.java"
        class_file.write_text("package org.example; public class Fixture { public static int value() { return 3; } }")
        subprocess.run([options.javac.resolve(), "--release", "8", "-d", work, class_file], check=True, timeout=30)
        class_bytes = (work / "org/example/Fixture.class").read_bytes()
        assert class_bytes.startswith(b"\xca\xfe\xba\xbe")
        boot_archive = work / "packaged.jar"
        write_maven_archive(boot_archive, ["1.2.3", "2.0.0"], class_bytes)
        case = inspect("compiled_nested_maven", boot_archive)
        assert case["status"] == "unsupported_format" and not case["openssl_candidates"]
        for version in ("1.2.3", "2.0.0"):
            purl = f"pkg:maven/org.example/binary-evidence@{version}"
            assert purl in case["syft_purls"]
            component, = (component for component in inventories["compiled_nested_maven"]["components"]
                          if component["purl"] == purl)
            assert any("BOOT-INF/lib/binary-evidence-" + version + ".jar" in property["value"]
                       for property in component["syft_evidence"])

        target = targets["stripped_unidentified"]
        shutil.copyfile(ambiguous, unidentified)
        run("schedule", "set", "--target", target, "--every-seconds", "300", "--refresh-inventory")
        run("run-due", "--trusted-local-providers")
        refreshed = run("inventory", "--target", target)
        refreshed_evidence = refreshed["binary_identification"]
        assert refreshed_evidence["artifact_sha256"] == sha256(ambiguous)
        assert refreshed_evidence["status"] == "candidates_reported"
        assert refreshed_evidence["candidates"] == inventories["ambiguous_embedded_versions"]["binary_identification"]["candidates"]

        assert run("doctor", require_success=False)["local_providers"]["cve-binary-tool"]["scope"] == "launcher_digest"
        configure("0" * 64)
        assert run("doctor", require_success=False)["local_providers"]["cve-binary-tool"]["status"] == "failed"
        run("discover", "--target", targets["stripped_vendored_shared"], "--trusted-source")
        failed = run("inventory", "--target", targets["stripped_vendored_shared"])["binary_identification"]
        assert failed["status"] == "provider_unavailable" and not failed["candidates"]
        configure(options.launcher_sha256)

        with subprocess.Popen(ase_command("serve", "--port", "0"), cwd=work, env=environment,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) as server:
            try:
                url = server.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
                assert url.startswith("http://127.0.0.1:")
                browser = build_opener(ProxyHandler({}))
                path = url + f"/api/targets/{target}/inventory"
                try:
                    browser.open(path, timeout=10)
                except HTTPError as error:
                    assert error.code == 401
                else:
                    raise AssertionError("inventory API accepted an unauthenticated request")
                req = Request(path, headers={"Authorization": "Bearer " + environment["ASE_API_TOKEN"]})
                with browser.open(req, timeout=10) as response:
                    assert json.load(response)["inventory"]["binary_identification"] == refreshed_evidence
                with browser.open(url + "/app.js", timeout=10) as response:
                    assert b"Binary signature evidence" in response.read()
            finally:
                server.terminate()
                server.wait(timeout=15)
        print(json.dumps(cases, indent=2, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--syft", type=Path, required=True)
    parser.add_argument("--syft-sha256", required=True)
    parser.add_argument("--launcher", type=Path, required=True)
    parser.add_argument("--launcher-sha256", required=True)
    parser.add_argument("--openssl-shared", type=Path, required=True)
    parser.add_argument("--openssl-static", type=Path, required=True)
    parser.add_argument("--openssl-version", required=True)
    parser.add_argument("--javac", type=Path, required=True)
    qualify(parser.parse_args())
