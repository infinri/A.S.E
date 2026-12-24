"""Qualify the native release executable and pinned providers in a fresh profile."""
import argparse
import hashlib
import json
import os
import platform
import plistlib
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import time
import uuid


from package import prepare


def windows_catalog_diagnostics(root):
    candidates = list((root / "ase-providers").glob("grype*.exe"))
    if len(candidates) != 1:
        return
    markers = ("unable to check", "unable to download", "unable to update",
               "hydrate", "activate", "getaddrinfow", "socket", "x509", "tls",
               "certificate", "access is denied", "sharing violation", "used by another process",
               "file not found", "path specified", "timeout", "disk space", "unsupported",
               "checksum", "appdata", "sqlite", "response code", "http status")
    for use_system_root in (False, True):
        with tempfile.TemporaryDirectory(dir=root) as temp:
            env = dict.fromkeys(("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR",
                                 "XDG_CONFIG_HOME", "LOCALAPPDATA", "APPDATA"), temp)
            env.update(PATH="", GRYPE_DB_CACHE_DIR=str(Path(temp) / "cache"),
                       GRYPE_CHECK_FOR_APP_UPDATE="false")
            if use_system_root:
                env.update(SystemRoot=os.environ["SystemRoot"], WINDIR=os.environ["SystemRoot"])
            result = subprocess.run([candidates[0], "db", "list", "-o", "json"], cwd=temp, env=env,
                                    capture_output=True, timeout=600)
            message = result.stderr.decode(errors="replace").lower()
            tags = [marker for marker in markers if marker in message]
            print(f"Windows catalog probe system_root={use_system_root} "
                  f"exit={result.returncode} diagnostics={tags}", flush=True)


def wait_for_agent(service):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        info = subprocess.check_output(["launchctl", "print", service], text=True)
        if any(line.strip() == "state = running" for line in info.splitlines()):
            return
        time.sleep(0.5)
    raise RuntimeError(f"{service} did not start")


def qualify_noble(root, profile, syft):
    import tomllib

    with profile.open("rb") as file:
        providers = tomllib.load(file)["providers"]
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/local_oci.py"
    grype = profile.parent / providers["grype"]["executable"]
    cache = profile.parent / providers["grype"]["db_cache"]
    env = {key: value for key, value in os.environ.items() if not key.startswith("ASE_TEST_")}
    env.update(ASE_TEST_SYFT_EXE=str(syft), ASE_TEST_GRYPE_EXE=str(grype),
               ASE_TEST_SYFT_SHA256=providers["syft"]["sha256"],
               ASE_TEST_GRYPE_SHA256=providers["grype"]["sha256"],
               ASE_TEST_GRYPE_CACHE=str(cache), ASE_TEST_GRYPE_DISTRO="ubuntu-24.04")
    for label, version in (("affected", "3.0.13-0ubuntu3.3"), ("exact", "3.0.13-0ubuntu3.4"),
                           ("later", "3.0.13-0ubuntu3.12")):
        subprocess.run([sys.executable, fixture, root / label, "--distro", "ubuntu-24.04",
                        "--openssl-version", version], check=True)
    env["ASE_TEST_OCI_ARCHIVE"] = str(root / "affected/fixture.oci.tar")
    for label, version in (("exact", "3.0.13-0ubuntu3.4"), ("later", "3.0.13-0ubuntu3.12")):
        print(f"Qualify Noble SQLite deployed remediation and rollback: {label}", flush=True)
        env.update(ASE_TEST_GRYPE_FIXED_OCI_ARCHIVE=str(root / label / "fixture.oci.tar"),
                   ASE_TEST_GRYPE_FIXED_OPENSSL_VERSION=version)
        subprocess.run(["cargo", "+1.100.1", "test", "--locked", "--test", "cli",
                        "grype_matches_affected", "--", "--ignored", "--test-threads=1"],
                       check=True, env=env, timeout=900)


def qualify(binary, root, offline, verify_service, noble=False):
    profile = root / "monitor.toml"
    env = dict(os.environ, ASE_CONFIG=str(profile))

    def run(*args, success=True):
        result = subprocess.run([binary, *args], cwd=root, env=env, capture_output=True,
                                text=True, timeout=900)
        if (result.returncode == 0) != success:
            detail = result.stdout if args[0] == "start" else ""
            raise RuntimeError(f"{args[0]} returned {result.returncode}: {result.stderr} {detail}")
        return json.loads(result.stdout) if result.stdout.strip() else None

    setup = ["init", "--setup", profile, "--enable-local-worker", *offline]
    try:
        run(*setup)
    except RuntimeError:
        if platform.system() == "Windows" and offline == ["--allow-download"]:
            windows_catalog_diagnostics(root)
        raise
    original = profile.read_bytes()
    run(*setup, success=False)
    assert profile.read_bytes() == original
    for provider in ("syft", "grype"):
        run("provider", "verify", provider)
    subprocess.run([sys.executable, Path(__file__).with_name("ci.py"), binary, "--config", profile],
                   check=True, timeout=900)
    syft, = (root / "ase-providers").glob("syft-*")
    digest = hashlib.sha256(syft.read_bytes()).hexdigest()
    subprocess.run([sys.executable, Path(__file__).with_name("binary_inventory.py"),
                    binary, "--syft", syft, "--syft-sha256", digest], check=True, timeout=600)
    if platform.system() == "Linux":
        subprocess.run([sys.executable, Path(__file__).with_name("private_registry.py"),
                        binary, "--syft", syft], check=True)
    if noble:
        qualify_noble(root, profile, syft)
    if platform.system() == "Windows":
        cache = root / "ase-grype-cache"
        if cache.is_dir():
            executable, = (root / "ase-providers").glob("grype*.exe")
            for label, path in (("drive", str(cache)), ("verbatim", "\\\\?\\" + str(cache))):
                probe_env = {"SystemRoot": os.environ["SystemRoot"], "WINDIR": os.environ["SystemRoot"],
                             "APPDATA": str(root), "LOCALAPPDATA": str(root), "USERPROFILE": str(root),
                             "TEMP": str(root), "TMP": str(root), "PATH": "",
                             "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                             "GRYPE_DB_CACHE_DIR": path}
                probe = subprocess.run([executable, "db", "status", "-o", "json"], cwd=root,
                                       env=probe_env, capture_output=True, timeout=120)
                print(f"Windows catalog status {label}: exit={probe.returncode}", flush=True)
                if label == "drive" and probe.returncode:
                    raise RuntimeError("Grype rejected the initialized cache via its drive path")
    project = root / "project"
    project.mkdir()
    (project / "package-lock.json").write_text(json.dumps({
        "name": "native-check", "lockfileVersion": 3, "packages": {
            "": {"name": "native-check", "dependencies": {"lodash": "4.17.20"}},
            "node_modules/lodash": {"version": "4.17.20"}
        }
    }))
    run("add", project, "--monitor-local")
    result = run("start", "--once")
    attempt, = result["attempts"]
    assert attempt["status"] == "succeeded" and attempt["grype_evaluation_id"]
    inventory = run("inventory", "--target", "1")
    assert any(c["name"] == "lodash" for c in inventory["components"])
    assert not run("start", "--once")["attempts"]
    if platform.system() == "Darwin":
        launch_agent = binary.parent / "org.infinri.ase.monitor.plist"
        with launch_agent.open("rb") as file:
            definition = plistlib.load(file)
        assert definition["ProgramArguments"] == ["ASE_EXECUTABLE", "--config", "ASE_PROFILE", "start"]
        if verify_service:
            definition["Label"] = "org.infinri.ase.qualification." + uuid.uuid4().hex
        definition["ProgramArguments"] = [str(binary), "--config", str(profile), "start"]
        with launch_agent.open("wb") as file:
            plistlib.dump(definition, file)
        subprocess.run(["plutil", "-lint", launch_agent], check=True)
        if verify_service:
            domain = f"gui/{os.getuid()}"
            service = domain + "/" + definition["Label"]
            subprocess.run(["launchctl", "bootstrap", domain, launch_agent], check=True)
            try:
                wait_for_agent(service)
                subprocess.run(["launchctl", "kickstart", "-k", service], check=True)
                wait_for_agent(service)
            finally:
                subprocess.run(["launchctl", "bootout", service], check=True)
    elif platform.system() == "Windows":
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                        binary.parent / "register-worker.ps1", "-Executable", binary,
                        "-Profile", profile, "-DefinitionOnly"], check=True)
        if verify_service:
            subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                            Path(__file__).with_name("windows_worker.ps1"), "-Executable", binary,
                            "-Profile", profile], check=True)
    print("Verified fresh initialization, profile protection, native providers, inventory, "
          "scheduled assessment and idle restart.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--offline-fixture", type=Path)
    parser.add_argument("--verify-service", action="store_true")
    parser.add_argument("--qualify-noble", action="store_true")
    parser.add_argument("--candidate-dir", type=Path)
    args = parser.parse_args()
    fixture = args.offline_fixture.resolve() if args.offline_fixture else None
    offline = (["--syft-archive", fixture / "syft.tgz", "--grype-archive", fixture / "grype.tgz",
                "--grype-cache", fixture / "cache"] if fixture else ["--allow-download"])
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        if args.candidate_dir:
            candidate = json.loads((args.candidate_dir / "release.json").read_bytes())
            archive = args.candidate_dir / candidate["archive"]
            assert hashlib.sha256(archive.read_bytes()).hexdigest() == candidate["sha256"][archive.name]
        else:
            archive, _ = prepare(args.binary.resolve(), root / "package")
        digest = archive.with_suffix(archive.suffix + ".sha256").read_text().split()[0]
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest
        shutil.unpack_archive(archive, root / "install")
        install = root / "install"
        for guide in ("docs/getting-started.md", "docs/README.md", "docs/security-operations.md",
                      "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "CHANGELOG.md", "docs/release-notes-v2.md",
                      "docs/assets/ase-v2-banner.webp", "docs/assets/ase-v2-dashboard.webp",
                      "docs/assets/ase-v2-inventory.webp"):
            assert (install / guide).is_file(), guide
        for family in ("cinzel", "sourcesans3", "jetbrainsmono"):
            assert (install / "dashboard/fonts" / f"{family}-OFL.txt").is_file(), family
        if args.candidate_dir:
            binary_version = subprocess.check_output([install / args.binary.name, "--version"], text=True).strip()
            assert binary_version == "ase " + candidate["version"], binary_version
            sbom = args.candidate_dir / "build.cdx.json"
            assert hashlib.sha256(sbom.read_bytes()).hexdigest() == candidate["sha256"][sbom.name]
            application, = [c for c in json.loads(sbom.read_bytes())["components"] if c["type"] == "application"]
            assert (application["name"], application["version"]) == ("ase", candidate["version"])
            notice_dirs = {path.name for path in (install / "third-party").iterdir() if path.is_dir()}
            libraries = [c for c in json.loads(sbom.read_bytes())["components"] if c["type"] == "library"]
            missing = {c["purl"] for c in libraries if f'{c["name"]}-{c["version"]}' not in notice_dirs}
            assert missing == set(candidate["components_without_notice_files"]), missing
            assert notice_dirs <= {f'{c["name"]}-{c["version"]}' for c in libraries}
            print(f"Verified manifest, checksum, SBOM and dependency notice inventory ({len(missing)} missing).", flush=True)
        assert (root / "install" / "bin" / "ase-cve-binary-tool.py").is_file()
        collectors = root / "install" / "qualification"
        assert (collectors / "runtime_native_collect.py").is_file()
        assert (collectors / "runtime_php_release_index.json").is_file()
        qualify(root / "install" / args.binary.name, root, offline, args.verify_service, args.qualify_noble)
