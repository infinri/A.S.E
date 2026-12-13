"""Build a native candidate and verify its detached owner signature before installation."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile

from package import prepare


STATEMENT = "release.json"
TOOLCHAIN = "+1.100.1"


def digest(path):
    with path.open("rb") as stream:
        value = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
        return value.hexdigest()


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def clean_revision():
    if output("git", "status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("Build from a clean checkout, with the output outside the checkout")
    return output("git", "rev-parse", "HEAD")


def package_notices(package):
    folder = Path(package["manifest_path"]).parent
    ident = package["name"] + "-" + package["version"]
    supplied = Path(__file__).resolve().parents[1] / "packaging" / "notices" / ident
    notices = []
    for base in (folder, supplied):
        for path in sorted(base.rglob("*")):
            relative = path.relative_to(base)
            if path.is_symlink() or not path.is_file():
                continue
            if (path.name.upper().startswith(("LICENSE", "LICENCE", "NOTICE", "COPYING", "COPYRIGHT", "UNLICENSE"))
                    or relative.as_posix() == package["license_file"]
                    or any(part.lower() in ("licenses", "licences") for part in relative.parts[:-1])):
                notices.append((path, f"third-party/{ident}/{relative.as_posix()}"))
    return notices


def build(destination):
    root = Path(output("git", "rev-parse", "--show-toplevel")).resolve()
    if Path.cwd().resolve() != root:
        raise ValueError("Run from the checkout root")
    revision = clean_revision()
    compiler = output("rustc", TOOLCHAIN, "-vV")
    host = re.search(r"^host: (\S+)$", compiler, re.MULTILINE)[1]
    cargo = ["cargo", TOOLCHAIN]
    target_dir = Path("target") / "ase-release-builds" / revision
    build_args = ["build", "--bin", "ase", "--locked", "--release", "--target-dir",
                  target_dir.as_posix(), "--message-format=json-render-diagnostics"]
    records = [json.loads(line) for line in output(*cargo, *build_args).splitlines()]
    binary, = [Path(r["executable"]) for r in records if r["reason"] == "compiler-artifact"
               and r["target"]["name"] == "ase" and r["executable"]]
    metadata = json.loads(output(*cargo, "metadata", "--locked", "--format-version", "1",
                                 "--filter-platform", host))
    native_name = "ase.exe" if platform.system() == "Windows" else "ase"
    if binary != root / target_dir / "release" / native_name:
        raise ValueError("Release candidates require a native Cargo build with no target override")
    compiled = {r["package_id"] for r in records if r["reason"] == "compiler-artifact"}
    packages = [p for p in metadata["packages"] if p["id"] in compiled]
    if len(packages) != len(compiled):
        raise ValueError("Cargo metadata missing from the build inventory")
    application, = [p for p in packages if p["id"] == metadata["resolve"]["root"]]
    components = []
    notices = []
    missing_notices = []
    for package in sorted(packages, key=lambda item: (item["name"], item["version"])):
        name, version = package["name"], package["version"]
        component = {"type": "application" if package == application else "library",
                     "name": name, "version": version, "purl": f"pkg:cargo/{name}@{version}"}
        if package["license"]:
            component["licenses"] = [{"expression": re.sub(r"\s*/\s*", " OR ", package["license"])}]
        components.append(component)
        if package != application:
            material = package_notices(package)
            notices.extend(material)
            if not material:
                missing_notices.append(component["purl"])
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": components}
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        staging = Path(tmp) / "release"
        archive = prepare(binary, staging, root, notices, revision=revision)
        inventory = staging / "build.cdx.json"
        inventory.write_bytes((json.dumps(sbom, indent=2) + "\n").encode())
        if clean_revision() != revision:
            raise ValueError("Checkout changed while building the candidate")
        statement = {"format": 1, "product": "ase", "version": application["version"],
                     "git_commit": revision, "target": host, "rustc": compiler,
                     "cargo": output(*cargo, "--version"), "command": [*cargo, *build_args],
                     "cargo_lock_sha256": digest(root / "Cargo.lock"), "archive": archive.name,
                     "components_without_notice_files": missing_notices,
                     "sha256": {archive.name: digest(archive), inventory.name: digest(inventory)}}
        (staging / STATEMENT).write_bytes((json.dumps(statement, indent=2) + "\n").encode())
        staging.rename(destination)
    print(destination / STATEMENT)


def verify(directory, public_key, revision):
    manifest = directory / STATEMENT
    subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public_key,
                    "-in", manifest, "-sigfile", directory / (STATEMENT + ".sig")], check=True)
    statement = json.loads(manifest.read_bytes())
    system = platform.system().lower()
    archive = f"ase-{system}-{platform.machine().lower()}" + (".zip" if system == "windows" else ".tar.gz")
    if (not re.fullmatch("[0-9a-f]{40}", revision) or statement["git_commit"] != revision
            or statement["product"] != "ase" or statement["format"] != 1
            or statement["archive"] != archive or set(statement["sha256"]) != {archive, "build.cdx.json"}):
        raise ValueError("Signed manifest does not match the requested native release")
    for name, expected in statement["sha256"].items():
        if digest(directory / name) != expected:
            raise ValueError(f"Checksum mismatch for {name}")
    print(f"Verified {archive} at {revision}")
    return directory / archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="cmd", required=True)
    make = commands.add_parser("build")
    make.add_argument("destination", type=Path)
    check = commands.add_parser("verify")
    check.add_argument("directory", type=Path)
    check.add_argument("public_key", type=Path)
    check.add_argument("revision")
    args = parser.parse_args()
    if args.cmd == "build":
        build(args.destination.resolve())
    else:
        verify(args.directory, args.public_key, args.revision)
