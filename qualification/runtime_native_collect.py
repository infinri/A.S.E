"""Profile an operator-selected native application with a verified Go or Cargo dependency archive."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
from zipfile import ZipFile

from runtime_native_support import collect_profile, equal_streams, run


def same_contents(first, second):
    with first.open("rb") as left, second.open("rb") as right:
        return equal_streams(left, right)


def go_archive(out, project, proxy, module, version, symbol):
    if not symbol.startswith(module + "."):
        raise ValueError("this collector supports functions in the dependency's root Go package")
    metadata = run([os.environ.get("GO", "go"), "version", "-m", "application.bin"], out)
    (out / "build-info.txt").write_bytes(metadata)
    records = [line.strip().split("\t") for line in metadata.decode().splitlines()[1:]]
    deps = [r for r in records if len(r) == 4 and r[:3] == ["dep", module, version]]
    if len(deps) != 1 or any(r[0] == "=>" for r in records):
        raise ValueError("missing unique module checksum or unsupported replaced modules")
    with ZipFile(out / "library.bin") as archive:
        names = sorted(archive.namelist())
        if not names or len(names) != len(set(names)):
            raise ValueError("empty module ZIP or duplicate member")
        module_hash = hashlib.sha256()
        for name in names:
            if any(c in name for c in "\r\n") or not name.startswith(f"{module}@{version}/"):
                raise ValueError("archive entries must belong to the selected module and version")
            with archive.open(name) as member:
                hashed = hashlib.file_digest(member, "sha256").hexdigest()
            module_hash.update(f"{hashed}  {name}\n".encode())
    if deps[0][3] != "h1:" + base64.b64encode(module_hash.digest()).decode():
        raise ValueError("linked Go module checksum differs from the supplied ZIP")

    source = out / "go-project"
    project = project.resolve()
    if project == out or project in out.parents:
        raise ValueError("output must be outside the application source tree")
    if any(path.is_symlink() for path in project.rglob("*")):
        raise ValueError("linked source trees are outside this rebuild scope")
    shutil.copytree(project, source, ignore=shutil.ignore_patterns(".git"))
    proxy = proxy.resolve()
    encoded = "".join("!" + char.lower() if char.isupper() else char for char in module)
    released_zip = proxy / encoded / "@v" / (version + ".zip")
    if not same_contents(released_zip, out / "library.bin"):
        raise ValueError("prepared local Go proxy differs from the selected ZIP")
    go = os.environ.get("GO", "go")
    env = {"PATH": os.environ["PATH"], "HOME": str(out / "go-home"), "GOENV": "off",
           "GOTOOLCHAIN": "local", "GOFLAGS": "", "GOWORK": "off", "CGO_ENABLED": "0",
           "GOMODCACHE": str(out / "go-mod-cache"), "GOCACHE": str(out / "go-build-cache"),
           "GOPROXY": proxy.as_uri(), "GOSUMDB": "off"}
    run([go, "mod", "download"], source, env)
    run([go, "mod", "verify"], source, env)
    rebuilt = out / "application.rebuilt"
    run([go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", str(rebuilt), "."], source, env)
    if not same_contents(rebuilt, out / "application.bin"):
        raise ValueError("Go executable differs from the isolated rebuild of the supplied inputs")
    run([go, "mod", "verify"], source, env)


def exact_cargo_sources(archive_path, root, name, version):
    members = set()
    with tarfile.open(archive_path) as archive:
        for obj in archive:
            path = PurePosixPath(obj.name)
            if path.is_absolute() or ".." in path.parts or path.parts[:1] != (f"{name}-{version}",):
                raise ValueError("unexpected package archive entry")
            if obj.isdir():
                continue
            rel = Path(*path.parts[1:])
            if not obj.isfile() or rel in members:
                raise ValueError("unsupported or duplicate package archive entry")
            source = root / rel
            if source.resolve() != source or not source.is_file():
                raise ValueError("Cargo dependency source is missing or has a link")
            with archive.extractfile(obj) as extracted, source.open("rb") as installed:
                if hashlib.file_digest(extracted, "sha256").digest() != hashlib.file_digest(installed, "sha256").digest():
                    raise ValueError("Cargo dependency source differs from the supplied archive")
            members.add(rel)
    files = {p.relative_to(root) for p in root.rglob("*") if not p.is_dir()}
    if files - {Path(".cargo-ok"), Path(".cargo-checksum.json")} != members:
        raise ValueError("resolved Cargo source tree differs from the supplied package")


def cargo_archive(out, project, binary_name, name, version, symbol, release):
    project = project.resolve()
    cargo = os.environ.get("CARGO", "cargo")
    target_dir = out / "rebuild"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    for override in ("CARGO_BUILD_BUILD_DIR", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(override, None)
    args = ["--offline", "--locked", "--manifest-path", str(project / "Cargo.toml")]
    metadata = run([cargo, "metadata", "--format-version", "1", *args], project, env)
    (out / "cargo-metadata.json").write_bytes(metadata)
    packages = json.loads(metadata)["packages"]
    resolved = [p for p in packages if p["name"] == name]
    if len(resolved) != 1 or resolved[0]["version"] != version:
        raise ValueError("missing exact dependency or ambiguous package versions")
    targets = [t["name"] for t in resolved[0]["targets"] if "lib" in t["kind"]]
    if len(targets) != 1 or not symbol.startswith(targets[0] + "::"):
        raise ValueError("unsupported Cargo target symbol or crate type")
    same_names = [p for p in packages for t in p["targets"] if t["name"] == targets[0] and "lib" in t["kind"]]
    if len(same_names) != 1:
        raise ValueError("ambiguous Rust library name in the resolved graph")
    source = Path(resolved[0]["manifest_path"]).resolve().parent
    exact_cargo_sources(out / "library.bin", source, name, version)
    command = [cargo, "build", *args, "--message-format=json", "--bin", binary_name]
    if release:
        command.append("--release")
    build = run(command, project, env)
    (out / "cargo-build.jsonl").write_bytes(build)
    records = [json.loads(line) for line in build.splitlines()]
    for artifact in (obj for obj in records if obj["reason"] == "compiler-artifact"):
        if artifact.get("fresh") is not False or any(
                not Path(path).resolve().is_relative_to(target_dir) for path in artifact["filenames"]):
            raise ValueError("Cargo reused artifacts or built outside the clean target directory")
    built = [Path(obj["executable"]) for obj in records if obj.get("executable")
             and obj["target"]["name"] == binary_name and obj["target"]["kind"] == ["bin"]]
    dependencies = [r for r in records if r.get("reason") == "compiler-artifact"
                    and r["package_id"] == resolved[0]["id"] and r["target"]["name"] == targets[0]]
    if not dependencies or len(built) != 1 or not same_contents(built[0], out / "application.bin"):
        raise ValueError("exact Cargo dependency and byte-identical rebuilt executable required")
    exact_cargo_sources(out / "library.bin", source, name, version)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ecosystem", choices=["go", "cargo"])
    parser.add_argument("out", type=Path)
    parser.add_argument("--application", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--entrypoint", required=True)
    parser.add_argument("--symbol", required=True)
    parser.add_argument("--arg", action="append", default=[], help="argument for the controlled application")
    parser.add_argument("--project", type=Path, help="Go source tree with go.mod/go.sum, or locked Cargo source tree")
    parser.add_argument("--proxy", type=Path, help="prepared offline Go module proxy for clean rebuild")
    parser.add_argument("--bin", help="Cargo binary target")
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    if args.ecosystem == "go" and not (args.project and args.proxy):
        parser.error("Go requires --project and --proxy for an isolated rebuild")
    if args.ecosystem == "cargo" and not (args.project and args.bin):
        parser.error("Cargo requires --project and --bin for build verification")

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        parser.error("use an empty output directory")
    shutil.copy2(args.application, out / "application.bin")
    shutil.copy2(args.archive, out / "library.bin")
    if args.ecosystem == "go":
        go_archive(out, args.project, args.proxy, args.package, args.version, args.symbol)
        ecosystem = "golang"
    else:
        cargo_archive(out, args.project, args.bin, args.package, args.version, args.symbol, args.release)
        ecosystem = "cargo"
    collect_profile(out, f"pkg:{ecosystem}/{args.package}@{args.version}", args.entrypoint, args.symbol, args.arg)


if __name__ == "__main__":
    main()
