"""Observe a trusted, staged Node or PHP application against its exact installed registry artifact."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
from urllib.parse import quote
from zipfile import ZipFile

from artifact_integrity import digest, equal_streams, write_evidence
from runtime_npm import observed_path as v8_path
from runtime_npm_php import new_output, verify_file_set
from runtime_php import observed_path as php_path


MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 100_000


def member_name(value):
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(x in (".", "..") for x in value.split("/")) or "\\" in value:
        raise ValueError("expected a relative archive member")
    return path


def verified_member(installed, name, source):
    actual = (installed / name).resolve(strict=True)
    if not actual.is_relative_to(installed) or not actual.is_file():
        raise ValueError("installed package member is outside the selected installation")
    with actual.open("rb") as deployed:
        if not equal_streams(source, deployed):
            raise ValueError(f"installed {name} differs from archive")


def verify_npm(archive, installed, member):
    names = set()
    expanded = 0
    with tarfile.open(archive, "r:gz") as package:
        for count, entry in enumerate(package, 1):
            expanded += entry.size
            if count > MAX_MEMBERS or expanded > MAX_ARCHIVE_BYTES:
                raise ValueError("npm archive exceeds capture limits")
            if entry.isdir():
                continue
            if not entry.isfile() or not entry.name.startswith("package/"):
                raise ValueError("unsupported npm archive layout")
            name = member_name(entry.name.removeprefix("package/"))
            if name in names:
                raise ValueError("duplicate npm package member")
            names.add(name)
            with package.extractfile(entry) as source:
                verified_member(installed, name, source)
    verify_file_set(installed, names)
    if member not in names or PurePosixPath("package.json") not in names:
        raise ValueError("npm archive lacks the selected package identity or function file")
    metadata = json.loads((installed / "package.json").read_bytes())
    name = metadata["name"]
    if not re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", name):
        raise ValueError("unsupported npm package name")
    return "pkg:npm/" + quote(name, safe="/") + "@" + quote(metadata["version"], safe=".-")


def verify_composer(archive, installed, member, installed_json, index_path, index_digest):
    index_bytes = index_path.read_bytes()
    if hashlib.sha256(index_bytes).hexdigest() != index_digest:
        raise ValueError("Packagist release index differs from its independent pin")
    index = json.loads(index_bytes)
    if index.get("schema") != "ase.packagist-release-index.v1":
        raise ValueError("unsupported Packagist release index")
    archive_digest = digest(archive)
    names = set()
    with ZipFile(archive) as package:
        if len(package.infolist()) > MAX_MEMBERS or sum(item.file_size for item in package.infolist()) > MAX_ARCHIVE_BYTES:
            raise ValueError("Composer archive exceeds capture limits")
        archive_revision = package.comment.decode("ascii")
        roots = {entry.filename.split("/")[0] for entry in package.infolist() if not entry.is_dir()}
        if len(roots) != 1:
            raise ValueError("expected Composer distribution with one root")
        prefix = roots.pop() + "/"
        for entry in package.infolist():
            if entry.is_dir():
                continue
            if stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG):
                raise ValueError("unsupported Composer archive file type")
            name = member_name(entry.filename.removeprefix(prefix))
            if name in names:
                raise ValueError("duplicate Composer package member")
            names.add(name)
            with package.open(entry) as source:
                verified_member(installed, name, source)
    verify_file_set(installed, names)
    if member not in names or PurePosixPath("composer.json") not in names:
        raise ValueError("Composer distribution lacks the selected function file or metadata")
    metadata = json.loads((installed / "composer.json").read_bytes())
    records = [item for item in json.loads(installed_json.read_bytes())["packages"]
               if item["name"] == metadata["name"]
               and (installed_json.parent / item["install-path"]).resolve() == installed]
    if len(records) != 1:
        raise ValueError("missing or ambiguous Composer installation identity")
    package = records[0]
    version = package["version"].removeprefix("v")
    releases = [r for r in index["releases"] if r["name"] == package["name"] and r["version"] == version]
    if len(releases) != 1:
        raise ValueError("release absent or ambiguous in pinned Packagist index")
    release = releases[0]
    dist = package.get("dist", {})
    if (index.get("source") != "https://repo.packagist.org/p2/" + package["name"] + ".json"
            or not re.fullmatch("[0-9a-f]{64}", index.get("source_sha256", ""))
            or (metadata.get("version") and metadata["version"].removeprefix("v") != version)
            or release["archive_sha256"] != archive_digest or not re.fullmatch("[0-9a-f]{40}", archive_revision)
            or release["dist_reference"] != archive_revision or dist.get("reference") != archive_revision
            or dist.get("type") != "zip" or dist.get("url") != release["dist_url"]):
        raise ValueError("Composer release, archive and installed distribution identity disagree")
    return "pkg:composer/" + package["name"] + "@" + quote(version, safe=".-")


def coordinate(value):
    name, line, column = value.rsplit(":", 2)
    if not name or not line.isdigit() or not column.isdigit() or min(int(line), int(column)) < 1:
        raise ValueError("expected function:line:column with one-based positions")
    return name, int(line) - 1, int(column) - 1


def observe(args):
    app, archive, installed = [p.resolve(strict=True) for p in (args.application, args.library, args.installed)]
    member = member_name(args.member)
    output = new_output(args.output)
    if max(app.stat().st_size, archive.stat().st_size) > MAX_ARCHIVE_BYTES:
        raise ValueError("input exceeds the signed artifact size limit")
    original = digest(app), digest(archive)

    def verify():
        if args.provider == "npm":
            return verify_npm(archive, installed, member)
        return verify_composer(archive, installed, member, args.installed_json.resolve(strict=True),
                               args.release_index.resolve(strict=True), args.release_index_sha256)

    purl = verify()
    index_scope = ""
    if args.provider == "composer":
        index_scope = "; Packagist release index sha256=" + args.release_index_sha256
        (output / "release-index.json").write_bytes(args.release_index.read_bytes())
    supported = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"} if args.provider == "npm" else {".php"}
    if app.suffix.lower() not in supported or member.suffix.lower() not in supported:
        runtime = "node" if args.provider == "npm" else "phpdbg"
        command = [runtime, "--version" if args.provider == "npm" else "-V"]
        version = subprocess.check_output(command, stderr=subprocess.STDOUT).decode().splitlines()[0]
        reason = "entrypoint or target is outside the collector's supported source script formats"
        (output / "report.raw").write_text(json.dumps({"status": "unsupported", "reason": reason,
                                                       "entrypoint": app.name, "member": str(member)}))
        provider = "node-v8-cpu-profiler" if args.provider == "npm" else "phpdbg"
        symbol = f"{member}#{args.function}" if args.provider == "npm" else args.method
        return write_evidence(output, app, archive, provider=provider, version=version, invocation=command,
                              purl=purl, entrypoint=app.name, symbol=symbol, path=[], scope=reason + index_scope,
                              status="unsupported")
    if args.provider == "npm":
        entry = coordinate(args.entry_function)
        target = coordinate(args.function)
        argv = ["node", "--cpu-prof", "--cpu-prof-interval=100", f"--cpu-prof-dir={output}",
                "--cpu-prof-name=report.raw", str(app)]
        env = {**os.environ, "NODE_OPTIONS": ""}
        subprocess.run(argv, cwd=app.parent, env=env, check=True, stdout=subprocess.DEVNULL, timeout=120)
        versions = json.loads(subprocess.check_output(["node", "-p", "JSON.stringify(process.versions)"], env=env))
        version = f"Node {versions['node']} / V8 {versions['v8']}"
        frames = v8_path(json.loads((output / "report.raw").read_bytes()), (app.as_uri(), *entry),
                         ((installed / member).as_uri(), *target))
        entrypoint = f"{app.name}:{entry[1]+1}:{entry[2]+1}#{entry[0]}"
        symbol = f"{member}:{target[1]+1}:{target[2]+1}#{target[0]}"
        path = [entrypoint, *[f"{u}:{l+1}:{c+1}#{n}" for u, n, l, c in frames[1:-1]], symbol] if frames else []
        provider, scope = "node-v8-cpu-profiler", "sampled synchronous stack in one trusted Node main-thread invocation"
    else:
        symbol = args.method
        if not re.fullmatch(r"(?:[A-Za-z_]\w*\\)*[A-Za-z_]\w*::[A-Za-z_]\w*", symbol):
            raise ValueError("expected a qualified PHP class method")
        commands = f"break {symbol}\nrun\nback\nbreak del 0\ncontinue\nquit\n".encode()
        (output / "debugger.commands").write_bytes(commands)
        argv = ["phpdbg", "-nqbI", str(app)]
        result = subprocess.run(argv, cwd=app.parent, input=commands, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                check=True, timeout=120)
        (output / "report.raw").write_bytes(result.stdout)
        version = subprocess.check_output(["phpdbg", "-V"], stderr=subprocess.STDOUT).decode().splitlines()[0]
        entrypoint = app.name + "#{main}"
        path = php_path(result.stdout.decode(), app, installed / member, symbol)
        provider, scope = "phpdbg", "method breakpoint and synchronous backtrace in one trusted Composer application invocation"
    if verify() != purl:
        raise ValueError("deployment changed during observation")
    return write_evidence(output, app, archive, provider=provider, version=version, invocation=argv,
                          purl=purl, entrypoint=entrypoint, symbol=symbol, path=path, scope=scope + index_scope,
                          expected_digests=original)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="provider", required=True)
    node = commands.add_parser("npm")
    node.add_argument("--entry-function", required=True, help="application function name:line:column (one-based V8 origin)")
    node.add_argument("--function", required=True, help="target function name:line:column (one-based V8 origin)")
    php = commands.add_parser("composer")
    php.add_argument("--method", required=True)
    php.add_argument("--installed-json", required=True, type=Path)
    php.add_argument("--release-index", required=True, type=Path,
                     help="reviewed Packagist version, dist revision and original archive digest index")
    php.add_argument("--release-index-sha256", required=True, help="independent expected digest for the release index")
    for tool in (node, php):
        tool.add_argument("application", type=Path, help="trusted deployed application script")
        tool.add_argument("library", type=Path, help="original registry tarball or Composer distribution ZIP")
        tool.add_argument("installed", type=Path, help="actual installed package directory")
        tool.add_argument("member", help="target's source file relative to the installed package")
        tool.add_argument("output", type=Path)
    observe(parser.parse_args())
