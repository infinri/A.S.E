"""Prepare and checksum the current host's standalone A.S.E. V2 native archive."""
import argparse
import gzip
import io
import posixpath
import re
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
from urllib.parse import quote, unquote, urlsplit
import zipfile

from artifact_integrity import digest


MARKDOWN_DESTINATION = re.compile(r"(\]\()([^\s)]+)(\))")
SOURCE = "https://github.com/infinri/A.S.E"


def native_archive_name(system):
    suffix = ".zip" if system == "windows" else ".tar.gz"
    return f"ase-{system}-{platform.machine().lower()}{suffix}"


def packaged_guide(path, member, members, root, revision):
    def rewrite(match):
        target = urlsplit(match[2])
        if not target.path or target.scheme or target.netloc:
            return match[0]
        relative = posixpath.normpath(posixpath.join(posixpath.dirname(member), unquote(target.path)))
        if relative in members:
            return match[0]
        source = root / relative
        if relative.startswith(("../", "/")) or not source.exists():
            raise ValueError(f"{member}: unresolved Markdown destination {match[2]}")
        kind = "tree" if source.is_dir() else "blob"
        fragment = "#" + target.fragment if target.fragment else ""
        return f"{match[1]}{SOURCE}/{kind}/{revision}/{quote(relative)}{fragment}{match[3]}"

    return MARKDOWN_DESTINATION.sub(rewrite, path.read_text(encoding="utf-8")).encode("utf-8")


def member_contents(path, member, guides):
    if member in guides:
        return io.BytesIO(guides[member]), len(guides[member])
    return path.open("rb"), path.stat().st_size


def prepare(binary, output, root=None, notices=(), *, revision=None):
    root = root or Path(__file__).resolve().parents[1]
    files = [(binary, binary.name), (root / "LICENSE", "LICENSE"),
             (root / "README.md", "README.md"), (root / "Cargo.lock", "Cargo.lock")]
    guides = [root / name for name in ("CHANGELOG.md", "HANDBOOK.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md")]
    guides.extend(root / "docs" / name for name in ("README.md", "getting-started.md", "operator-manual.md", "security-operations.md", "release-notes-v2.md"))
    guides.extend(root / "docs/assets" / name for name in ("ase-v2-banner.webp", "ase-v2-dashboard.webp", "ase-v2-inventory.webp"))
    guides.extend(sorted((root / "docs/rebuild").glob("*.md")))
    files.extend((p, p.relative_to(root).as_posix()) for p in guides)
    files.extend((p, p.relative_to(root).as_posix())
                 for p in sorted((root / "dashboard/fonts").glob("*-OFL.txt")))
    collectors = (
        "artifact_integrity.py", "runtime_native_collect.py", "runtime_native_support.py", "runtime_nuget.py",
        "runtime_npm_php_deployment.py", "runtime_npm_php.py", "runtime_npm.py",
        "runtime_php.py", "runtime_php_release_index.json", "runtime_python.py", "runtime_ruby.rb",
    )
    for name in collectors:
        relative = Path("qualification") / name
        files.append((root / relative, relative.as_posix()))
    system = platform.system().lower()
    supervisor = {"linux":"ase-monitor.service", "darwin":"org.infinri.ase.monitor.plist",
                  "windows":"register-worker.ps1"}.get(system)
    if supervisor:
        files.append((root / "packaging" / supervisor, supervisor))
    launchers = [root / "bin" / name for name in ("ase-export-evidence", "ase-run-renovate", "ase-sync-tickets")]
    executable_paths = {binary, *launchers}
    extras = [root / "SECURITY.md", *launchers, root / "bin/ase-cve-binary-tool.py",
              root / "integrations/oauth2-proxy.yaml", root / "integrations/oauth2-proxy-operator.yaml"]
    if system == "linux":
        extras.extend(sorted((root / "integrations/systemd").glob("*.service")))
    files.extend((p, p.relative_to(root).as_posix()) for p in extras)
    files.extend(notices)
    revision = revision or subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a full source commit")
    members = {member for _, member in files}
    markdown = {
        member: packaged_guide(path, member, members, root, revision)
        for path, member in files if member.endswith(".md") and not member.startswith("third-party/")
    }
    archive = output / native_archive_name(system)
    output.mkdir(parents=True, exist_ok=True)
    if system == "windows":
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as package:
            for path, member in files:
                entry = zipfile.ZipInfo(member, date_time=(1980, 1, 1, 0, 0, 0))
                entry.create_system = 3
                entry.external_attr = (0o100755 if path in executable_paths else 0o100644) << 16
                entry.compress_type = zipfile.ZIP_DEFLATED
                source, _ = member_contents(path, member, markdown)
                with source, package.open(entry, "w") as target:
                    shutil.copyfileobj(source, target)
    else:
        with archive.open("xb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
            with tarfile.open(mode="w", fileobj=compressed) as package:
                for path, member in files:
                    entry = tarfile.TarInfo(member)
                    entry.mode = 0o755 if path in executable_paths else 0o644
                    source, entry.size = member_contents(path, member, markdown)
                    with source:
                        package.addfile(entry, source)
    checksum = digest(archive)
    archive.with_suffix(archive.suffix + ".sha256").write_text(f"{checksum}  {archive.name}\n")
    return archive, checksum


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    archive, _ = prepare(args.binary, args.output)
    print(archive)
