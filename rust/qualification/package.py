"""Prepare and checksum the current host's standalone A.S.E. V2 native archive."""
import argparse
import gzip
import hashlib
from pathlib import Path
import platform
import shutil
import tarfile
import zipfile


def prepare(binary, output, root=None, notices=()):
    root = root or Path(__file__).resolve().parents[2]
    files = [(binary, binary.name), (root / "LICENSE", "LICENSE"),
             (root / "README.md", "README.md"), (root / "Cargo.lock", "Cargo.lock")]
    guides = [root / name for name in ("CHANGELOG.md", "HANDBOOK.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md")]
    guides.extend(root / "docs" / name for name in ("README.md", "getting-started.md", "security-operations.md", "release-notes-v2.md"))
    guides.extend(root / "docs/assets" / name for name in ("ase-v2-banner.webp", "ase-v2-dashboard.webp", "ase-v2-inventory.webp"))
    guides.extend(sorted((root / "docs/rebuild").glob("*.md")))
    files.extend((p, p.relative_to(root).as_posix()) for p in guides)
    collectors = (
        "runtime_native_collect.py", "runtime_native_support.py", "runtime_nuget.py",
        "runtime_npm_php_deployment.py", "runtime_npm_php.py", "runtime_npm.py",
        "runtime_php.py", "runtime_php_release_index.json", "runtime_python.py", "runtime_ruby.rb",
    )
    for name in collectors:
        relative = Path("rust/qualification") / name
        files.append((root / relative, relative.as_posix()))
    system = platform.system().lower()
    supervisor = {"linux":"ase-monitor.service", "darwin":"org.infinri.ase.monitor.plist",
                  "windows":"register-worker.ps1"}.get(system)
    if supervisor:
        files.append((root / "rust/packaging" / supervisor, supervisor))
    exporter = root / "bin/ase-export-evidence"
    runner = root / "bin/ase-run-renovate"
    extras = [root / "SECURITY.md", exporter, runner, root / "bin/ase-cve-binary-tool.py",
              root / "rust/integrations/oauth2-proxy.yaml", root / "rust/integrations/oauth2-proxy-operator.yaml"]
    if system == "linux":
        extras.extend(sorted((root / "rust/integrations/systemd").glob("*.service")))
    files.extend((p, p.relative_to(root).as_posix()) for p in extras if p.is_file())
    files.extend(notices)
    machine = platform.machine().lower()
    name = f"ase-{system}-{machine}"
    output.mkdir(parents=True, exist_ok=True)
    if system == "windows":
        archive = output / (name + ".zip")
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as package:
            for path, member in files:
                entry = zipfile.ZipInfo(member, date_time=(1980, 1, 1, 0, 0, 0))
                entry.create_system = 3
                entry.external_attr = (0o100755 if path in (binary, exporter, runner) else 0o100644) << 16
                entry.compress_type = zipfile.ZIP_DEFLATED
                with path.open("rb") as source, package.open(entry, "w") as target:
                    shutil.copyfileobj(source, target)
    else:
        archive = output / (name + ".tar.gz")
        with archive.open("xb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
            with tarfile.open(mode="w", fileobj=compressed) as package:
                for path, member in files:
                    entry = tarfile.TarInfo(member)
                    entry.mode = 0o755 if path in (binary, exporter, runner) else 0o644
                    entry.size = path.stat().st_size
                    with path.open("rb") as source:
                        package.addfile(entry, source)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(archive.suffix + ".sha256").write_text(f"{digest}  {archive.name}\n")
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(prepare(args.binary, args.output))
