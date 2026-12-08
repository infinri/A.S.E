"""Prepare and checksum the current host's standalone A.S.E. preview archive."""
import argparse
import hashlib
from pathlib import Path
import platform
import tarfile
import zipfile


def prepare(binary, output):
    root = Path(__file__).resolve().parents[2]
    files = [(binary, binary.name), (root / "LICENSE", "LICENSE"),
             (root / "README.md", "README.md")]
    files.extend((p, str(p.relative_to(root))) for p in sorted((root / "docs/rebuild").glob("*.md")))
    system = platform.system().lower()
    if system == "linux":
        files.append((root / "rust/packaging/ase-monitor.service", "ase-monitor.service"))
    machine = platform.machine().lower()
    name = f"ase-{system}-{machine}"
    output.mkdir(parents=True, exist_ok=True)
    if system == "windows":
        archive = output / (name + ".zip")
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as package:
            for path, member in files:
                package.write(path, member)
    else:
        archive = output / (name + ".tar.gz")
        with tarfile.open(archive, "x:gz") as package:
            for path, member in files:
                package.add(path, arcname=member)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(archive.suffix + ".sha256").write_text(f"{digest}  {archive.name}\n")
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(prepare(args.binary, args.output))
