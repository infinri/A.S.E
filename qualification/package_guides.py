"""Check the operator guides produced by all native packaging layouts."""
import hashlib
import posixpath
from pathlib import Path
import subprocess
import tarfile
import tempfile
from unittest.mock import patch
from urllib.parse import unquote, urlsplit
import zipfile

from package import MARKDOWN_DESTINATION, SOURCE, prepare


def check(archive, root, revision):
    if archive.suffix == ".zip":
        reader = zipfile.ZipFile(archive)
        names, read = reader.namelist, reader.read
    else:
        reader = tarfile.open(archive)
        names, read = reader.getnames, lambda name: reader.extractfile(name).read()
    with reader:
        members = set(names())
        source_links = 0
        for name in sorted(members):
            if not name.endswith(".md"):
                continue
            original_links = {m[2] for m in MARKDOWN_DESTINATION.finditer(
                (root / name).read_text(encoding="utf-8")
            )}
            for match in MARKDOWN_DESTINATION.finditer(read(name).decode("utf-8")):
                url = urlsplit(match[2])
                if not url.path:
                    continue
                if match[2].startswith(f"{SOURCE}/") and match[2] not in original_links:
                    kind, commit, source = url.path.split("/", 5)[3:]
                    assert kind in ("tree", "blob") and commit == revision, (name, match[2])
                    assert (root / unquote(source)).exists(), (name, match[2])
                    source_links += 1
                elif not url.scheme and not url.netloc:
                    path = posixpath.normpath(posixpath.join(posixpath.dirname(name), unquote(url.path)))
                    assert path in members, (name, match[2])
        assert source_links > 0, "Expected repository references in the engineering guides"
    sidecar = archive.with_suffix(archive.suffix + ".sha256")
    assert sidecar.read_text().split() == [hashlib.sha256(archive.read_bytes()).hexdigest(), archive.name]


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        for system in ("Linux", "Darwin", "Windows"):
            binary = directory / ("ase.exe" if system == "Windows" else "ase")
            binary.write_bytes(b"packaging fixture")
            with patch("package.platform.system", return_value=system):
                archive, _ = prepare(binary, directory / system, root, revision=revision)
            check(archive, root, revision)
            print(f"{system}: bundled Markdown destinations and archive checksum verified")
