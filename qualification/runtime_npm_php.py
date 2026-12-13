"""Package reproducible controlled runtime inputs and retain their exact provider evidence."""

import hashlib
import json
from pathlib import Path
from zipfile import ZipFile, ZipInfo


def artifact(destination, files, workspace):
    with ZipFile(destination, "x") as archive:
        for name, content in sorted(files.items()):
            archive.writestr(ZipInfo(name), content)
    with ZipFile(destination) as archive:
        archive.extractall(workspace)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def finish(output, provider, version, invocation, scope, purl, entrypoint, symbol, path,
           application=None, library=None, status=None):
    result = {
        "provider": provider,
        "provider_version": version,
        "invocation": invocation,
        "scope": scope,
        "purl": purl,
        "entrypoint": entrypoint,
        "symbol": symbol,
        "path": path,
        "status": status or ("observed" if path else "unknown"),
        "application_sha256": digest(application or output / "application.zip"),
        "library_sha256": digest(library or output / "library.zip"),
        "report_sha256": digest(output / "report.raw"),
    }
    (output / "analysis.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def new_output(path):
    output = Path(path).resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError(f"fixture output directory must be empty: {output}")
    return output


def verify_file_set(installed, expected):
    actual = set()
    for path in installed.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("package contains a link or special file")
        if path.is_file():
            actual.add(path.relative_to(installed))
    if actual != expected:
        raise ValueError("installed regular-file set differs from original archive")
