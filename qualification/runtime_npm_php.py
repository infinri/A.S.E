"""Package reproducible controlled runtime inputs and retain their exact provider evidence."""

from pathlib import Path
from zipfile import ZipFile, ZipInfo


def artifact(destination, files, workspace):
    with ZipFile(destination, "x") as archive:
        for name, content in sorted(files.items()):
            archive.writestr(ZipInfo(name), content)
    with ZipFile(destination) as archive:
        archive.extractall(workspace)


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
