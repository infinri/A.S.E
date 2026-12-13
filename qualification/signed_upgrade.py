"""Rehearse signed release verification, tamper rejection, upgrade and rollback offline."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

from release import STATEMENT, verify
from upgrade import qualify


def rehearse(previous, previous_commit, candidate, candidate_commit, root):
    key = root / "disposable"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
    public_key = root / "disposable.pub"
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public_key], check=True)
    installed = []
    for label, source, revision in (("prior", previous, previous_commit),
                                    ("candidate", candidate, candidate_commit)):
        package = root / label
        shutil.copytree(source, package)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key,
                        "-in", package / STATEMENT, "-out", package / (STATEMENT + ".sig")], check=True)
        archive = verify(package, public_key, revision)
        destination = root / (label + "-install")
        shutil.unpack_archive(archive, destination)
        installed.append(destination / ("ase.exe" if archive.suffix == ".zip" else "ase"))
        with archive.open("ab") as stream:
            stream.write(b"changed")
        try:
            verify(package, public_key, revision)
        except ValueError as error:
            if "Checksum mismatch" not in str(error):
                raise
        else:
            raise RuntimeError("Changed archive passed verification")
        with (package / STATEMENT).open("ab") as stream:
            stream.write(b" ")
        try:
            verify(package, public_key, revision)
        except subprocess.CalledProcessError:
            pass
        else:
            raise RuntimeError("Changed release manifest passed signature verification")
    qualify(*installed, root)
    print("Verified both releases and rejected modified archives and signed manifests.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("previous_commit")
    parser.add_argument("candidate", type=Path)
    parser.add_argument("candidate_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        rehearse(args.previous, args.previous_commit, args.candidate, args.candidate_commit, Path(tmp))
