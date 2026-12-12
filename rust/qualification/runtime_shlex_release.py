"""Compare the Cargo provider with original crates.io releases using an ordinary string."""

import argparse
from pathlib import Path
import os
import shutil
import tarfile

from runtime_native_support import digest, profile, run

CHECKSUMS = {
    "1.2.0": "a7cee0529a6d40f580e7a5e6c495c8fbfe21b7b52795ed4bb5e62cdf92bc6380",
    "1.3.0": "0fda2ff0d084019ba4d7c6f371c95d8fd75ce3524c3cb8fb653a3023f6323e64",
}


def replay(archives, root):
    for version, expected in CHECKSUMS.items():
        work = root / version
        work.mkdir(parents=True)
        crate = archives / f"shlex-{version}.crate"
        if digest(crate) != expected:
            raise ValueError("crate differs from the crates.io index checksum")
        with tarfile.open(crate) as archive:
            archive.extractall(work, filter="data")
        manifest = work / "Cargo.toml"
        manifest.write_text(
            '[package]\nname="ase-shlex"\nversion="1.0.0"\nedition="2021"\n'
            f'[dependencies]\nshlex={{path="shlex-{version}",version="={version}"}}\n'
        )
        (work / "src").mkdir()
        (work / "src/main.rs").write_text(
            '#[allow(deprecated)]\nfn main() {\n'
            '    if std::env::args().len() == 1 { assert_eq!(shlex::quote("hello"), "hello"); }\n}\n'
        )
        env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"),
                   RUSTFLAGS="-C symbol-mangling-version=v0 -C debuginfo=2")
        run(["cargo", "generate-lockfile", "--offline"], work, env)
        run(["cargo", "build", "--locked", "--offline"], work, env)
        for case in ("calling", "unrelated"):
            out = work / case
            out.mkdir()
            shutil.copy2(work / "target/debug/ase-shlex", out / "application.bin")
            shutil.copyfile(crate, out / "library.bin")
            profile(out, case == "unrelated", f"pkg:cargo/shlex@{version}", "ase_shlex::main", "shlex::quote")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    replay(args.archives.resolve(), args.output.resolve())
