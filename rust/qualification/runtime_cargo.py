"""Build from the retained Cargo package archive and replay its native stack."""

import json
import os
from pathlib import Path
import shutil
import tarfile

from runtime_native_support import options, profile, run


def main():
    args = options(strip=True)
    out = args.out
    source = out / "source"
    (source / "src").mkdir(parents=True)
    (source / "Cargo.toml").write_text('[package]\nname="ase-fixture"\nversion="1.0.0"\nedition="2021"\n')
    (source / "src/lib.rs").write_text("#[inline(never)]\npub fn called(i: i32) -> i32 { i + 1 }\n")
    cargo = os.environ.get("CARGO", "cargo")
    env = dict(os.environ, CARGO_HOME=str(out / "cargo-home"), CARGO_TARGET_DIR=str(out / "target"),
               RUSTFLAGS="-C symbol-mangling-version=v0 -C debuginfo=2")
    run([cargo, "package", "--offline", "--allow-dirty", "--no-verify"], source, env)
    shutil.copyfile(out / "target/package/ase-fixture-1.0.0.crate", out / "library.bin")
    with tarfile.open(out / "library.bin") as package:
        package.extractall(out / "installed", filter="data")
    app = out / "app"
    (app / "src").mkdir(parents=True)
    (app / "Cargo.toml").write_text('[package]\nname="ase-app"\nversion="1.0.0"\nedition="2021"\n'
                                    '[dependencies]\nase-fixture={version="=1.0.0",path="../installed/ase-fixture-1.0.0"}\n')
    (app / "src/main.rs").write_text('''#[inline(never)]
fn bridge(i: i32) -> i32 { ase_fixture::called(i) }
fn main() { if std::env::args().len() == 1 { assert_eq!(bridge(41), 42); } }
''')
    metadata = run([cargo, "metadata", "--offline", "--format-version", "1"], app, env)
    (out / "cargo-metadata.json").write_bytes(metadata)
    packages = json.loads(metadata)["packages"]
    selected = [p for p in packages if p["name"] == "ase-fixture" and p["version"] == "1.0.0"]
    if len(selected) != 1 or Path(selected[0]["manifest_path"]) != out / "installed/ase-fixture-1.0.0/Cargo.toml":
        raise RuntimeError("Cargo selected a dependency outside the retained package")
    run([cargo, "build", "--offline", "--locked"], app, env)
    shutil.copy2(out / "target/debug/ase-app", out / "application.bin")
    profile(out, args.unrelated, "pkg:cargo/ase-fixture@1.0.0", "ase_app::main", "ase_fixture::called", args.stripped)


if __name__ == "__main__":
    main()
