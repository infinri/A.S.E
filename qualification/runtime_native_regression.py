"""Replay clean-build and immutable-input boundaries on harmless native fixtures."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

import runtime_nuget as clr


SCRIPTS = Path(__file__).resolve().parent


def cli(script, *args, rejection=None):
    result = subprocess.run([sys.executable, SCRIPTS / script, *args], capture_output=True, timeout=180)
    if rejection:
        if result.returncode == 0 or rejection not in result.stderr.decode():
            raise AssertionError((result.returncode, result.stderr[-1024:]))
    elif result.returncode:
        raise AssertionError(result.stderr[-1024:])


def test_go(root):
    original = root / "go"
    cli("runtime_go.py", original)
    project = root / "project"
    project.mkdir()
    for filename in ("go.mod", "go.sum", "main.go"):
        shutil.copyfile(original / filename, project / filename)
    args = ["--application", original / "application.bin", "--archive", original / "library.bin",
            "--package", "example.org/asefixture", "--version", "v1.0.0", "--entrypoint", "main.main",
            "--symbol", "example.org/asefixture.Called", "--project", project, "--proxy", original / "proxy"]
    cli("runtime_native_collect.py", "go", root / "verified-go", *args)
    assert json.loads((root / "verified-go/analysis.json").read_bytes())["status"] == "observed"
    main = project / "main.go"
    main.write_text(main.read_text().replace("bridge(41) != 42", "bridge(41) < 0"))
    cli("runtime_native_collect.py", "go", root / "other-go", *args, rejection="differs from the isolated rebuild")
    assert not (root / "other-go/analysis.json").exists()


def test_cargo(root):
    original = root / "cargo"
    cli("runtime_cargo.py", original)
    args = ["--application", original / "application.bin", "--archive", original / "library.bin",
            "--package", "ase-fixture", "--version", "1.0.0", "--entrypoint", "ase_app::main",
            "--symbol", "ase_fixture::called", "--bin", "ase-app", "--project", original / "app"]
    settings = dict(CARGO_HOME=str(original / "cargo-home"), RUSTFLAGS="-C symbol-mangling-version=v0 -C debuginfo=2")
    with patch.dict(os.environ, settings):
        cli("runtime_native_collect.py", "cargo", root / "verified-cargo", *args)
        assert json.loads((root / "verified-cargo/analysis.json").read_bytes())["status"] == "observed"
        source = original / "installed/ase-fixture-1.0.0/src/lib.rs"
        source.write_text(source.read_text() + "\n")
        cli("runtime_native_collect.py", "cargo", root / "changed-cargo", *args,
            rejection="dependency source differs from the supplied archive")
        assert not (root / "changed-cargo/analysis.json").exists()


def test_nuget(root):
    original = root / "nuget"
    cli("runtime_nuget.py", original)
    app = original / "application.bin"
    real_run = clr.run
    out = root / "verified-clr"

    def move_source(command, cwd, env=None):
        if "--trace=all" in command:
            assert Path(command[-1]) == out / "managed-runtime/application.bin"
            app.write_bytes(b"source was replaced after immutable staging")
        return real_run(command, cwd, env)

    package = original / "library.bin"
    dll = original / "Ase.Fixture.dll"
    args = [app, package, "lib/net45/Ase.Fixture.dll", dll, "pkg:nuget/Ase.Fixture@1.0.0",
            clr.ENTRY, clr.TARGET, clr.TARGET_ID]
    with patch.object(clr, "run", move_source):
        assert clr.collect(out, *args) == [clr.ENTRY, "Application:Bridge (int)", clr.TARGET_ID]
    proof = json.loads((out / "analysis.json").read_bytes())
    assert proof["application_sha256"] == clr.digest(out / "managed-runtime/application.bin") != clr.digest(app)
    dll.write_bytes(b"wrong installed DLL")
    try:
        clr.collect(root / "wrong-clr", *args)
    except ValueError as error:
        assert "installed assembly differs" in str(error)
    else:
        raise AssertionError("replaced assembly accepted")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as workspace:
        for case in (test_go, test_cargo, test_nuget):
            case(Path(workspace))
            print(case.__name__ + " passed", flush=True)
