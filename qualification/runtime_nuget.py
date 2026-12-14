"""Compile a harmless NuGet release, load its managed assembly, and trace its actual calls."""

import argparse
import os
from pathlib import Path
import re
import shutil
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from artifact_integrity import digest, equal_streams, write_evidence
from runtime_native_support import archive, options, run


PACKAGE = "ase.fixture"
PURL = "pkg:nuget/ase.fixture@1.0.0"
ENTRY = "Application:Main (string[])"
TARGET = "Ase.Fixture.Library:Called (int)"
TARGET_ID = "Ase.Fixture, Version=1.0.0.0::" + TARGET


def compiler(mono):
    if exe := os.environ.get("MCS_EXE"):
        core = Path(exe).with_name("mscorlib.dll")
        return [mono, exe, "-noconfig", "-nostdlib", "-r:" + str(core)]
    return ["mcs"]


def observed(raw, entrypoint, symbol, symbol_id):
    event = re.compile(r"^\[(0x[0-9a-f]+): [\s\d.]+ (\d+)\] (ENTER|LEAVE): (.*)$")
    stacks = {}
    for line in raw.splitlines():
        match = event.match(line)
        if not match:
            continue
        thread, depth, action, description = match.groups()
        depth = int(depth)
        frames = stacks.setdefault(thread, {})
        for old in [level for level in frames if level >= depth]:
            del frames[old]
        if action == "ENTER":
            signature, separator, _ = description.partition(")(")
            if not separator:
                continue
            frames[depth] = signature + ")"
            if frames[depth] == symbol:
                for start in range(depth - 1, -1, -1):
                    if start not in frames or frames[start].startswith("(wrapper "):
                        break
                    if frames[start] == entrypoint:
                        return [frames[i] for i in range(start, depth)] + [symbol_id]
    return []


def collect(out, application, package, member, dll, purl, entrypoint, symbol, symbol_id, arguments=()):
    """Trace an explicitly selected, operator-controlled managed deployment."""
    out, application, package, dll = (Path(f).resolve() for f in (out, application, package, dll))
    out.mkdir(parents=True, exist_ok=True)
    mono = os.environ.get("MONO", "mono")
    if symbol_id.partition("::")[2] != symbol:
        raise ValueError("attributed method differs from the requested CLR signature")
    initial = digest(application), digest(package), digest(dll)
    with ZipFile(package) as content:
        manifests = [name for name in content.namelist() if name.endswith(".nuspec")]
        if len(manifests) != 1 or content.namelist().count(member) != 1:
            raise ValueError("ambiguous package manifest or assembly")
        meta = ET.fromstring(content.read(manifests[0])).find("{*}metadata")
        package_id, version = meta.findtext("{*}id"), meta.findtext("{*}version")
        selected, sep, selected_version = purl.rpartition("@")
        if not sep or selected.lower() != "pkg:nuget/" + package_id.lower() or selected_version != version:
            raise ValueError("selected package identity or installed assembly differs")
        with content.open(member) as packed, dll.open("rb") as installed:
            if not equal_streams(packed, installed):
                raise ValueError("selected package identity or installed assembly differs")
    for source, dest in ((application, out / "application.bin"), (package, out / "library.bin")):
        if source != dest:
            shutil.copy2(source, dest)
    if not member.startswith("lib/net45/") or member.count("/") != 2:
        invocation = ["unzip", "-Z1", str(package)]
        (out / "report.raw").write_bytes(run(invocation, out))
        version = run([mono, "--version"], out).decode().splitlines()[0]
        write_evidence(out, out / "application.bin", out / "library.bin", provider="mono-trace",
                       version=version, invocation=invocation, purl=purl, entrypoint=entrypoint,
                       symbol=symbol_id, path=[], status="unsupported",
                       scope=f"Selected member {member} is outside the collector's net45 runtime assembly scope.")
        return []
    stage = out / "managed-runtime"
    stage.mkdir(mode=0o700)
    staged_app = stage / application.name
    staged_dll = stage / dll.name
    if staged_app == staged_dll or Path(member).name != dll.name:
        raise ValueError("ambiguous or renamed managed assembly")
    shutil.copyfile(out / "application.bin", staged_app)
    with ZipFile(out / "library.bin") as content:
        with content.open(member) as source, staged_dll.open("wb") as destination:
            shutil.copyfileobj(source, destination)
    staged_app.chmod(0o444)
    staged_dll.chmod(0o444)
    command = [mono, "--optimize=-inline", "--trace=all", str(staged_app), *arguments]
    raw = run(command, stage, dict(os.environ, MONO_LOG_LEVEL="debug", MONO_LOG_MASK="asm",
                                   MONO_ENV_OPTIONS=""))
    (out / "report.raw").write_bytes(raw)
    report = raw.decode("utf-8", errors="strict")
    images = re.findall(r"^Mono: Assembly Loader loaded assembly from location: '([^'\n]+)'\.$", report, re.M)
    if str(staged_app) not in images:
        raise RuntimeError("Mono did not load the selected application")
    path = observed(report, entrypoint, symbol, symbol_id)
    if path:
        if str(staged_dll) not in images or any(Path(x).name == dll.name and x != str(staged_dll) for x in images):
            raise RuntimeError("selected assembly is absent or ambiguous in the loader record")
        verify_type_owners(out, mono, images, staged_dll, symbol.split(":", 1)[0], symbol_id, staged_app, entrypoint.split(":", 1)[0])
    if (initial != (digest(staged_app), digest(out / "library.bin"), digest(staged_dll))
            or initial[0] != digest(out / "application.bin")):
        raise RuntimeError("deployment artifacts changed during collection")
    version = run([mono, "--version"], out).decode().splitlines()[0]
    write_evidence(out, out / "application.bin", out / "library.bin", provider="mono-trace",
                   version=version, invocation=command, purl=purl, entrypoint=entrypoint, symbol=symbol_id,
                   path=path, scope="Observed method signature and contiguous thread-local Mono ENTER events for this "
                   "exact managed application and installed package assembly. Missing paths remain unknown.")
    return path


def verify_type_owners(out, mono, images, dll, target_type, symbol_id, application, entry_type):
    probe = out / "AssemblyIdentity.cs"
    probe.write_text('''using System;
using System.IO;
using System.Reflection;
class AssemblyIdentity {
    static int Main(string[] args) {
        foreach (string file in File.ReadAllLines(args[1])) {
            Assembly asm = Assembly.ReflectionOnlyLoadFrom(file);
            Type type = asm.GetType(args[0], false);
            if (type != null && type.Assembly == asm)
                Console.WriteLine(asm.Location + "\\t" + asm.GetName().Name + ", Version=" + asm.GetName().Version);
        }
        return 0;
    }
}
''')
    run([*compiler(mono), "-out:AssemblyIdentity.exe", str(probe)], out)
    image_list = out / "loaded-assemblies.txt"
    image_list.write_text("\n".join(sorted(set(images))))
    for typename, expected, authority in ((target_type, dll, symbol_id.partition("::")[0]),
                                          (entry_type, application, None)):
        result = run([mono, str(out / "AssemblyIdentity.exe"), typename, str(image_list)], out).decode().splitlines()
        if len(result) != 1:
            raise ValueError("method type has no unique defining assembly in the trace")
        location, name = result[0].split("\t")
        if Path(location).resolve() != expected or (authority is not None and authority != name):
            raise ValueError("CLR type origin differs from the declared method assembly")


def main():
    args = options()
    out = args.out
    mono = os.environ.get("MONO", "mono")
    compile_cs = compiler(mono)
    build = out / "build"
    build.mkdir()
    (build / "Library.cs").write_text('''using System.Reflection;
[assembly: AssemblyVersion("1.0.0.0")]
namespace Ase.Fixture {
    public static class Library { public static int Called(int value) { return value + 1; } }
}
''')
    run([*compile_cs, "-target:library", "-out:Ase.Fixture.dll", "Library.cs"], build)
    nuspec = (f'<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>'
              f'<id>{PACKAGE}</id><version>1.0.0</version><authors>ASE</authors>'
              '<description>Controlled function evidence fixture</description></metadata></package>')
    archive(out / "library.bin", {"ase.fixture.nuspec": nuspec,
            "_rels/.rels": '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                           '<Relationship Id="manifest" Type="http://schemas.microsoft.com/packaging/2010/07/manifest" '
                           'Target="/ase.fixture.nuspec"/></Relationships>',
            "[Content_Types].xml": '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                                   '<Default Extension="nuspec" ContentType="application/octet-stream"/>'
                                   '<Default Extension="dll" ContentType="application/octet-stream"/></Types>',
            "lib/net45/Ase.Fixture.dll": (build / "Ase.Fixture.dll").read_bytes()})
    dll = out / "Ase.Fixture.dll"
    with ZipFile(out / "library.bin") as package:
        dll.write_bytes(package.read("lib/net45/Ase.Fixture.dll"))
    (out / "Application.cs").write_text('''class Application {
    static int Bridge(int value) { return Ase.Fixture.Library.Called(value); }
    static int Main(string[] args) { return args.Length == 0 ? Bridge(41) - 42 : 0; }
}
''')
    run([*compile_cs, "-r:" + str(dll), "-out:application.bin", "Application.cs"], out)
    path = collect(out, out / "application.bin", out / "library.bin", "lib/net45/Ase.Fixture.dll",
                   dll, PURL, ENTRY, TARGET, TARGET_ID, ["unrelated"] if args.unrelated else [])
    if bool(path) == args.unrelated:
        raise RuntimeError("direct provider stack disagrees with the fixture expectation")


def collect_command(argv):
    parser = argparse.ArgumentParser(description=collect.__doc__)
    parser.add_argument("out", type=Path)
    for item in ("application", "package", "member", "dll", "purl", "entrypoint", "symbol", "symbol-id"):
        parser.add_argument("--" + item, required=True)
    parser.add_argument("--arg", action="append", default=[])
    args = parser.parse_args(argv)
    if args.out.exists() and any(args.out.iterdir()):
        parser.error("use an empty output directory for evidence export")
    collect(args.out, args.application, args.package, args.member, args.dll, args.purl,
            args.entrypoint, args.symbol, args.symbol_id, args.arg)


if __name__ == "__main__":
    import sys

    if sys.argv[1:2] == ["collect"]:
        collect_command(sys.argv[2:])
    else:
        main()
