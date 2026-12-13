"""Collect harmless net45 JSON parsing traces on the two pinned Newtonsoft.Json releases."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from shutil import copyfile
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from runtime_native_support import run
from runtime_nuget import collect, compiler


RELEASES = {
    "12.0.3": ("affected", "3d21caf909f9db2b5d13249d6728c2506c55e72e2123fbe2af65a056c0a0bf9d"),
    "13.0.1": ("patched", "2b6b52556e27e1b7913f33eedeb95568110c746bd64afff74357f1683878323a"),
}
ADVISORY = "GHSA-5crp-9r3c-p9vr"
ENTRY = "Application:Main (string[])"
BRIDGE = "Application:Bridge (string)"
TARGET = "Newtonsoft.Json.JsonConvert:DeserializeObject (string)"
SOURCE = """using System;
using Newtonsoft.Json;

class Application {
    static object Bridge(string json) { return JsonConvert.DeserializeObject(json); }
    static int Main(string[] args) {
        if (args.Length == 1 && args[0] == "identity") {
            var method = new Func<string, object>(JsonConvert.DeserializeObject).Method;
            Console.WriteLine("ASM=" + method.Module.Assembly.FullName);
            Console.WriteLine("DLL=" + method.Module.Assembly.Location);
            Console.WriteLine("MVID=" + method.Module.ModuleVersionId);
            Console.WriteLine("TOKEN=" + method.MetadataToken);
            return 0;
        }
        return args.Length == 0 && (long)Bridge("42") != 42L ? 1 : 0;
    }
}
"""


def replay(archives, output):
    mono = os.environ.get("MONO", "mono")
    for version, (applicability, digest) in RELEASES.items():
        original = archives / f"newtonsoft.json.{version}.nupkg"
        if hashlib.sha256(original.read_bytes()).hexdigest() != digest:
            raise ValueError(f"unexpected package bytes for {original.name}")
        with ZipFile(original) as package:
            spec = ET.fromstring(package.read("Newtonsoft.Json.nuspec"))
            if (spec.findtext("{*}metadata/{*}id"), spec.findtext("{*}metadata/{*}version")) != ("Newtonsoft.Json", version):
                raise ValueError("wrong nuspec identity")
            dll_bytes = package.read("lib/net45/Newtonsoft.Json.dll")
        release = (output / version).resolve()
        release.mkdir(parents=True, exist_ok=True)
        dll = release / "Newtonsoft.Json.dll"
        dll.write_bytes(dll_bytes)
        (release / "Application.cs").write_text(SOURCE)
        run([*compiler(mono), "-r:" + str(dll), "-out:application.bin", "Application.cs"], release)
        assembly = f"Newtonsoft.Json, Version={version.split('.')[0]}.0.0.0, Culture=neutral, PublicKeyToken=30ad4fe6b2a6aeed"
        for mode in ("call", "unrelated"):
            case = release / mode
            case.mkdir(exist_ok=True)
            copyfile(release / "application.bin", case / "application.bin")
            copyfile(original, case / "library.bin")
            copyfile(dll, case / dll.name)
            application = case / "application.bin"
            arguments = [] if mode == "call" else [mode]
            direct = run([mono, "--optimize=-inline", "--trace=M:Newtonsoft.Json.JsonConvert:DeserializeObject",
                          str(application), *arguments], case, dict(os.environ, MONO_ENV_OPTIONS=""))
            (case / "direct-mono.raw").write_bytes(direct)
            identity = run([mono, str(application), "identity"], case)
            (case / "direct-assembly.txt").write_bytes(identity)
            lines = identity.decode().splitlines()
            count = sum(f" ENTER: {TARGET}(" in line for line in direct.decode().splitlines())
            if count != int(mode == "call") or f"ASM={assembly}" not in lines or f"DLL={case / dll.name}" not in lines:
                raise ValueError("direct runtime method or assembly identity mismatch")
            mvid = next(line[5:] for line in lines if line.startswith("MVID="))
            token = int(next(line[6:] for line in lines if line.startswith("TOKEN=")))
            if not re.fullmatch(r"[0-9a-f-]{36}", mvid) or token >> 24 != 6:
                raise ValueError("invalid runtime module or MethodDef identity")
            symbol = assembly.split(", Culture=", 1)[0] + "::" + TARGET
            path = collect(case, application, case / "library.bin", "lib/net45/Newtonsoft.Json.dll", case / dll.name,
                           "pkg:nuget/Newtonsoft.Json@" + version, ENTRY, TARGET, symbol, arguments)
            if count and path != [ENTRY, BRIDGE, symbol]:
                raise ValueError("unexpected runtime call path")
            proof = json.loads((case / "analysis.json").read_bytes())
            if proof["status"] != ("observed" if count else "unknown"):
                raise ValueError("direct and integrated Mono observations differ")
            (case / "comparison.json").write_text(json.dumps({
                "advisory": ADVISORY, "reference": "https://github.com/advisories/" + ADVISORY,
                "release": applicability, "nupkg_sha256": digest, "assembly": assembly,
                "module_version_id": mvid, "method_token": token, "direct_calls": count,
                "status": proof["status"],
            }, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path, help="directory with original 12.0.3 and 13.0.1 .nupkg files")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    replay(args.archives, args.output)
