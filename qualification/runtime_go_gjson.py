"""Replay benign calls using the affected and patched Go proxy releases for GO-2021-0054."""

import argparse
import json
import os
from pathlib import Path
import shutil

from runtime_native_support import digest, profile, run


MODULE = "github.com/tidwall/gjson"
RELEASES = {
    "v1.6.5": ("bc5719c570cccb6a2e3ad01037bef32322d4200b39de0e202119e121549cb79f",
               "h1:P/K9r+1pt9AK54uap7HcoIp6T3a7AoMg3v18tUis+Cg="),
    "v1.6.6": ("d01eb9fbb703ae613eda39f92d304483f432d26256674841685611a70fc52454",
               "h1:Gh0D/kZV+L9rcuE2hE8Hn2dTYe2L6j6SKwcPlKpXAcs="),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--proxy", type=Path, required=True, help="prepared Go module proxy, including match and pretty")
    parser.add_argument("--advisory", type=Path, required=True, help="GO-2021-0054.json from vuln.go.dev")
    parser.add_argument("--version", choices=RELEASES, required=True)
    parser.add_argument("--unrelated", action="store_true")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        parser.error("use an empty output directory")
    proxy = args.proxy.resolve()
    record = json.loads(args.advisory.read_bytes())
    if digest(args.advisory) != "16be198d65651020343bd739eb3dac4205f284ae2c4d59fcdc3cdca9180c14a9":
        raise ValueError("reviewed Go vulnerability database entry changed")
    affected, = record["affected"]
    imported, = affected["ecosystem_specific"]["imports"]
    if (record["id"] != "GO-2021-0054" or imported["path"] != MODULE or "Get" not in imported["symbols"]
            or affected["ranges"] != [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.6.6"}]}]):
        raise ValueError("published method attribution or fixed release differs")
    shutil.copyfile(args.advisory, out / "advisory.json")
    shutil.copyfile(proxy / MODULE / "@v" / (args.version + ".zip"), out / "library.bin")
    archive_digest, module_sum = RELEASES[args.version]
    if digest(out / "library.bin") != archive_digest:
        raise ValueError("unexpected module ZIP bytes")
    (out / "go.mod").write_text(f"module example.org/aseapp\n\ngo 1.20\nrequire {MODULE} {args.version}\n")
    (out / "main.go").write_text('''package main
import ("os"; "github.com/tidwall/gjson")
//go:noinline
func bridge() int64 { return gjson.Get(`{"answer":42}`, "answer").Int() }
func main() { if len(os.Args) == 1 && bridge() != 42 { os.Exit(1) } }
''')
    go = os.environ.get("GO", "go")
    env = dict(os.environ, GOENV="off", GOFLAGS="", GOEXPERIMENT="", GOWORK="off", GOTOOLCHAIN="local",
               GOMODCACHE=str(out / "modules"), GOPROXY=proxy.as_uri(), GOSUMDB="off",
               GOPRIVATE="", GONOPROXY="", CGO_ENABLED="0")
    run([go, "mod", "tidy"], out, env)
    run([go, "build", "-trimpath", "-buildvcs=false", "-o", "application.bin", "."], out, env)
    metadata = run([go, "version", "-m", "application.bin"], out, env)
    if f"\tdep\t{MODULE}\t{args.version}\t{module_sum}\n".encode() not in metadata:
        raise RuntimeError("linked dependency checksum differs from the published module")
    (out / "build-info.txt").write_bytes(metadata)
    profile(out, args.unrelated, f"pkg:golang/{MODULE}@{args.version}", "main.main", MODULE + ".Get")


if __name__ == "__main__":
    main()
