"""Build the selected Go module from its exact proxy ZIP and replay its native stack."""

import json
import os
import shutil

from runtime_native_support import archive, options, profile, run


MODULE = "example.org/asefixture"
VERSION = "v1.0.0"


def main():
    args = options(strip=True)
    out = args.out
    proxy = out / "proxy" / MODULE / "@v"
    proxy.mkdir(parents=True)
    gomod = f"module {MODULE}\n\ngo 1.20\n"
    source = "package asefixture\n//go:noinline\nfunc Called(i int) int { return i + 1 }\n"
    archive(out / "library.bin", {f"{MODULE}@{VERSION}/go.mod": gomod,
                                  f"{MODULE}@{VERSION}/fixture.go": source})
    shutil.copyfile(out / "library.bin", proxy / (VERSION + ".zip"))
    (proxy / (VERSION + ".mod")).write_text(gomod)
    (proxy / (VERSION + ".info")).write_text(json.dumps({"Version": VERSION, "Time": "2025-01-01T00:00:00Z"}))
    (out / "go.mod").write_text(f"module example.org/aseapp\n\ngo 1.20\nrequire {MODULE} {VERSION}\n")
    (out / "main.go").write_text(f'''package main
import ("os"; fixture "{MODULE}")
//go:noinline
func bridge(i int) int {{ return fixture.Called(i) }}
func main() {{ if len(os.Args) == 1 && bridge(41) != 42 {{ os.Exit(1) }} }}
''')
    env = dict(os.environ, GOENV="off", GOFLAGS="", GOEXPERIMENT="", GOWORK="off", GOTOOLCHAIN="local",
               GOMODCACHE=str(out / "modules"), GOPROXY=(out / "proxy").as_uri(), GOSUMDB="off",
               GOPRIVATE="", GONOPROXY="", CGO_ENABLED="0")
    go = os.environ.get("GO", "go")
    run([go, "mod", "download", MODULE], out, env)
    run([go, "build", "-trimpath", "-buildvcs=false", "-o", "application.bin", "."], out, env)
    metadata = run([go, "version", "-m", "application.bin"], out, env)
    (out / "build-info.txt").write_bytes(metadata)
    if f"\tdep\t{MODULE}\t{VERSION}\th1:".encode() not in metadata:
        raise RuntimeError("missing exact version and module checksum in the built executable")
    profile(out, args.unrelated, f"pkg:golang/{MODULE}@{VERSION}", "main.main", MODULE + ".Called", args.stripped)


if __name__ == "__main__":
    main()
