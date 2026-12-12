# Go, Cargo and NuGet function evidence

Run these collectors on a trusted, isolated development host with operator-controlled inputs. Callgrind executes the staged native application. Mono executes the staged managed application and emits runtime and loader events to standard output. Its qualified scope covers controlled programs that do not emit or impersonate Mono trace records. Each invocation exports `application.bin`, `library.bin`, `report.raw` and `analysis.json` into a new directory. Use separate directories for calling and unrelated invocations.

## Go and Cargo

Install Valgrind with Callgrind, GNU binutils, Python 3.12 or later, and the original build toolchain. The tested provider is Callgrind 3.22.0 on Linux x86-64. Set `GO`, `CARGO` or `VALGRIND` to select nonstandard tool locations. Use symbols from the retained development build.

```sh
python3 rust/qualification/runtime_native_collect.py go "$WORK/go" \
  --application "$APP" --archive "$MODULE_ZIP" --project "$GO_SOURCE" --proxy "$LOCAL_PROXY" \
  --package github.com/tidwall/gjson --version v1.6.5 --entrypoint main.main \
  --symbol github.com/tidwall/gjson.Get

python3 rust/qualification/runtime_native_collect.py cargo "$WORK/cargo" \
  --application "$APP" --archive "$SHLEX_CRATE" --project "$CARGO_PROJECT" --bin ase-shlex \
  --package shlex --version 1.2.0 --entrypoint ase_shlex::main --symbol shlex::quote
```

The Go collector requires the application module source, `go.mod`, `go.sum` and a local Go module proxy containing the selected and transitive dependencies. It checks the submitted ZIP against the embedded module checksum and the proxy copy. It rebuilds the pure-Go module's root main package with a fresh build cache, module cache and isolated environment using `-mod=readonly -trimpath -buildvcs=false`. A byte-for-byte match with the submitted executable is required. Applications requiring CGO, replacement modules, external symlinks, build overlays or other build settings are outside this scope.

The Cargo collector requires the original compilation environment and a locked project with dependencies available offline. It compares the resolved library source tree to the submitted crate archive, rejects ambiguous crate identities, rebuilds into a new target directory and compares the executable bytes. Each Cargo compiler artifact must be newly built inside that directory. Pass `--release` for the release profile. For the shlex comparison the build used `RUSTFLAGS="-C symbol-mangling-version=v0 -C debuginfo=2"`.

Callgrind must attribute executed instructions to the target function in the staged executable with the selected entrypoint in the same caller context. The provider retains up to eight caller frames. An unrelated invocation, omitted frame or missing mapped symbol yields unknown. Stripped ELF binaries yield unsupported. Use repeated `--arg VALUE` options for application arguments.

The standard Callgrind formatter can inspect the same raw report independently. With these settings its rows contain executed function context and inclusive instruction counts.

```sh
callgrind_annotate --auto=no --inclusive=yes --threshold=100 "$WORK/go/report.raw"
callgrind_annotate --auto=no --inclusive=yes --threshold=100 "$WORK/cargo/report.raw"
```

For the harmless published release comparisons, run `runtime_go_gjson.py` with the prepared Go proxy, pinned official GO-2021-0054 JSON and `--version v1.6.5` or `--version v1.6.6`. Use `--unrelated` for a run that omits the call. The independent formatter showed `main.main → main.bridge → github.com/tidwall/gjson.Get` for the affected calling case. For Cargo, `runtime_shlex_release.py ARCHIVES OUTPUT` uses the published shlex 1.2.0 and 1.3.0 crate files. The independent formatter showed `ase_shlex::main → shlex::quote` on the 1.2.0 calling case. These observations used ordinary inputs. Release applicability comes from the separate attribution statement. [Go vulnerability report](https://pkg.go.dev/vuln/GO-2021-0054)

## NuGet

Install Mono with its C# compiler and .NET Framework assemblies, plus `unzip`. The tested runtime is Mono 6.8.0.105 and the qualified asset layout is a single runtime DLL beneath `lib/net45/`. Supply the original package, installed DLL and managed application. The exact version and selected package URL spelling are retained. Package ID matching uses NuGet's case-insensitive identity.

```sh
python3 rust/qualification/runtime_nuget.py collect "$WORK/nuget" \
  --application "$APP" --package "$NUPKG" --member lib/net45/Newtonsoft.Json.dll \
  --dll "$INSTALLED_DLL" --purl pkg:nuget/Newtonsoft.Json@12.0.3 \
  --entrypoint 'Application:Main (string[])' \
  --symbol 'Newtonsoft.Json.JsonConvert:DeserializeObject (string)' \
  --symbol-id 'Newtonsoft.Json, Version=12.0.0.0::Newtonsoft.Json.JsonConvert:DeserializeObject (string)'
```

The collector checks the nuspec identity and the installed assembly against the package member. It creates a separate runtime directory, stages read-only copies of the application and package DLL, invokes Mono and verifies the loader's paths. Reflection-only metadata resolves the entry and target types to their respective assemblies. A positive requires a contiguous thread-local method path from the selected entrypoint. Missing observations yield unknown. Other asset layouts yield unsupported, with the package listing retained. CLR tracing uses the full provider output and may include workload data.

`runtime_newtonsoft_release.py` compares the selected net45 assemblies in the two original NuGet archives against a separate Mono method-filtered run. It checks assembly identity, module version ID and method token before comparing the observed path. [Newtonsoft.Json advisory](https://github.com/advisories/GHSA-5crp-9r3c-p9vr)

## Verify the deployment binding

The runtime provider supplies the observed function path. A.S.E. verifies the observer and advisory signatures, selected inventory, application/package/report digests and target-scoped replay. The standalone collector's JSON is input to the signed workflow. For a disposable development profile, replay the CLI, risk and API checks with the prepared files:

```sh
python3 rust/qualification/function_reachability.py "$ASE" \
  "$WORK/go/application.bin" "$WORK/go/library.bin" "$WORK/go/report.raw" "$WORK/go/analysis.json" \
  --advisory GO-2021-0054 --advisory-reference https://pkg.go.dev/vuln/GO-2021-0054 \
  --release-role affected --expect reachable
```

Run `python3 rust/qualification/runtime_native_regression.py` with all three toolchains installed to check acceptance of clean inputs, rejection of altered Go and Cargo sources, independent Mono staging and rejection of an incorrect installed assembly. The fixture signing keys used in development replays confer no production authority.
