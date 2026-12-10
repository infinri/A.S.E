# Go reachability evidence

Inspect the JSON stream from an existing govulncheck run using the Go advisory ID, module path and module version recorded by the provider. The command reads a local file of up to 16 MiB. It runs offline without a database.

```sh
ase reachability --report govulncheck.json --advisory GO-2021-0054 \
  --module github.com/tidwall/gjson --version v1.6.5
```

A matching source-mode, symbol-level finding whose vulnerable frame names a package and function yields `provider_reported_called`. The result describes govulncheck's static analysis of its input. Binary symbol presence, module-only or package-only findings, version mismatches and absent findings leave reachability `unknown`. Only the first frame identifies the vulnerable component. Caller frames can belong to other modules. The parser rejects malformed streams, repeated configurations and unsupported protocol versions. [Go JSON protocol and finding semantics](https://pkg.go.dev/golang.org/x/vuln@v1.9.0/internal/govulncheck)

The report includes the input SHA-256, reported scanner settings, exact selector, and counts of matching findings and called-symbol findings. Reports are operator supplied. Keep the original scan's commit and build settings with the report when assessing a specific deployment. A report alone cannot establish that a particular build was deployed or that an attack occurred.

## Replay the provider fixture

The Go project's v1.9.0 test fixture records expected source-mode JSON. Save the fixture locally, remove its first two command-test header lines and inspect the remaining bytes. The resulting SHA-256 is `4850b27fcfdd86d207d97e03fdbc5daef9e83012347bb13da0e8ff1844314e7b`. [Upstream fixture](https://github.com/golang/vuln/blob/v1.9.0/cmd/govulncheck/testdata/common/testfiles/source-call/source_call_json.ct)

```sh
tail -n +3 source_call_json.ct > govulncheck.json
ase reachability --report govulncheck.json --advisory GO-2021-0054 --module github.com/tidwall/gjson --version v1.6.5
ase reachability --report govulncheck.json --advisory GO-2020-0015 --module golang.org/x/text --version v0.3.0
cargo test --locked --bin ase reachability::
```

The first replay returned three matching findings, including one called-symbol finding. The second returned one module-level finding and unknown reachability. Selecting gjson v1.6.6 in the first query returned zero matching findings and unknown reachability.

## Coverage outside Go

OSV-Scanner also offers experimental Rust call analysis. It builds the project, including dependency build scripts, and reads DWARF information from the binary. Its documented exclusions include procedural macros, dynamically linked dependencies and dependencies linking non-Rust code. Its JSON groups can contain advisory-specific call results. Dependency presence alone supplies no call evidence. A.S.E.'s passive Git acquisition never builds the repository, and the current deployed-policy adapter accepts the Go source-symbol protocol only. A Rust deployment therefore remains unknown in that policy. [OSV-Scanner source analysis](https://google.github.io/osv-scanner/usage/scan-source) · [Provider output contract](https://google.github.io/osv-scanner/output/)

The separate [Semgrep report inspector](semgrep-reachability.md) exposes dependency-bound source pattern evidence for JavaScript, TypeScript, Python, Java, PHP, C#, Rust and Ruby in the qualified fixtures. Establishing function-level call paths for a deployed build requires an authorized result that identifies the analysis mode, advisory, exact package and build. The Semgrep inspector does not feed the deployed policy. The competitive matrix also tracks Mend and Endor Labs, which still require authorized provider output for qualification. [Provider comparison](competitors.md)

In OSV-Scanner v2.7.1, the Rust implementation combines symbol matches by advisory ID across the built binaries before assigning the result to advisory groups. That boolean alone cannot identify which binary and dependency version supplied a matching symbol in a multi-version build. The Java JAR enricher in the same scanner maps reachable classes back to Maven coordinates. Its inventory annotation applies to all vulnerabilities on a dependency, with no advisory-specific method trace. Neither report on its own meets the deployed policy's exact function-evidence requirement. [Rust result construction](https://github.com/google/osv-scanner/blob/v2.7.1/internal/sourceanalysis/rust.go) · [Java enrichment](https://github.com/google/osv-scalibr/blob/c80efcc25cd9/enricher/reachability/java/java.go)
