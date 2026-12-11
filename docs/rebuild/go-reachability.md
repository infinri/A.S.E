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

OSV-Scanner also offers experimental Rust call analysis. It builds the project, including dependency build scripts, and reads DWARF information from the binary. Its documented exclusions include procedural macros, dynamically linked dependencies and dependencies linking non-Rust code. Its JSON groups can contain advisory-specific call results. Dependency presence alone supplies no call evidence. A.S.E.'s passive Git acquisition never builds the repository, and the Go and Java evidence adapters cover their respective source and bytecode protocols. A Rust deployment remains unknown in reachability policy. [OSV-Scanner source analysis](https://google.github.io/osv-scanner/usage/scan-source) · [Provider output contract](https://google.github.io/osv-scanner/output/)

The separate [Semgrep report inspector](semgrep-reachability.md) exposes dependency-bound source pattern evidence for JavaScript, TypeScript, Python, Java, PHP, C#, Rust and Ruby in the qualified fixtures. Establishing function-level call paths for a deployed build requires an authorized result that identifies the analysis mode, advisory, exact package and build. The Semgrep inspector does not feed the deployed policy. The competitive matrix also tracks Mend and Endor Labs, which still require authorized provider output for qualification. [Provider comparison](competitors.md)

In OSV-Scanner v2.7.1, the Rust implementation combines symbol matches by advisory ID across the built binaries before assigning the result to advisory groups. That boolean alone cannot identify which binary and dependency version supplied a matching symbol in a multi-version build. The Java JAR enricher in the same scanner maps reachable classes back to Maven coordinates. Its inventory annotation applies to all vulnerabilities on a dependency, with no advisory-specific method trace. Neither report on its own meets the deployed policy's exact function-evidence requirement. [Rust result construction](https://github.com/google/osv-scanner/blob/v2.7.1/internal/sourceanalysis/rust.go) · [Java enrichment](https://github.com/google/osv-scalibr/blob/c80efcc25cd9/enricher/reachability/java/java.go)

### Java bytecode provider evaluation

[WALA 1.6.12](https://github.com/wala/WALA/tree/v1.6.12) built a Java 0-CFA
call graph for a first-party fixture on OpenJDK 21.0.13.1. The harness
verified both edges in `Fixture.main → Fixture.bridge → Library.called`. It
also verified that `Library.unused` exists in the class hierarchy but has
no node in that particular entrypoint's call graph. The fixture's bytecode is
analyzed without loading or executing its application classes.

Use a full JDK 21 installation with `jmods` and prepare a classpath directory
with WALA's Maven Central core, util and shrike 1.6.12 JARs plus AssertJ 3.27.3
and JSpecify 1.0.0. The tested SHA-256 values were:

| Maven artifact | SHA-256 |
| --- | --- |
| `com.ibm.wala:com.ibm.wala.core:1.6.12` | `7c66618d907755a789412a75d639e3ebb69723201a902591c0cdc63bbea0b90f` |
| `com.ibm.wala:com.ibm.wala.util:1.6.12` | `d0e9446102f5d4085a26bf1716c0465c30e3c583183d4fe36f0b3106a7097c34` |
| `com.ibm.wala:com.ibm.wala.shrike:1.6.12` | `7d713d6a91e6203c9ba892d6b3ba57485dd48f4088d450da60ae79764592b425` |
| `org.assertj:assertj-core:3.27.3` | `5b8a26205f6d5ea60ad9ce65ce4a40a2afe4c48abeec61bd0740a088c24e89f5` |
| `org.jspecify:jspecify:1.0.0` | `1fad6e6be7557781e4d33729d49ae1cdc8fdda6fe477bb0cc68ce351eafdfbab` |

```sh
work=$(mktemp -d)
"$JAVA_HOME/bin/java" --class-path "$WALA_LIBS/*" rust/qualification/WalaCallGraph.java "$work"
```

The negative result is scoped to the signed classpath, selected entrypoint
and WALA model. The deployed workflow includes the entry class's JVM initializer
if present. If WALA finds a mapped node but cannot trace it from an application
root, the result stays unknown. Framework configuration, incomplete
reflection models, dynamic loading and native calls can hide real paths.
A reduced JRE without `jmods` could not build the primordial scope. WALA's
separate JRT module reader also failed on this fixture with an already-closed
stream, so the rehearsal uses the full JDK. The deployed workflow below adds signed mapping, build and inventory binding.
Tests with publisher-issued advisory mappings for actual deployments remain open.

### Record Java evidence for a deployed inventory

Use the full JDK and pinned WALA dependencies above. The deployed CycloneDX
inventory must identify the application subject and each runtime library
using a canonical Maven purl, exact version and a single SHA-256. Supply the
library JARs in the signed runtime classpath order. The JDK runs WALA against
staged bytes. The application and library classes are analyzed without
execution.

Use a trusted source for each detached Ed25519 signature over the exact JSON
bytes. The mapping document uses `ase.maven-advisory-methods.v1` and records
`advisory`, `advisory_reference`, `purl`, `library_sha256` and an array of
`methods`. Each method names the JVM `owner`, `name` and `descriptor`.
The build document uses `ase.java-build.v1` and records `source_repository`,
`source_revision`, `entrypoint_class`, `application` and `libraries`.
The application and each library record their Maven `purl` and `sha256`.
The CLI accepts raw public keys as 64 hex digits and raw detached signatures
as 64-byte files.

```sh
ase java-reachability record --target 12 --observation 32 \
  --java "$JAVA_HOME/bin/java" --wala-libs "$WALA_LIBS" \
  --application application.jar --library dependency.jar \
  --mapping methods.json --mapping-signature methods.sig --publisher-key "$PUBLISHER_KEY" \
  --build-manifest build.json --build-signature build.sig --builder-key "$BUILDER_KEY"

ase java-reachability show --target 12 --advisory "$ADVISORY" --purl "$PACKAGE_PURL"
```

The receipt stores the signed statements, signature bytes, trust-anchor
fingerprints, source revision, artifact digests, selected inventory digest
and exact observation alongside the method result. Caller-supplied trust
anchors establish authority for this invocation. The API route
`GET /api/targets/{target}/java-reachability?advisory=…&purl=…` and the
dashboard's Java reachability panel retrieve evidence for the selected
deployed inventory. A receipt for the same observation becomes visible
again when a rollback reselects it.

An approved, unexpired package-scoped business risk binding can reference the
stored receipt using `java_reachability_evidence`. The binding must match the
target, deployed observation, affected package, and advisory or its published
alias. A positive path satisfies a `reachable` rule. Scoped negative,
unknown, and unsupported results leave the risk input unknown. The receipt
preserves all results for review.

```sh
cargo build --locked
python3 rust/qualification/java_reachability.py target/debug/ase "$JAVA_HOME/bin/java" "$WALA_LIBS"
cargo test --locked --bin ase deployment_applies_only_approved_positive_java_evidence
```

The fixture signs harmless first-party builds and method maps. It checks
transitive positive and scoped-negative results, rejection of mismatched JAR
bytes and altered signed mappings, unsupported nested JARs,
current-deployment selection, rollback, and API authorization.
Independent qualification with publisher-issued mappings for real advisory
and deployment pairs remains open.

### Authority for a real deployment pair

A publisher advisory that identifies an exact method or links to a publisher
fix is an input to review. The published affected range and the exact method
identity still need verification against the affected artifact. SAP Project KB
supplies independently curated links from advisories to fix commits. A fix
link can corroborate the source review. It supplies neither a publisher
signature over the JVM method mapping nor the digest of a deployed artifact.
[Project KB and Eclipse Steady](https://github.com/SAP/project-kb/blob/main/docs/faq.md)

For the build side, a publisher-authenticated build attestation can bind a
source revision to an artifact digest. An independently reproduced build
that matches the published artifact byte for byte can corroborate that
relationship. Maven documents how to compare a rebuild with the reference
artifact in Central. Each deployment still needs a verified deployed
inventory and its exact entrypoint and runtime artifacts.
[Maven reproducible-build procedure](https://maven.apache.org/guides/mini/guide-reproducible-builds.html)

A.S.E. has no qualified real affected and fixed deployment pair with both
method authority and build evidence. Keep that gap open alongside the
currently unsupported deployment layouts. An operator can replay the
first-party fixture using dedicated test profiles to verify the storage
and API behavior on the four database engines.
