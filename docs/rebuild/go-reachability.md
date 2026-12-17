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

OSV-Scanner also offers experimental Rust call analysis. It builds the project, including dependency build scripts, and reads DWARF information from the binary. Its documented exclusions include procedural macros, dynamically linked dependencies and dependencies linking non-Rust code. Its JSON groups can contain advisory-specific call results. Dependency presence alone supplies no call evidence. A.S.E.'s passive Git acquisition never builds the repository. An OSV-Scanner Rust receipt leaves deployment reachability unknown. [OSV-Scanner source analysis](https://google.github.io/osv-scanner/usage/scan-source) · [Provider output contract](https://google.github.io/osv-scanner/output/)

Rust deployments can use signed Callgrind results whose application, library and advisory mapping bind to the selected deployed inventory. [Deployment-bound function evidence](function-reachability.md)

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
"$JAVA_HOME/bin/java" --class-path "$WALA_LIBS/*" qualification/WalaCallGraph.java "$work"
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
alias. A positive path on an affected release satisfies a `reachable` rule.
Scoped negative, unknown, and unsupported results leave the risk input
unknown. A signed patched-release attribution on an affected match stays
visible as an applicability conflict without promoting reachability. The
receipt preserves all results for review.

```sh
cargo build --locked
python3 qualification/java_reachability.py target/debug/ase "$JAVA_HOME/bin/java" "$WALA_LIBS"
cargo test --locked --bin ase deployment_applies_only_approved_positive_java_evidence
```

The fixture signs harmless first-party builds and method maps. It checks
transitive positive and scoped-negative results, rejection of mismatched JAR
bytes and altered signed mappings, current-deployment selection, rollback,
and API authorization. It also checks Java 21 multi-release selection,
manifest classpath binding, Spring Boot nested library binding, and explicit
rejection of unsupported archives.

### Java archive coverage

WALA receives a private class-only view of the verified deployment artifacts.
Java 21's runtime-aware `JarFile` selects the effective entries. Each report
records the runtime feature, the classpath layout and the original SHA-256
alongside the selected-classes SHA-256 for each artifact in signed order.
The selected-classes hash covers classes sorted by logical JVM entry name.
Each record contains a big-endian unsigned 32-bit UTF-8 name length, a
big-endian unsigned 64-bit class size, the name bytes, and the class bytes.
The original application and dependency JARs remain the subjects of all
signature, artifact and inventory checks.

Relative manifest `Class-Path` references resolve against the supplied
artifact paths. Every resolved alias must identify an artifact already
verified against the signed list, and manifest expansion must agree with
that order. Remote URLs, parent traversal, directories and missing entries
produce an unsupported result. Spring Boot's declared `JarLauncher` layout
uses `BOOT-INF/classes` and the declared `Start-Class`. Every
`BOOT-INF/lib` archive must match a signed dependency byte for byte in loader
order, including the classpath index when present. WALA models the declared
application entrypoint and its class initializer. Custom launchers, WAR
layouts, arbitrary recursive nesting, module-path deployments and other
dynamic class-loading behavior are outside that model. No application code
is loaded or executed by the adapter.

The adapter rejects traversal entries, ambiguous archive and class names,
unbound classpath entries and over-limit archive contents. It limits each
archive to 100,000 entries and the total selected class bytes to 256 MiB.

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
method authority and build evidence. The recorder supports both publisher and explicitly trusted independent
verifier identities. Both paths validate deployment identity and the signed
build statement. Counting the independent path toward V3-03 acceptance
requires an owner decision. A future verifier needs
to bind an authoritative advisory or designated security fix, exact release
revisions and JVM descriptors, verified affected and patched artifact digests,
and reproducible build or authenticated provenance evidence. Provider reports,
operator review and upstream signatures each need distinct recorded authority.
The selected deployment and WALA checks apply to every qualified path.

[Eclipse Steady](https://github.com/eclipse-steady/steady) supplies code-centric
analysis based on known vulnerability changes. Its documented backend stack and
Project KB coverage make it a candidate for offline corroboration rather than
a replacement for the deployment-bound WALA adapter. [SAP Project KB](https://github.com/SAP/project-kb)
identifies fix commits and advertises Apache-2.0 for the repository. Fix links
are discovery inputs that still require confirmation from upstream. [Reproducible Central](https://github.com/jvm-repo-rebuild/reproducible-central)
publishes build instructions and comparison reports. Replay and compare the
output to the Central artifact before claiming independently verified lineage.
No provider code or dataset is bundled for these supporting checks.

### Published Jackson release pair

The [FasterXML advisory](https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-wjgm-6hv5-3cvf)
identifies a Java method and lists jackson-databind 2.22.1 as affected and
2.22.2 as patched. The [OSV record](https://api.osv.dev/v1/vulns/GHSA-wjgm-6hv5-3cvf)
has affected ranges but no `ecosystem_specific` method evidence for these
Maven entries. The advisory does not supply a detached publisher signature
over the exact JVM method mapping and affected JAR digest.

The upstream release tags resolve to the following commits. Both downloaded
Maven Central JARs declare `Multi-Release: true` in their manifests.

| Release | Resolved source tag commit | Central JAR SHA-256 |
| --- | --- | --- |
| 2.22.1 | `446f4ce26371980a5634cf47fedc376b5e411ac6` | `7dcd7e53bec1f56c7ad278bd1ca0840bebcc595d61ce44d6a8439abb75b965b2` |
| 2.22.2 | `25b2a221f9aa4107e455065a74635e209418cf55` | `d0da14c12b16b5d54719aa172d83b542ff4abeb8b0fb7db476fde8ceece760ca` |

```sh
git ls-remote --tags https://github.com/FasterXML/jackson-databind.git \
  'refs/tags/jackson-databind-2.22.[12]*'
work=$(mktemp -d)
for version in 2.22.1 2.22.2; do
  artifact="jackson-databind-${version}.jar"
  curl -fsS "https://repo.maven.apache.org/maven2/com/fasterxml/jackson/core/jackson-databind/${version}/${artifact}" \
    -o "$work/$artifact" || break
  sha256sum "$work/$artifact"
  unzip -p "$work/$artifact" META-INF/MANIFEST.MF | grep -i '^Multi-Release:'
done
```

[Reproducible Central](https://github.com/jvm-repo-rebuild/reproducible-central/tree/master/content/com/fasterxml/jackson/databind)
reports matching independent rebuilds for both releases. A local replay
checked out each source revision in the table and built it with Temurin 8,
Maven 3.9.11, and the Reproducible Central recipe at revision
`aeb74697935e4f86b135e4312bb93ce5afde722f`:

```sh
TZ=America/Los_Angeles mvn -Prelease clean package -DskipTests -Dgpg.skip   '-Dbuildinfo.ignore=*/*.module'
cmp "jackson-databind-${version}.jar" "target/jackson-databind-${version}.jar"
```

Both rebuilt JARs matched the corresponding Central JAR byte for byte.
The published 2.22 security fix (`cc6756b61ed90b6b9227f670e0408d5d9bd48551`)
was an ancestor of 2.22.2 and absent from the 2.22.1 history. OpenJDK 21
`javap --multi-release 21 -p -s` reported the same descriptors for the
affected class's deserialization methods in both JARs. The [WALA adapter](../../providers/AseWala.java)
now consumes both original multi-release JARs and derives their Java 21 class
views without editing the artifacts. A static archive smoke test with an
unmapped method produced `unknown` for both versions. Their selected class
SHA-256 digests were `1c0f53445412646cb4ae325cd227e95ffcfdd999721326095e10c931e2fc8c9a`
for 2.22.1 and `6328b02b08ec3754049df31c51876bfa584390428fe72dc1e1eb11c3ac77280f`
for 2.22.2. A trusted independent attribution attestation and an affected, patched,
and rollback deployment replay remain open for this pair.

### Independent Java attribution

Use `java-reachability record-independent` with the existing deployment,
classpath, and builder-signature arguments. Pass `--attribution` and the
Sigstore bundle, trusted root, exact verifier certificate identity and
issuer, and pinned Cosign executable shown by the command's help. Obtain
these trust settings independently of the evidence file. Select a verifier
authorized to attest upstream identity, method attribution, and reproduction.
Retain the original bundle and trust root with the report for later replay.

The signed JSON document uses schema
`ase.maven-independent-attribution.v1`. It contains:

- `advisory` and `advisory_reference` for the upstream advisory.
- `source_repository` and `fix_revision` for the upstream repository and
  full security fix commit.
- `method_evidence_reference` and `reproduction_reference` for the source
  of the method attribution and the recorded rebuild procedure and result.
- `affected` and `patched` entries with a full Git `revision` and an
  `artifact` object containing exact Maven `purl` and `sha256` fields.
- `methods` with JVM internal `owner`, exact `name`, and `descriptor`.

The verifier is responsible for validating the referenced upstream records,
source revisions and rebuild execution before issuing this document. A.S.E.
verifies the Sigstore signature and exact signer policy, then verifies the
original and rebuilt bytes for **both** releases against the attested
digests. Supply these with `--affected-archive`, `--patched-archive`,
`--affected-rebuild`, and `--patched-rebuild`. Use separate files produced
by the published artifact distributor and the independent rebuild. The CLI
checks byte equality. The verifier's attestation supplies the provenance
of those bytes.

The signed deployment classpath must select one release of the pair.
Records use the same inventory, observation, bytecode, and runtime-class
binding as publisher mappings. Reports label the result
`independently_attested_exact_artifact` and retain the signed document and
verification receipt. Only an affected independent record with verified archived review evidence
and a verified runtime class view is eligible to influence reachability policy. A method
may remain reachable on the patched release, so the patched record retains
its static result for comparison while remaining outside the affected
policy path.

Full qualification still requires an independently attested public case
and execution of the affected, patched, and rollback observations.


#### Operate an independent review

1. Collect the OSV advisory response as `advisory.json` and archive the
   publisher's advisory as `publisher-advisory.json` and retain the fix references. For Jackson, use the advisory,
   release tags and Central URLs in the published release-pair procedure
   above. Verify that the advisory identifies the same Maven coordinates,
   that the two versions are respectively affected and fixed, and that the
   publisher links the security change to the selected fix commit. Retain
   the relevant upstream evidence in `method-review.md`, including resolved
   tag objects and commits, source review and the advisory-to-fix rationale.
   The Jackson OSV snapshot can be collected with:

   ```sh
   mkdir -p evidence
   curl --fail --silent --show-error \
     https://api.osv.dev/v1/vulns/GHSA-wjgm-6hv5-3cvf \
     --output evidence/advisory.json
   ```
2. Inspect the advisory-named class in both artifacts with Java 21
   `javap --multi-release 21 -p -s -classpath <archive> <binary-class-name>`.
   Record the complete relevant output and explain which exact overloads
   the advisory and fix establish. Place the distributor JARs in
   `affected-original.jar` and `patched-original.jar`. Produce the rebuilds
   in an isolated build environment and save them as `affected-rebuild.jar`
   and `patched-rebuild.jar`. Retain the exact commands, tool and recipe
   versions, dependency sources and environment settings in
   `reproduction-commands.txt`. Retain separate `affected-build.log` and
   `patched-build.log` files.
3. Prepare an unsigned JSON draft using the fields above and run the
   preparation command from the repository root. Supply the full, upstream
   source clone. The command checks the OSV advisory ID and Maven package,
   checks fix ancestry, and compares both original
   and rebuilt digests for each release. The signed statement will bind the
   index and the index will bind the retained evidence files.

   ```sh
   python3 qualification/java_attribution_review.py prepare \
     --draft draft.json --evidence evidence --source upstream --output review
   ```

4. Transfer the source and evidence to the authorized verifier. The verifier
   independently checks the upstream claims, package identities, tags,
   artifact origins, exact methods and rebuild procedure. The verifier
   replays the build in isolation as needed and checks the byte inventory
   before giving explicit approval. Keep approval tied to the exact
   `attribution.json` SHA-256. Preparation and replay perform consistency
   checks. Factual approval requires the upstream and build review.

   ```sh
   python3 qualification/java_attribution_review.py replay \
     --evidence evidence --source upstream --output review
   ```

5. An approved verifier signs the exact reviewed bytes using the
   organization-authorized Sigstore identity and service. Confirm that the
   selected service's transparency logging is suitable for the statement
   before signing. For example, with the approved Cosign executable:

   ```sh
   cosign sign-blob --bundle review/attribution.sigstore.json review/attribution.json
   ```

6. Set the identity, issuer, trusted root, Cosign executable digest and
   optional workflow commit from the operator's trust configuration.
   Invoke `record-independent` with `--attribution review/attribution.json`,
   `--review-index review/review-index.json --review-evidence evidence`, the
   bundle and deployment inputs. A.S.E. verifies the signature and checks the
   retained files and archive digests against the signed index. Replay also
   checks the source history and advisory identity. Archive
   the complete review set, including the approval record, signed bytes,
   bundle and evidence files, for later verification.

The owner approved organization-appointed independent method authority for
V3-03 development qualification on December 12, 2026. The appointed identity,
the signed statement and its supporting review must satisfy the checks above.
Publisher-authenticated mappings remain supported. Production trust and release
acceptance require their own owner-controlled decisions.

### Inspect an OSV-Scanner Rust report

Pass a saved OSV-Scanner v2.7.1 JSON report and use the exact advisory ID
from its `vulnerabilities` list. The CLI reads the file offline and does
not run the scanner, Cargo, dependency build scripts, or the application.

```sh
ase rust-reachability --report osv-scanner.json \
  --advisory RUSTSEC-2022-0013 --package regex --version 1.5.1
```

The receipt counts only exact advisory, crates.io package and version
matches. An explicit advisory-specific `called` boolean is an
`experimental_advisory_symbol_signal`. A matching record without an
explicit value returns `dependency_presence`. An absent match returns
`unknown`. Both boolean values leave reachability and deployment binding
unknown. The report provides neither a function path for an exact build
nor the evidence needed to infer a scoped negative. The receipt exposes
the original report digest and stays outside deployment risk policy.
