# Competitive capability candidates

The table identifies documented strengths and candidates to adopt or implement.
Accuracy, coverage by ecosystem, performance, offline behavior, entitlement,
licensing and packaging must be verified against the actual versions and
deployment profiles. No vendor claims below constitute comparative measurements.

| Tool | Documented differentiator | A.S.E. candidate and qualification | Primary source |
| --- | --- | --- | --- |
| OWASP Dependency-Track | Continuous portfolio analysis from CycloneDX and VEX, policy, license and triage | Optional API interoperability, first-party lifecycle and policy. Current 5.x profile uses PostgreSQL and separate API and frontend. Apache-2.0 | [Project](https://owasp.github.io/www-project-dependency-track/), [deployment](https://www.dependencytrack.org/download/) |
| OSV-Scanner | Multi-ecosystem lockfile/SBOM matching and offline DB mode | Executable or API adapter. Prefetch and record database freshness. Qualify exact offline input modes | [Source scan](https://github.com/google/osv-scanner/blob/main/docs/scan-source.md), [offline](https://google.github.io/osv-scanner/usage/offline-mode/) |
| Trivy | OCI, filesystem, rootfs and SPDX/CycloneDX workflows | Optional executable, validate offline database artifacts and distro contexts | [SBOM](https://trivy.dev/docs/latest/supply-chain/sbom/), [containers](https://trivy.dev/docs/latest/target/container_image/) |
| Syft | Package inventory across filesystems and OCI, standards export | Default discovery executable candidate. Record per-cataloger coverage and verify passive mode | [Anchore OSS docs](https://oss.anchore.com/docs/) |
| Grype | Reusable SBOM scanning and distro/upstream matching | Optional offline matching executable with [read-only OSV correlation](correlation.md) for exact selectors. Distro coverage and CPE confidence require separate qualification | [Architecture](https://oss.anchore.com/docs/architecture/grype/) |
| Renovate | Update grouping, compatibility constraints and PR automation | Opt-in repository adapter. Validate PR scopes and license obligations before distribution. AGPL-3.0-only | [Configuration](https://docs.renovatebot.com/configuration-options/), [license](https://github.com/renovatebot/renovate/blob/main/license) |
| Dependabot | Minimum patched updates and advisory-linked PRs | Optional provider-native remediation. Exercise unsupported and no-compatible-patch cases. MIT core and separate hosted feature terms | [Updates](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-security-updates), [core license](https://github.com/dependabot/dependabot-core/blob/main/LICENSE) |
| GitHub Advanced Security / Code Security | Dependency diff, review and PR policy gates | Provider-neutral dependency delta with optional GitHub checks. Validate plan and host coverage | [Review action](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/manage-your-dependency-security/configure-dependency-review-action) |
| Snyk | Ecosystem-specific fixes and license workflows | Integrate or benchmark by ecosystem/plan, require data-sharing opt-in for private metadata | [Java and Kotlin support](https://docs.snyk.io/supported-languages/supported-languages-list/java-and-kotlin), [data handling](https://docs.snyk.io/snyk-data-and-governance/how-snyk-handles-your-data) |
| Mend | Library- and finding-level reachability | Optional evidence provider, represent scope and unknown results | [Reachability](https://docs.mend.io/platform/latest/view-your-sca-reachability-results) |
| Black Duck | Binary component analysis | Optional authorized inventory import. Compare identification against known binaries | [Binary analysis](https://docs.blackduck.com/r/polaris/black-duck-polaris-platform/binary-analysis.html) |
| Sonatype Lifecycle | Compliant replacement, waivers and fix PRs | Build policy explanations and dated exceptions, delegate change generation to approved tools | [Automated PRs](https://help.sonatype.com/en/automated-pull-requests.html) |
| JFrog Xray | Scoped policy watches across artifacts and builds | First-party scoped policies and advisory-triggered reevaluation. Evaluate Artifactory import | [Watches](https://docs.jfrog.com/security/docs/watches-in-jfrog-xray) |
| GitLab Dependency Scanning | Reevaluates recorded default-branch CycloneDX inventory as advisories change | Reevaluate snapshots without restarting discovery. Optional GitLab import | [Continuous scanning](https://docs.gitlab.com/user/application_security/continuous_vulnerability_scanning/) |
| OWASP Dependency-Check | Evidence-based CPE matching with suppressions | Optional comparison or import. Preserve heuristic confidence and expiry | [OWASP guide](https://devguide.owasp.org/en/05-implementation/02-dependencies/01-dependency-check/), [suppressions](https://jeremylong.github.io/DependencyCheck/general/suppression.html) |
| RustSec / cargo-audit | Advisory matching for Cargo lockfiles | Candidate RustSec library and external parity reference | [RustSec](https://rustsec.org/) |
| cargo-deny | Graph-based Cargo licenses, bans, advisory and source policies | Use as release gate candidate and optional provider output | [Checks](https://embarkstudios.github.io/cargo-deny/checks/index.html) |
| Safety | Python inventory and vulnerability and malicious-package intelligence | Optional authenticated provider. Compare offline PyPI coverage separately | [Scanning](https://docs.safetycli.com/safety-docs/safety-cli/scanning-for-vulnerable-and-malicious-packages) |
| pip-audit | Python audit and fix versions from PyPI or OSV | Optional executable against pre-resolved inventories. Keep package resolution outside passive discovery | [Project](https://github.com/pypa/pip-audit) |
| Socket | Supply-chain signals and dependency reachability | Optional authorized intelligence API. Track behavioral signals separately from vulnerabilities | [Package issues](https://docs.socket.dev/docs/package-issues), [reachability](https://docs.socket.dev/docs/dependency-reachability) |
| OpenSSF Scorecard | Published repository security posture checks | Optional published-result adapter with timestamp and source | [Service](https://origin.scorecard.dev/) |
| Semgrep Supply Chain | Code-aware reachability, malware intelligence and upgrade PRs | Optional provider, retain unknown status where analysis is unsupported | [Product](https://semgrep.dev/products/semgrep-supply-chain/) |
| Endor Labs | Dependency- and function-level reachability | Track separate levels with provenance and confidence | [Reachability](https://kb.endorlabs.com/articles/7846588832-why-are-some-of-my-findings-marked-as-unreachable-dependency-or-potentially-reachable-dependency) |

Comparison trials use the same inventory fixtures, pinned advisory data where
available and recorded acquisition dates otherwise. Record input and output
versions, expected findings, false positives, false negatives, unsupported
targets, steps, prerequisite services, elapsed time and aggregate resource use.
Credit matching performed by integrated engines to those engines. Feature
availability by license or subscription is part of the trial record.

### Debian OCI comparative trial

Pinned standalone Syft 1.57.2 and Grype 0.122.0 and the A.S.E. local
worker produced identical sets of (namespace, advisory ID, package URL)
on both Debian fixtures. CVE-2024-2511 matched the affected OpenSSL and
was absent at the documented fix. Other findings lack independently
labelled truth. Detection in this trial belongs to Syft and Grype.
A.S.E. additionally persisted inventory, provenance and evaluation and
recovered a failed scheduled job. The standalone tools required no
A.S.E. database or worker. The wall-time ranges overlap. Hosted product comparisons and additional independent engines remain open. [Workload, times and comparison command](monitoring.md#recovery-memory-and-equivalent-provider-runs).

### Trivy 0.77.0 on the same Debian fixtures

On December 8, 2026, standalone Trivy matched CVE-2024-2511 on OpenSSL
`3.0.11-1~deb12u2` and omitted it at the exact Debian fix
`3.0.14-1~deb12u1` when given either Syft's CycloneDX document or an
OCI layout with explicit `--distro debian/12`. Automatic image detection
reported unsupported OS `none` and returned zero findings on both images.
That missed the labelled affected case. The fixed image's empty output
in that mode provides no remediation evidence. Trivy rejected the raw OCI
tar as an image input. Extracting the same archive into an OCI layout
succeeded. The fixture contains only OS release metadata and dpkg status.

| Input | Affected / fixed findings | Affected wall ms | Fixed wall ms | Peak cgroup MiB across runs |
| --- | --- | ---: | ---: | ---: |
| OCI layout, automatic OS | 0 / 0 | 116, 122 | 73, 106 | 27.6–30.6 |
| OCI layout, supplied Debian 12 | 57 / 50 | 226 | 189 | 31.9–37.3 |
| Syft CycloneDX, automatic OS | 57 / 50 | 114, 97 | 125, 105 | 30.5–34.5 |

The supplied-distro and SBOM runs each processed two Debian packages.
Only CVE-2024-2511 has an independently labelled expected outcome here.
Cgroup CPU usage was 69–113 ms with automatic image detection, 92–104 ms
with the supplied distro, and 95–122 ms for the SBOM. All runs used the
[reference Ubuntu image and cgroup](monitoring.md#reproduce-the-constrained-sqlite-deployment)
with no external interface, one CPU, 2 GiB RAM and zero swap. No OOM kills
occurred. Times include layout extraction in the OCI arms and exclude
container startup, downloading the catalog, and generating the supplied
SBOM. Fresh containers shared the host page cache.

The Linux amd64 archive SHA-256
`c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`
matched the immutable release asset digest and published checksums. The
executable SHA-256 was
`ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37`.
The independent Trivy schema 2 catalog reported an update at
2026-12-08 13:05:42 UTC. Its `mirror.gcr.io/aquasec/trivy-db` OCI
manifest SHA-256 was
`7985b2f4bcbed62ff0e9ae3d28bf07d268c0b5f3a7dbb62371f4e3ff702ca41f`,
and its compressed layer SHA-256 was
`0b55faa55f998ee02ad807e1988b76213fc393a0b992e587f64f56a9ee0c2c74`.
[Official release](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)
and [database distribution](https://trivy.dev/docs/latest/configuration/db/).

Generate both archives with `rust/tests/fixtures/local_oci.py` and the
versions above. The affected and fixed archive SHA-256 values were
`4a98dbc18f026e08808b3e3f615022fbfbc067a06acc0b5ecd8af55e0a9b45de`
and `8b5096fe010b4af892855a5aaafad2e647af3aa82047c4916a3095b7174cfd39`.
Use the reference container flags and bind-mount Trivy, the fixture and
the extracted catalog read-only. In each fresh container run one arm.
For the SBOM arm supply a CycloneDX JSON inventory from Syft 1.57.2.

```sh
mkdir -p /tmp/cache
ln -s /catalog /tmp/cache/db
export TRIVY_CACHE_DIR=/tmp/cache TRIVY_OFFLINE_SCAN=true TRIVY_DISABLE_TELEMETRY=true
export TRIVY_SKIP_DB_UPDATE=true TRIVY_SKIP_JAVA_DB_UPDATE=true TRIVY_SKIP_CHECK_UPDATE=true TRIVY_SKIP_VERSION_CHECK=true
mkdir /tmp/layout && tar xf /fixture.oci.tar -C /tmp/layout
/opt/trivy image --scanners vuln --format json --input /tmp/layout
/opt/trivy image --scanners vuln --format json --distro debian/12 --input /tmp/layout
/opt/trivy sbom --scanners vuln --format json /fixture.cdx.json
```

The [historical PHP comparison](https://github.com/infinri/A.S.E/blob/bb426e96777e474a983be5d4a00e3b7065a6e2f7/docs/rebuild/legacy-benchmark.md) covers the original
standalone advisory path on the same affected and fixed Composer inputs.
The [isolated historical PHP and Dependency-Track deployment](https://github.com/infinri/A.S.E/blob/bb426e96777e474a983be5d4a00e3b7065a6e2f7/docs/rebuild/legacy-benchmark.md#historical-php-with-dependency-track) completed two uploads and finding assessment within a shared one-CPU, 2 GiB envelope.

### Public Rust lockfile

A separate one-CPU, 2 GiB offline trial used only A.S.E.'s Cargo.toml and
Cargo.lock from 5376651. The lockfile SHA-256 was
2f01820d84e2a5d5df9717544706d486c0ffa681f24b18d65f48fd2f4bdb74b1.
Mount this directory at /fixture/project and set
`BENCH_INPUT_KIND=directory` in the [reference benchmark](monitoring.md).
Syft identified 354 components. Both the standalone and A.S.E. paths
reported the identical Grype key GHSA-c38w-74pg-36hr on rsa 0.9.10.
Standalone inventory and scan took 1,242 and 3,346 ms; A.S.E. inventory,
assessment and persistence took 4,727 ms. A.S.E. recovered in 2,916 ms.
Whole-cgroup peaks were 1,033,011,200 bytes standalone and 1,003,728,896
bytes with A.S.E. through recovery. Neither run had an OOM kill.

The RustSec lockfile audit on that dependency set also reported bundled
SQLite and serde_json advisories. These tools used different catalogs.
The result identifies a coverage difference on this input and demonstrates
why independent ecosystem audits remain part of release qualification.
The candidate lockfile with the dependency fixes is documented in the
[validation record](validation.md).

### RustSec and Grype at the published regex fix

On December 8, 2026, cargo-audit 0.23.0 and A.S.E. with Syft 1.57.2 and Grype 0.122.0 consumed the same two synthetic, single-package Cargo.lock fixtures. RustSec identifies regex 1.5.5 as the first patched version for RUSTSEC-2022-0013 and lists GHSA-m5pq-gvj9-9vr8 as an alias. Both paths found the labelled advisory at 1.5.4 and returned zero findings at 1.5.5. A.S.E. captured the versioned Cargo package URL in both inventories. Matching in A.S.E. belongs to Grype. [RustSec advisory at the tested database revision](https://github.com/RustSec/advisory-db/blob/35cac1c5054654c38bccc4e77818412dd03f1f3d/crates/regex/RUSTSEC-2022-0013.md)

| Input | Lockfile SHA-256 | cargo-audit | A.S.E. discovery and scan |
| --- | --- | --- | --- |
| regex 1.5.4 | `6c47fa925664c15cad2daf87813923dcd1b99c8ae6fc66b30eea837057553191` | RUSTSEC-2022-0013, 34 ms | GHSA-m5pq-gvj9-9vr8, 6,114 ms |
| regex 1.5.5 | `66be31f8ccc10197bda39ff96ef31cee729112e8b8a328f16e5b77c6d47370af` | Zero findings, 237 ms | Zero findings, 6,939 ms |

The host trial used a local RustSec checkout at `35cac1c5054654c38bccc4e77818412dd03f1f3d`. The cargo-audit executable SHA-256 was `bff43720181d3927b7907cdb4f32026dd1d1f032b802278cab102f382d4d8ddc`. The Grype database was the December 8, 2026 schema 6.1.10 archive with SHA-256 `dde51daeefba96b3f8c70babb9c74dd5014aeb2c4c20a9d8e2fada011cb92f42`. The command disables RustSec database fetch and yanked-crate lookup and runs Grype offline. Each timing is one host observation during parallel development. The A.S.E. timing includes verified provider staging, inventory generation, scanning and SQLite persistence. The cargo-audit timing covers reading the lockfile and matching against RustSec. Aggregate memory, exploit reachability and application runtime behavior were outside this comparison.

Run the fixture with a profile containing absolute Syft, Grype and cache paths. The script creates an isolated temporary SQLite database and checks both advertised identities.

```sh
python3 rust/bench/rustsec.py --ase /path/to/ase --config /path/to/providers.toml \
  --cargo-audit /path/to/cargo-audit --rustsec /path/to/advisory-db
```

### Remaining gaps at the V3 integration checkpoint

| Area and reference products | A.S.E. capability at this checkpoint | Material gap or validation still due |
| --- | --- | --- |
| Reachability and exploitability (Mend, Endor Labs, Semgrep, Snyk) | Go called-symbol evidence from govulncheck, KEV/EPSS and mission-aware SSVC feed explainable decisions. [Go evidence](go-reachability.md) · [Risk policy](v3-risk-evidence.md) | Saved Semgrep source-rule evidence can be inspected across seven qualified lockfile ecosystems. Licensed transitive reports and deployed-artifact binding outside Go require qualification. [Provider assessment](go-reachability.md#coverage-outside-go) · [Semgrep fixtures](semgrep-reachability.md) |
| Supply-chain and binary analysis (Socket, Safety, Black Duck, Scorecard) | Direct OSV malicious-package matches enter existing urgent routing. Digest and publisher checks verify scoped evidence. [Malicious-package evidence](v3-risk-evidence.md#malicious-package-reports) · [Provenance](provider-provenance.md) | GuardDog heuristics and OpenSSF strace observations can be reviewed offline. Pinned Syft identifies reported components in supported standalone binaries and archives, preserving evidence and unidentified fingerprints. Stripped binaries, portfolio integration for behavioral evidence, and measured parity with commercial catalogs remain open. [Behavior evidence](package-behavior.md) · [Binary inventory](binary-inventory.md) |
| Enterprise policy and portfolio (Dependency-Track, Sonatype, JFrog, GitLab) | Dependency paths, inventory policy simulation, current/historical exposure, owner/SLA evidence and publisher-scoped VEX. [Policy](v3-risk-evidence.md) · [Exposure](remediation.md#reproduce-exposure-and-plan-database-parity) | Controlled two-organization API, filesystem and export isolation have qualification evidence. Owner IdP and service boundaries, team change procedures and license/lifecycle coverage on the owner’s applications require acceptance. |
| Remediation and PR gates (Renovate, Dependabot, GitHub Code Security) | Eight-ecosystem planner, scoped Renovate runner, commit-scoped SARIF with exact-fix verification, and deployed-snapshot resolution/reopening. [Repository workflow](remediation.md#run-the-scoped-renovate-workflow) · [CI gates](ci.md) | Validate real private PRs, provider permissions, ticket/team synchronization and deployment receipts. A passing PR gate alone cannot close a deployed vulnerability. |

For cloud products, acquire consent and licensed access before sending private inputs. Record each product's tier, version or service date, data sent, and covered ecosystems when executing the owner trial. Record unavailable evidence as unknown. [Owner acceptance](v2-owner-acceptance.md)

### Commit gate against direct Syft and Grype

On December 8, 2026, both paths consumed identical regular Cargo.lock bytes from two local commits, one with regex 1.5.4 and one with the first published fix at 1.5.5. Both used Syft 1.57.2, Grype 0.122.0 and the preseeded catalog built at 06:21:43 UTC (schema v6.1.10). Direct Syft discovered the versioned components. Direct Grype returned exactly GHSA-m5pq-gvj9-9vr8 on 1.5.4 and zero findings on 1.5.5. A.S.E. used the same engines and reached both labelled outcomes. [RustSec fixture label](https://github.com/RustSec/advisory-db/blob/35cac1c5054654c38bccc4e77818412dd03f1f3d/crates/regex/RUSTSEC-2022-0013.md)

| Linux x86-64 workload | Wall time | Maximum RSS |
| --- | ---: | ---: |
| Four direct invocations, Syft followed by Grype for each revision | 7.07 s total | 187,824 KiB |
| A.S.E. comparison introducing 1.5.4, including two SBOMs exported to tar | 12.56 s | 183,336 KiB |
| A.S.E. comparison with 1.5.5 as the repaired candidate | 11.66 s | 191,888 KiB |

The direct arm read lockfiles extracted from the Git objects. The A.S.E. arm read the commit trees, staged regular manifests, verified provider executable hashes, scanned both revisions, and produced a deterministic package/advisory delta with a source manifest URI. The first gate blocked the newly introduced advisory. The repaired candidate and an unchanged vulnerable baseline both passed the new-finding policy. Only the fixed inventory demonstrates the labelled fix. No deployment was observed.

Each row is one host observation during development with shared OS caches and an A.S.E. debug build. GNU time reports elapsed time and maximum RSS for each command. Direct time sums the four sequential commands and the RSS value is their maximum. Measurements exclude Git fixture creation, installation and catalog downloads. The native path requires A.S.E., two configured executable pins, Git objects and a local Grype cache. The direct path requires the two provider executables, input directories and the same cache. Neither arm requires a running database server. This single labelled advisory does not estimate ecosystem-wide detection accuracy.

```sh
python3 rust/qualification/ci.py /absolute/path/to/ase --config /absolute/path/to/providers.toml --benchmark
```

### Open-source binary catalog comparison

The [same-input Syft and Trivy comparison](binary-inventory.md#reproduce-the-syft-and-trivy-comparison)
records label coverage across stripped Go with embedded build metadata,
an ELF package note, nested Maven archives with one and two versions, and
an unlabelled ELF. [CVE Binary Tool's OpenSSL checker](binary-inventory.md#specialized-version-signatures-on-openssl-elf-files)
adds a stripped shared-library candidate where Syft returns only the file
fingerprint. These cases qualify named artifact types and identity sources.
Additional embedded and vendored software, ambiguous signatures, organization
package-risk workflows and deployment-bound non-Go comparisons remain part
of V3-17.

### Deployment-bound Java replay

The same JAR bytes, method references and WALA 1.6.12 analysis harness ran
directly and through A.S.E. on Linux x86-64 with OpenJDK 21. The matching
first-party fixture labels cover an ordinary call path, a method outside the
scoped graph, and an entry-class initializer call. This comparison measures
one invocation per row and excludes fixture setup.

| Fixture method | Result in both arms | Direct harness | A.S.E. |
| --- | --- | ---: | ---: |
| `called` | Reachable through `main` and a bridge | 1.46 s | 1.94 s |
| `unused` | Scoped negative | 1.51 s | 1.56 s |
| `initialized` | Reachable through JVM class initialization | 1.44 s | 1.48 s |

WALA supplies the graph in both arms. A.S.E. verifies signed statements and
stages digest-checked inputs, checks the deployed inventory, and stores a
receipt scoped to its observation. The integrated fixture also verifies
artifact rejection, unsupported layouts, deployment rollback and authenticated
receipt retrieval. These runs do not measure real-advisory coverage or parity
with licensed providers.

```sh
python3 rust/qualification/java_reachability.py /absolute/path/to/ase \
  "$JAVA_HOME/bin/java" "$WALA_LIBS" --compare-wala
```

### OSV-Scanner Rust report interpretation

The upstream v2.7.1
[`GroupInfo.IsCalled` implementation](https://github.com/google/osv-scanner/blob/02f96a40691c2d155fdda799af436e111231e365/pkg/models/results.go#L311-L325)
treats a group without experimental analysis as called for reporting.
A.S.E.'s Rust report inspector requires an explicitly present value for
the **exact advisory ID** to expose the scanner's experimental symbol
signal. The v2.7.1
[upstream comparison fixture](https://github.com/google/osv-scanner/blob/02f96a40691c2d155fdda799af436e111231e365/internal/ci/testdata/vulns/test-vuln-results-b-uncalled.json)
has a crates.io regex 1.5.1 advisory group with no experimental analysis.
The upstream default is called. A.S.E. replayed the report and returned
one exact finding, zero explicit call signals and `dependency_presence`
with unknown reachability. The input SHA-256 was
`bb6899da96fec1d73dc3c1d7831fb28c56dd375c888e5ac810cc72188401a82c`.
See the [replay command](go-reachability.md#inspect-an-osv-scanner-rust-report).

OSV-Scanner supplies advisory matching and experimental Rust symbol
analysis. A.S.E. supplies exact-selector inspection and report hashing.
This comparison measures interpretation of the same report, with no
claim about detection accuracy or native Rust call-path coverage.

## Runtime function provider comparisons

The [release-pair table and replay procedures](function-reachability.md) cover all eight application ecosystems approved for V3-03. The December 12 controlled runs compared each retained provider result to the signed result retrieved from the selected deployment. The external observer supplied function identification. A.S.E. verified signatures, exact deployment and advisory bindings, persistence and policy selection. These are measurements of the tested workflows. They do not estimate sensitivity across untested applications.

| Direct measurement | A.S.E. result on the same inputs |
| --- | --- |
| Callgrind recorded instruction costs in a caller chain ending in gjson.Get or shlex::quote. | The independent Callgrind formatter agreed on all seven Go/Cargo comparisons. Affected and patched calling programs retained the exact path. An unrelated invocation retained unknown. |
| V8 sampled the release-specific lodash template function from JS and TS scripts. phpdbg stopped inside Symfony's mapped method and returned its application backtrace. | Independent V8 precise coverage counted 15,000 calls to the mapped function per positive test and zero on the unrelated inputs. A separate phpdbg run confirmed the PHP method-entry hits. The signed receipts preserved the observed paths and release roles. Unrelated scripts stayed unknown. [Input archives and commands](npm-php-runtime.md) |
| CPython cProfile counted one idna call on the calling input and zero on the unrelated input. Ruby method coverage measured the same counts for Rack. | The CPython profile callback and Ruby TracePoint independently identified the matching call paths. The absence of an event stayed unknown. |
| Mono's method-filtered trace counted one Newtonsoft.Json call on the calling program and zero on the unrelated invocation. Managed runtime metadata identified the release assembly and method. | The full trace supplied the application-to-method path. Current inventory and explicit risk selection fenced each receipt. |
| WALA previously analyzed the signed Jackson deployment from original and byte-identical rebuilt JARs. | The retained Java comparison includes a model-scoped negative. The original signed evidence remains authoritative within that test scope. |

SQLite, PostgreSQL, MySQL and MariaDB each exercised receipt selection, authorization, rollback, dashboard display and risk evaluation. Patched releases retained their method reachability while remaining ineligible for affected-release risk selection. Earlier lockfile and binary identification comparisons continue to describe their own inputs and costs. No licensed vendor entitlement was used for the function trials. The owner can supply an entitled export for O5.
