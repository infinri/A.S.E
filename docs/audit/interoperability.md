# Scanner and intelligence interoperability audit

December 16, 2026. The comparison starts from the workspace's pre-audit executable and uses the same fixtures and provider versions on both sides. The audit builds on the existing working tree and reuses its providers, dependency set and migration ledger. Fixture results describe the specific advisory, release, input, and provider version under test.

## Measured changes

| Controlled case | Before | After | Expected evidence retained |
| --- | ---: | ---: | --- |
| OSV-eligible selectors in a same-name npm workspace | 5 | 3 | Three legitimate registry selectors. The private root and linked workspace remain in the graph. |
| Irrelevant Grype findings on that workspace | 7 | 0 | Changing the actual registry dependency from lodash 4.17.21 to 4.17.20 restores exactly one match for GHSA-35jh-r3h4-6jhm, even with the same private package name and version. |
| Duplicate workspace advisory from Syft's versionless link | 1 | 0 | The graph retains the versioned local component. |
| Runtime edges misclassified as development in that fixture | 1 | 0 | The broader lockfile fixture retains 15 selectors, 11 dependency edges and three development edges. |
| Cross-provider correlation rows | 5 | 3 | All three expected exposure groups, four raw OSV rows and ten raw Grype rows. The comparison reports two source disagreements. |
| Duplicate Grype rollback checks for the same exact exposure | 2 | 1 | One tracked occurrence and both raw finding locations. |
| Change entries in an OSV notification with two agreeing aliases and a second affected version | 3 | 2 | Both affected versions, all provider IDs, and one delivery. Provider-specific occurrence watermarks are preserved. |
| Package-behavior owner deliveries across six controlled targets | 4 | 2 | Both qualifying deployed exposures. The two removed alerts were development-only or explicitly excluded. All matching records remain reviewable. |
| Semgrep positive outcomes on missing, empty, or mismatched rule-package associations | 3 | 0 | The correctly associated positive stays positive. |
| SPDX affected and patched inputs reaching the pinned Grype scanner | 0 of 2 | 2 of 2 | One selected lodash advisory on the affected release, zero on the patched release, with the original SPDX bytes preserved. |
| Saved finding sample builds across two deliveries with the same evidence | 2 | 1 | Both deliveries receive the same scope-limited sample. A different change set triggers a new sample. |
| OSV evaluations published when one combined worker's Grype executable is unavailable | 0 | 1 | OSV assesses its already-saved matches. The worker reports the Grype failure and schedules retry. |

Provider replays compare the baseline and corrected executables. The notification change-entry, saved-sample and partial-worker baselines come from the previous code paths. Regression fixtures verify their corrected outcomes.

The correlation fixture fixes its expected groups before replay. Exact version, qualified identity, scan observation, evidence revision, match type, and positive applicability determine corroboration. A package with a different version, a fork qualifier, or an indirect/CPE-only match remains independently visible. The comparison records conflicting fixed versions and an OSV withdrawal alongside an active Grype match. Portfolio alias evidence is bound to the exact package and observation, and grouped rows retain links to their source evidence. Agreeing same-version OSV aliases share one disclosure entry. Changes with different severity or published fixes retain distinct entries. Grype summaries and OSV urgent alerts retain their own routing and evidence requirements.

## Integration findings

### Discovery and advisory matching

| Integration | Contribution and qualified coverage | Boundaries |
| --- | --- | --- |
| Local enrollment and declared infrastructure | Two marker-based fixture projects enrolled. Replay enrolled zero. Product/version and CPE-only fixtures were inventoried with explicit OSV ineligibility. | A product label or CPE alone establishes inventory identity or a selector for a compatible provider. Applicability and deployment still need evidence. |
| Syft 1.57.2 | Covered directories, files, OCI archives, and Maven/JAR, RPM ELF-note and Go binary metadata fixtures. Passed an eight-selector npm/Cargo monorepo and a fingerprint-only binary case. | Coverage follows available catalogers and artifact evidence. General fingerprint-to-package identification remains unqualified. |
| Native npm and shrinkwrap discovery | Resolved installed-copy graph edges, private workspace identities, production/development overlap, and patched/vulnerable registry packages in the same-name fixture. | Workspace and local links remain graph evidence. Legacy shrinkwrap takes precedence in its project directory. Unresolved installed paths remain unresolved. |
| Native Composer and Pipenv discovery | Preserved exact locked versions and development groups alongside Syft inventory. Composer retained declared root and locked-package edges. | Composer virtual providers and platform resolution remain outside the graph. Pipenv inventory provides groups without per-package dependency edges. Unpinned VCS entries lack matchable selectors. |
| GitHub catalog and asynchronous SPDX SBOM | Live Octokit catalog returned 71 entries. The live rest.js SBOM contained 1,770 components and declared provenance. Controlled TLS verified polling, credential scope, and download isolation. Grype now accepts the exported SPDX path. | Results depend on dependency graph coverage and the remote export completing. Repository tokens stay on the authorized API. |
| GitLab, Bitbucket and Azure DevOps | Live catalog paging produced 100, 100, and one entry respectively. Controlled TLS verified separately scoped access and default-branch committed SBOM acquisition. | Catalog counts describe a page at the time of the run. Absent committed SBOMs require an authorized fallback. |
| Generic HTTPS Git, libgit2 and Gitoxide | Controlled private Git and hosted fallback verified scoped Git acquisition, immutable commit provenance and manifest-only handoff to Syft. The repository's own Cargo.lock produced 345 eligible registry selectors. | Bounded shallow Git acquisition skips symlinks, submodules and executable manifest entries. Maven inheritance and transitive resolution remain unqualified. |
| Docker Hub, OCI registries and OCI archives | Live Alpine page returned 100 tags. Controlled OCI referrers, digest and size verification, and Syft fallback passed. | Tag listing discovers candidates. Digest selection binds the artifact. Issuer signatures, multi-platform indexing and unsupported layer formats require separate handling. |
| CycloneDX and SPDX 2.3 import | Both feed normalized identity and provenance to OSV and Grype. SPDX now keeps scope unknown if another parent uses the same component through an unscoped edge. | Raw documents remain the source evidence. Version conflicts, missing coordinates and unsupported relationships affect coverage independently. |
| CVE Binary Tool and Trivy | Binary Tool provides optional hash-pinned OpenSSL signature evidence. Trivy is a qualification comparator for Java inventory. | This audit exercised A.S.E.'s native binary and Syft paths. The optional Binary Tool/OpenSSL and Trivy comparison inputs were unavailable. |
| OSV API and metadata | Matching and metadata qualification passed for affected and patched npm, PyPI, Maven, Cargo, Packagist, Go, NuGet and RubyGems selectors. Retains withdrawal, alias, revision and package-specific CVSS evidence. | Exact eligible registry PURLs are required. Match upload, advisory lookup and remediation remain consent-gated. A stale revision or an equal-version or downgrade candidate cannot supply an actionable saved fix. |
| Grype 0.122.0 | Offline advisory matching on CycloneDX and SPDX. The pinned native catalog qualified affected and patched dpkg fixtures for Debian 12 and Ubuntu 22.04 and 24.04. Live OSV and Grype remediation and rollback contracts also passed across all eight application ecosystems. | The preseeded catalog, package identity and match details determine coverage. Distribution remediation retains its CycloneDX and exact deployment requirements. Unchanged current selections can reuse results only with the same verified provider and catalog. |
| CISA KEV and mirror | Catalog membership and known ransomware evidence contribute to urgency. A validated complete catalog distinguishes a listed CVE from a CVE missing from the catalog. The live public fixture confirmed KEV membership and a published EPSS score. | Unavailable catalogs keep membership unknown. Catalog absence describes the catalog. |
| FIRST EPSS | Bounded queries enrich unique CVEs. A batch missing a score now records partial coverage. An unavailable lookup and an empty valid result have distinct statuses. | An individual score estimates probability. A missing score stays unknown. Scheduled assessments may repeat feed requests across targets. |

Provider behavior was checked against official format and feed references. [Anchore scan targets](https://oss.anchore.com/docs/guides/vulnerability/scan-targets/) · [CycloneDX scope](https://www.cyclonedx.org/docs/1.7/json/) · [FIRST EPSS data](https://www.first.org/epss/data) · [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

### Reachability, policy and delivery

| Integration | Contribution and qualified coverage | Boundaries |
| --- | --- | --- |
| Dependency graph | Declared relationships provide a bounded dependency path. Dependency scope propagates to OSV evaluations, advisory samples, Grype triage and package-behavior review. | Scope and a declared path are separate from deployment proof and observed function calls. Mixed and uncertain scope remain visible and eligible for review. |
| govulncheck | Static Go source-symbol evidence binds the vulnerable frame to an exact module, version and advisory. The pinned govulncheck v1.9.0 replay found three affected gjson matches including one called symbol, zero on the patched release, and unknown for module-only evidence. Policy replays cover bound and mismatched packages. | Binary symbol presence, package-only evidence, and an absent finding stay unknown. |
| OSV-Scanner Rust inspection | Saved Rust package and vulnerability-function metadata provide source evidence at the named package version. | Presence and function metadata support investigation. A separate runtime or suitable call analysis supplies a reachability conclusion. |
| Semgrep Supply Chain | A fresh Semgrep OSS 1.166.0 replay covered seven lockfile ecosystems and eight source languages, including patched and lockfile-only outcomes. Controlled positives require the exact rule-to-package association and any reported rule ecosystem must agree. | Pattern evidence stays at source scope. It supplies no deployment or complete runtime path proof. |
| WALA Java static analysis and signed attribution | Direct WALA and A.S.E. agreed on a reachable method call and static initializer, and on a scoped-negative unused method. The signed deployment fixture covered exact bytecode identity, unsupported and mismatched evidence, rollback and authenticated API access. | Reflection, dynamic dispatch and classpath limits bound the result. A scoped static negative has different semantics from a runtime non-observation. |
| Runtime collectors | Callgrind for Go and Cargo, V8 stacks for npm JavaScript and TypeScript, CPython profiles for PyPI, phpdbg for Packagist, Mono for NuGet, and MRI TracePoint for RubyGems all feed the signed deployed function evidence contract. This audit passed 24 signed call/unrelated cases across original idna, lodash, Symfony, shlex, and Rack releases. Independent checks used cProfile, direct V8 coverage, a phpdbg breakpoint, Callgrind output, and direct Ruby coverage. | Coverage depends on workload, analysis mode, signed byte identity and upstream attribution. A patched version can call the same function; affected-release attribution still gates the vulnerability priority. |
| Signed VEX, portfolio and business rules | Reviewed deployment evidence, exact package binding and role-scoped policy can promote a finding. The signed VEX, selected observation, sibling-version and exception contracts exercise these boundaries. | An unbound, expired, missing, or ambiguous review leaves its signal unapplied or unknown. |
| GuardDog and OpenSSF Package Analysis | GuardDog reports source and metadata rule signals. OpenSSF keeps normalized, exact release and phase-specific behavior counts. GuardDog 3.2.0 returned one and zero selected rule matches in the paired npm metadata fixtures. Six original OpenSSF receipts and scoped review fixtures exercised exact-release correlation. | A heuristic signal or receipt is evidence for review. Source gaps and missing phases stay unknown. Exact deployed matches are checked again at delivery time for development or exclusion scope. |
| Advisory and package-behavior outboxes | SQLite and server contracts cover exact owner routes, thresholds, change-only delivery, lease/retry, and exceptions. A network-isolated fixture accepted four advisory and four verified-remediation deliveries across Slack, Teams, HTTPS and SMTP. It verified stable retry identity after restart and reclaim after lease expiry. | Local Slack fixtures checked grouped triage, change-only content, authorized evaluation links and quiet unchanged scan rounds. Hosted notification and issue delivery was outside this audit. |
| CI, Renovate and verified remediation | The CI fixture passed offline exact-commit comparison, SARIF attribution, an unchanged input, and an unknown revision. Renovate uses vetted same-package forward fixes. Remediation links affected and patched deployments, and retains verified history through rollback. | Provider fix assertions alone supply candidate evidence. Distribution, package, version, observation and catalog checks govern verification. |

Fresh Mono CLR tracing, Go Callgrind collection, OSV-Scanner native experimental Rust analysis, licensed Semgrep transitive analysis, Trivy and CVE Binary Tool comparisons remain open. The runtime and provider documentation records the supported input and prior qualification for those paths. [Runtime release matrix](../rebuild/function-reachability.md) · [Java provider contract](../rebuild/go-reachability.md) · [Package behavior](../rebuild/package-behavior.md)


## Verification and reproduction

- Locked Rust build, formatting, all-target Clippy with warnings denied, and 194 passing default Rust tests. The ignored tests were run separately where qualified provider inputs or server fixtures were available. Linux x86-64 was the host used for this audit.
- SQLite lifecycle, package behavior and outbox contracts. Software intelligence changes were also exercised by the handbook database qualification against disposable TLS PostgreSQL 17.12, MySQL 8.4.10 and MariaDB 11.8.9. Each server ran eight Rust contracts, followed by package behavior, monitoring lifecycle and portable transfer. Cached patch tags replaced the handbook script's floating image tags.
- The lockfile fixture defines the expected selector and edge counts independently of either binary. The original vendor releases and named advisory IDs define the affected and patched expectations. Provider qualification compares that one advisory on both releases even when the patched release has unrelated matches.
- Windows and non-x86-64 native execution, hosted notification delivery, and the provider paths listed above remain unverified on this revision. Fleet-wide changes in false-positive rate and traffic volume require representative production measurements. The numbers in this report come from controlled runs.

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
bash qualification/database_contracts.sh
cargo test --locked --test cli correlates_pinned_osv_and_grype_snapshots_offline
cargo test --locked --bin ase live_osv_distinguishes_affected_and_fixed_versions -- --ignored
python3 qualification/lockfile_discovery.py "$ASE" --before "$BASELINE" \
  --syft "$SYFT" --syft-sha256 "$SYFT_SHA256" \
  --grype "$GRYPE" --grype-sha256 "$GRYPE_SHA256" --grype-db-cache "$GRYPE_CACHE"
python3 qualification/package_behavior.py "$ASE"
```

The provider versions and input pairs are documented with the corresponding reproduction steps. [Technology coverage](../rebuild/technology-coverage.md) · [Correlation](../rebuild/correlation.md) · [CI](../rebuild/ci.md) · [Database and development checks](../rebuild/development-testing.md)
