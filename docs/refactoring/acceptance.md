# Architectural refactoring acceptance follow-up

## Baseline reconciliation

The two reported baselines count the same production inputs after one classification adjustment. The production audit counted the generated `Cargo.lock` as operational input. The architecture assignment explicitly excluded generated files. The lockfile contains 3,415 physical lines, of which 3,071 are nonblank. It is byte-identical across all revisions below.

| Revision | Source of comparison | Production and operational files | Nonblank source | With generated lockfile |
| --- | --- | ---: | ---: | ---: |
| `12cb3f9894cb9baba5d24d6fea7020cb6732bd91` | First audit baseline | 177 | 28,373 | 31,444 |
| `ff77d05db682a944d016ff75291b20e0c444fca8` | First audit production head | 180 | 28,441 | 31,512 |
| `1e198a41a7b54ec6a5a5fa80eeceea80a06f7477` | PR 83 merge and PR 84 baseline | 180 | 28,441 | 31,512 |
| `83e46ed9bce51ec37627d8aa2772376364ac3cb6` | PR 84 head | 181 | 28,221 | 31,292 |
| `fb57a945a484b7ad85aa74c97eac07f026667a73` | PR 84 merge and follow-up baseline, identical tree | 181 | 28,221 | 31,292 |
| `987e9e904c1409faa6197ed2ca18576f7dee91b9` | Dashboard, Java and packaging batch | 181 | 28,214 | 31,285 |
| `128fc959265646a24471b57d3664d36edac0146a` | Follow-up production head | 181 | 28,262 | 31,333 |

`12cb3f9..ff77d05` added 68 nonblank production lines. The three new paths are `src/api/access.rs`, `src/store/package_behavior/outbox.rs` and `migrations/0018_targets_source_lookup.sql`. The first two include relocated responsibilities. The migration adds the SQLite source lookup index. The old audit counted 178 and 181 production and operational files because those totals included the lockfile. `ff77d05..1e198a4` adds only 23 historical audit files. `1e198a4..83e46ed` adds one production file, `qualification/artifact_integrity.py`, and four supporting refactoring records. The candidate from this follow-up adds no production paths.

Counts start with each Git tree's tracked path set. Split blobs into physical lines, count each line containing a non-whitespace byte, and include comments and operational data. Include shipped Rust and Python, Java, Ruby, PowerShell, extensionless launchers, CSS, JavaScript, HTML, the textual SVG mark, Cargo.toml, build scripts, SQL, store reference data, package and service definitions, and CI workflows. The collector list in `qualification/package.py` determines which qualification files ship. Release, packaging, CI scope and Java attribution tools are also operational. Exclude dedicated test files and fixtures, bench, qualification-only programs, contributor templates, documentation, historical audit records, binary images and the generated lockfile. Remove the inclusive ranges for Rust test-only attributes and Python fixture routines from mixed production files. The inventories and range lists in the evidence archive enumerate included and excluded paths. The original audit inventories and PR 84 file counts remain independently available in the repository. [First audit measurements](../audit/verification.md) · [PR 84 measurement appendix](metrics.md)

## What changed

| Consolidation | Previous implementations and migrated callers | Canonical implementation and preserved distinction |
| --- | --- | --- |
| Snapshot observation and readback, `128fc95` | SQLite, PostgreSQL and MySQL-family `import_inventory_in` and selected snapshot reads | `record_observation!` and `snapshot_columns!` in `src/store.rs`. Each adapter keeps its conflict clause, casts, timestamp format, lock and head key. Metadata-only reads omit the raw SBOM. |
| Evaluation publication, `128fc95` | All three `record_evaluation` report and routing gates. SQLite and MySQL-family match and absence loops | `lifecycle::validate_report`, `EvaluationEvidence::routing` and `occurrence_updates!`. PostgreSQL retains array-based statements. Reopening, outbox routing and commit retain their sequence. |
| Package-behavior dispatch, `128fc95` | `package_behavior::on_database!` and nine operation wrappers used by import, list, decide, correlate, assess, show and the outbox | Reuse `with_store!`. `registry_key` uses inventory's existing qualified name and borrows unchanged fields. MySQL owner comparison remains bytewise. |
| Scan freshness and advisory authority, `128fc95` | Independent flag checks in evaluation, correlation, Grype, remediation, plan and schedule. CVE/GHSA checks in enrichment, SSVC, policy, correlation and remediation | `StoredScan::is_current`, `providers::{is_cve,is_ghsa,is_cross_provider_id}` and `Advisory::identifiers`. Authority and exact package, provider and observation constraints remain in each caller. SQL still fences live state. |
| Inventory and provider identity, `128fc95` | CycloneDX and SPDX normalization, subject traversal in graph/VEX/license/risk/package behavior, and Go release comparison in CI, OSV and Renovate | `normalize_package_identity`, `Inventory::components_including_subject` and inventory's Go version helper. SPDX conflicting references, CycloneDX ranges, scan-specific subject eligibility and signed Go evidence remain distinct. |
| Function evidence routing, `128fc95` | `show`, `Analysis::validate` and `for_policy` repeated parsing or mapped ecosystem to authority | `function_reachability::provider_for` selects the provider. Reuse the parsed coordinate. Java, Go, OSV and Semgrep maintain distinct artifact and evidence requirements. |
| Runtime and credentials, `128fc95` | `store::read_inventory` opened a configured backend and then called scan and inventory code. Discovery, ticket, ticket sync and OSV repeated the same printable ASCII check. Worker cloned destination names every batch. | CLI owns parsed reads for graph, VEX and inventory policy. Runtime opens existing stores without migration. `input::is_visible_ascii` owns bounded syntax and each caller retains limits and scope. `notify::deliver` borrows destination names. |
| Catalog response, `128fc95` | GitHub, Bitbucket, Azure, GitLab and Docker Hub constructed the same numbered envelope independently. Enrollment converted the allocated JSON array back into strings. | `discovery_sources::CatalogPage` constructs one numbered shape and an OCI tag-cursor shape. Enrollment moves the strings into bulk registration. The same public keys, nulls and cursor validation apply. |
| Dashboard, `987e9e9` | `button`, `onTargetSubmit`, `registerForm` and `behaviorReview` each managed disabled state and errors | The shared action handler manages pending state and messages. Each action still owns its event, target, generation and receipt checks. |
| Collector output, `987e9e9` | Native and managed collector-specific JSON writers in Go/Cargo Callgrind, NuGet Mono, npm and Composer | `artifact_integrity.write_evidence` writes the common analysis envelope and digests. Each collector still owns ecosystem release selection, installed artifact identity and profiler workflow. |
| Packaging and Java, `987e9e9` | `prepare` and `release.build` separately hashed the same private staged archive. `AseWala.visitManifestClasspath` repeatedly scanned the visited prefix. `writeRuntimeView` allocated a digest header per class. | Reuse the staged checksum in the signed statement and common executable membership in ZIP/TAR. Java tracks the visited prefix length and reuses the header buffer. Signature verification rehashes the archive and class ordering and digest format are preserved. |

## Architecture and abstractions

```mermaid
flowchart LR
    CLI[CLI graph, VEX and policy] --> Runtime[Runtime backend selection]
    CLI --> Inventory[Inventory parser and normalized identity]
    API[Axum routes and middleware] --> Inventory
    Worker[Schedule and notification worker] --> Store[Borrowed typed advisory store]
    CLI --> Store
    API --> Store
    Runtime --> Store
    Store --> Contracts[Shared snapshot and evaluation rules]
    Contracts --> SQLite[(SQLite)]
    Contracts --> PG[(PostgreSQL)]
    Contracts --> MY[(MySQL and MariaDB)]
    Catalog[Hosted and OCI catalogs] --> CLI
    Catalog --> Enrollment[Typed enrollment page]
    Collectors[Native and managed collectors] --> Writer[Shared evidence writer]
```

[PR 84's before-and-after diagrams](README.md) document the first architecture batch. This follow-up removes the persistence-to-scan dependency in parsed CLI reads and the enrollment JSON round trip. Collapsing domain and persistence references further would require extracting shared data contracts and checking legacy readers.

- **Traits and implementations.** `AdvisoryProvider` has one production implementation, `Osv`. Keep the offline scripted seam for scheduling and provider tests without a live disclosure. `ticket_sync::tracker::Transport` has one production implementation on reqwest's `Client` and a scripted test implementation for GitHub, Jira and Linear identity and transition behavior. `doctor::operations::Reader` has three statically expanded implementations with a common query shape and a MySQL cast boundary. These traits declare no supertraits. `inspect_connection` combines SQLx's external `Migrate` trait and `Reader` to keep the ledger and health reads on the same connection.
- **Generics and wrappers.** Removed redundant `Into<AdvisoryStore>` parameters where every caller already used the typed store, including notification, schedule configuration and selected scan/evaluation/remediation calls. `Database` owns pools and `AdvisoryStore` borrows them without allocating. `Principal` distinguishes the authenticated identity in Axum extensions. `RemoteStatus` and `Conflict` carry distinct downcastable failure types. Both server adapters now expose a small non-migrating constructor so the runtime need not construct private pool fields. The normalized clone inventory identifies that remaining matched shape.
- **Dynamic dispatch and ownership.** `profile::table` uses the TOML library's `dyn TableLike` for editable table representations. The MySQL pool hook boxes the future required by SQLx. Axum's `App` shares initialized pools and immutable settings through `Arc`; `RequestConfig` shares parsed configuration per request. `cached_profile` synchronizes blocking readers across file replacements. `MatchCache` bounds immutable digest membership and releases its mutex before awaits. The request semaphore bounds concurrency. Keeping these distinctions makes the authorization and isolation checks explicit.
- **Macros, builders and adapters.** Remove the duplicate package-behavior dispatch macro. Keep the remaining typed query macros where they eliminate an entire repeated query, rule or bind sequence while preserving dialect literals. `QueryBuilder` handles repeated bound placeholders. reqwest builder call sites keep different proxy, redirect, timeout and TLS policies. The notification `PreparedDestination` separates SMTP from bounded HTTPS. These contracts do not justify an added application factory, manager or repository trait.
- **Control flow and allocation.** CLI's one-use scan persistence wrapper is inlined at its only caller. API health directly returns its infallible JSON type. Grype's blocking stage receives its owned SBOM buffer instead of copying it. CI retains a copy because it also uses the original bytes. The Java reader binds the digest as a byte slice. Worker profile reads preserve live configuration and credential changes. Scheduler refresh, scanning, publication, retry and lease-loss paths retain separate guards.

The symbol inventory records declarations with enclosing symbols, visibility and lexical reference locations. Its companion lists tuple wrappers, generic declarations, macro definitions, shared ownership, boxed/dynamic references, builders, indirect layer names and simple call bodies. Lexical uses are candidates for tracing. They include name collisions and comments, omit generated and dynamic calls, and do not certify reachability or dead code.

## Original assignment trace

| Original section | Investigation, disposition and evidence |
| --- | --- |
| 1–4 Mission, principles, scope and compatibility | Work targets authoritative rules, static ownership and duplicate removal on the complete tracked production path set. The change spans Rust, SQL embedded in Rust, Java, Python and JavaScript. Incumbent supported configuration, release and migration inputs are compared by Git. CLI, API, database and deployment evidence is revision-specific. |
| 5 Baseline | All original baselines reconciled above. The evidence data includes file and symbol counts, language and subsystem totals, largest files and functions, nesting, dependency references, duplicate candidates, binary size, cached build time, latency and RSS. The resolution graph and first architecture comparison are in PR 84's report and bundle. |
| 6 and 9 Semantic duplication and shared functions | The consolidation table names participating symbols and canonical owners. The review compares credential grammar across transport and enrichment, package identity across formats, scan authority across six domains, persistence across engines, and collector analysis across runtimes. Remaining distinctions are documented below. |
| 7 Dead code and dependencies | Checked Rust lints, tracked entry points and direct dependency spellings. Removed superseded predicates, the dispatch macro, intermediate JSON conversion and one-use CLI delegation. No production dependency or module removed. Dynamic use still requires manual checks, including configured launchers, shell service commands and platform-specific code. |
| 8 and 12 Abstraction and responsibility | Inventory and named dispositions above. `runtime::Database` owns pool selection, CLI calls inventory parsing, store owns observation persistence and router middleware retains authentication and audit-before-write behavior. The baseline and final reference graphs are approximate and keep other cycles visible. |
| 10 Database architecture | Compared three typed adapters across four supported engines. Shared inventory and lifecycle persistence while preserving native conflict syntax, placeholders, locks, collations and migration history. Execute the named verified-TLS contracts and fixtures for the candidate. |
| 11 and 13 Control flow and idiomatic Rust | Checked `run_advisory`, `authorize`, `run_due`, `Activation::apply` and provider/reachability paths against security, failure and lease ordering. Simplified one-use forwarding, ownership, version comparison, state guards and parser reuse. Maximum expression nesting still measures eight. |
| 14 Frontend | Traced form, current receipt and stale-response ownership, request generation, CSS and HTML hooks. Shared pending and error behavior and compared baseline/candidate headless DOM behavior. Existing target and dashboard visual structure retained. |
| 15–16 Collectors and operations | Compared collector families, Java evidence, archive builds, installation supervisors and worker polls. Shared the evidence envelope and package checksum, and simplified Java traversal and worker destination ownership. Separate operating-system service semantics and collector runtime dependencies remain. |
| 17 Mandatory second pass | Using PR 84 as the baseline exposed the observation, evaluation, catalog, provider and collector issues above. Reran the declaration, abstraction, clone and complexity inventories on the follow-up. The new paired server constructors, prior remediation read adapters and two CLI wrapper-shaped bodies are the full matches under the documented normalized Rust heuristic. |
| 18–19 Execution and metrics | Two implementation commits plus this acceptance record. Windows and complexity are triage measures. Rust grew by 48 nonblank lines. The largest increases define provider identity in one module, share static SQL projections, make catalog results typed and expose the existing non-migrating reader boundary. Operations dropped seven lines. No test lines enter these sums. |
| 20–21 Verification and deliverables | Inspect the commit-specific results below, the consolidated evidence archive, and PR 84's historic compatibility receipts. The archive provides the exact tracked paths, excluded ranges, commands, benchmark data, inventories and per-subsystem symbol decisions. |
| 22–23 Definition of done | Implemented and committed the verified clusters above. Exhaustive caller tracing, equivalence for every retained cluster and complete platform qualification require the outstanding work listed below. |

## Follow-up measurements

| Measure | PR 84 baseline | Follow-up |
| --- | ---: | ---: |
| Production nonblank lines | 28,221 | 28,262 |
| Distinct matching four-line windows | 370 | 354 |
| Cyclomatic sum | 5,774 | 5,767 |
| Cognitive sum | 2,533 | 2,489 |
| Maximum Rust control nesting | 8 | 8 |
| Direct Cargo dependencies | 37 | 37 |
| Stripped Linux x86-64 binary, bytes | 29,685,808 | 29,610,032 |
| 10,000 components, first import median ms | 78.674 | 79.623 |
| 10,000 components, repeat import median ms | 74.774 | 76.783 |
| 10,000 components, first-import max RSS KiB | 87,212 | 86,872 |

Each import sample used a fresh SQLite target and 11 repetitions per size. Single-host results include process startup. The candidate import medians were slower at 1,000 and 10,000 components. This run does not isolate parser or SQL timing or establish statistical significance. The candidate dependency-cached release build took 35.76 seconds. The baseline's historical measurement took 35.96 seconds under a separate run.

## Remaining opportunities and acceptance limits

- `Activation::uses_portfolio` and `apply` parse policy independently. A prepared policy could share that work. Per-binding malformed-policy behavior and portfolio scope need explicit regression cases for that change. The longest policy and graph paths still have substantial control flow.
- Several scan projections and active-exception predicates remain similar across backends. PostgreSQL arrays and lateral queries, MariaDB lock ordering, MySQL bytewise credentials and owners, and SQLite's digest-keyed heads have direct compatibility constraints. Follow-up extraction should target an exact predicate or projection with live contracts.
- `behavior::run` and `package_observations::run` share the CLI read/print shape. Their evidence parsers and authority differ. `Store::remediation_candidate` and its PostgreSQL counterpart already use `candidate_sql!` and keep concrete row decoding. The remaining server constructor match protects backend pool ownership and preserves no-migration startup.
- Worker, API and installer profile loads have different lifecycles and error contracts. A shared cross-process cache would change the time at which policy and credential replacements take effect. SMTP, generic webhooks and hosted tracker requests maintain different protocol and response boundaries.
- The first manual review and this follow-up establish concrete decisions for the named clusters. The full symbol and abstraction inventories supply the search space. Per-symbol, resolved call graphs, all cross-language semantic equivalences, every live customer integration and fleet-wide performance are unverified. The acceptance report does not mark those requirements complete.

## Verification at the production head

Rust 1.100.1 ran formatting, all-target check and clippy with warnings denied, the release build and the default test suites. All 138 unit tests and 25 integration tests passed. The 84 CLI help pages match byte for byte. The default run marks 38 tests ignored. Explicit fixtures and hosted workflows have separate evidence. Cargo.toml, Cargo.lock, workflow definitions and all historic migrations are byte-identical to PR 84.

Linux release fixtures passed graph, inventory policy, scoped OCI and numbered repository catalog pagination, profile/worker permissions, API audit and organization isolation. The evidence includes two real Syft/Grype paths, SQLite store tests, verified-TLS server contracts and Go/Cargo/NuGet native collector cases, headless dashboard comparison and Java/WALA validation. PR 84's platform results remain associated with its original revisions. The follow-up's hosted and long-running checks are tracked independently in its draft PR.
