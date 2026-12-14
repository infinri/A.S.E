# A.S.E. architectural refactoring

[Pull request 84](https://github.com/infinri/A.S.E/pull/84) contains five implementation commits touching 57 paths. The largest reduction is in persistence and lifecycle handling, where seven consumers now use one pagination rule and all three SQLx adapters share snapshot lookup, schedule operations and remediation reopening. No released migration changed.

## Scope and revisions

The baseline was fetched from master at `1e198a41a7b54ec6a5a5fa80eeceea80a06f7477`. The implementation is `d1e46d7d533df89fa528ea5cd4bf8b0291fd6118`. There were no open PRs at baseline. The non-ancestor remote branch `codex/ase-v2-audit-evidence` contained audit scripts and workflows outside the changed paths. Production work used a separate worktree because the original checkout contained untracked files.

The inventory accounts for 329 tracked baseline paths and 330 candidate paths. It includes native code, SQL, frontend assets, packaged collectors, service definitions, manifests and CI. The lockfile is generated and counted separately. Qualified fixtures and embedded test functions are excluded from production LOC. All 181 candidate production paths have a disposition in the [file coverage register](coverage.tsv). Metrics and logs are supplied separately from production source.

## Before and after architecture

Both revisions are a single Rust binary with Clap and Axum entry points, an embedded dashboard, a scheduled worker and typed SQLx adapters. MySQL and MariaDB share the MySQL adapter. The shared code remains at the boundary that owns its behavior.

```mermaid
flowchart LR
  CLI[CLI] --> Dispatch[Database dispatch then inventory command dispatch]
  Browser[Dashboard forms with individual submit handling] --> API[Axum API]
  Dispatch --> Domain[Inventory and evaluation]
  API --> Domain
  Worker[Scheduled worker] --> Domain
  Domain --> Proxy[OSV forwarding methods]
  Proxy --> OSV[OSV implementation]
  Domain --> Adapters[SQLite / PostgreSQL / MySQL and MariaDB]
  Adapters --> Copies[Per-adapter reads, schedule and reopen rules]
  Collectors[Collector families and packaging] --> Digests[Local integrity implementations]
```

```mermaid
flowchart LR
  CLI[CLI] --> Dispatch[Database dispatch]
  Browser[Dashboard forms] --> Submit[Shared target submit handling]
  Submit --> API[Axum API]
  Dispatch --> Domain[Inventory and evaluation]
  API --> Domain
  Worker[Scheduled worker] --> Domain
  Domain --> Identity[Inventory package identity and Grype finding selection]
  Domain --> OSV[OSV implements AdvisoryProvider]
  Domain --> Rules[Shared persistence operations]
  Rules --> Adapters[Typed SQLite / PostgreSQL / MySQL and MariaDB adapters]
  Collectors[Collector families and packaging] --> Digests[Artifact integrity]
```

## Engineering metrics

| Measure | Before | After |
|---|---:|---:|
| Production and operational nonblank lines | 28,441 | 28,221 |
| Production and operational files | 180 | 181 |
| Test and qualification nonblank lines, including embedded tests | 16,011 | 16,009 |
| Documentation and supporting text, excluding historical audit | 6,043 | 6,043 |
| Distinct duplicated four-line windows | 406 | 370 |
| Measured cyclomatic sum | 5,851 | 5,774 |
| Measured cognitive sum | 2,600 | 2,533 |
| Maximum Rust control nesting | 8 | 8 |
| Rust source function declarations, including parsable macro bodies | 678 | 674 |
| Rust single-call body candidates, syntax heuristic | 103 | 98 |
| Explicit Rust traits | 3 | 3 |
| Explicit trait implementations outside macro expansions | 11 | 10 |
| Direct Cargo dependencies including Windows-only dependencies | 37 | 37 |
| SQLx adapter families | 3 | 3 |
| Release binary, Linux x86-64, bytes | 29,699,632 | 29,685,808 |
| Dependency-cached release build, seconds | 34.12 | 35.96 |

Production fell by 220 nonblank lines (0.77%). The raw Git diff added 760 and removed 978 physical lines, including embedded tests, blank lines and relocated implementations. The new file is the Python artifact-integrity module. Forty-two baseline duplicate windows disappeared and six candidate windows became duplicated. These windows overlap, so their counts cannot be interpreted as independent business rules.

Measured cyclomatic and cognitive values cover Rust, JavaScript, Python and Java files recognized by rust-code-analysis. The separate Rust function inventory also finds declarations inside parsable macro bodies. Standard derives, expanded implementations and dynamic calls make syntactic counts approximations. No whole production module or direct dependency was deleted. No unreachable function was deleted solely on a default-build warning. Examples of eliminated delegation are the OSV forwards, the Grype evaluate wrapper and the second inventory command dispatch. Deriving the SQLite driver default displaced the handwritten database default implementation.

Cargo metadata yielded 344 resolved packages including A.S.E., 904 non-development dependency edges and zero cyclic components in that graph. Every direct dependency had a source reference by crate spelling. Clippy and the supported configurations provide additional evidence. The explicit Rust module reference graph still contains cycles, including inventory/SPDX conversion and domain/store relationships. Its scanner records literal crate paths and does not resolve grouped imports, re-exports or macros. The graph is descriptive, not a complete Rust name resolver.

## Consolidation register

LOC is allocated once per changed file. Where multiple rules share a file, the figure belongs to the batch. The [consolidation register](consolidations.tsv) identifies the original locations, canonical symbols, migrated callers, tests and exact file membership.

| Batch | Production LOC change | Ownership decision |
|---|---:|---|
| Persistence and lifecycle | -116 | Shared lookahead cursor, schedule operations, snapshot lookup, notification validation, typed dispatch and remediation reopening |
| Package identity and evidence | -30 | Inventory owns registry naming. Grype owns exact finding selection. Deployment evidence owns revision validation. Fixed-size hex decoding uses the existing hex dependency. |
| Dashboard | -29 | One target-form binding handles pending state and stale errors. Reachability actions share their request builder. |
| Provider and transport | -17 | OSV implements the provider trait directly. Four clients share HTTPS defaults and retain individual timeouts. |
| CLI and configuration | -16 | Each inventory command dispatches once. Migration checks use the configured driver. |
| API and gateway | -9 | One cursor check preserves existing HTTP errors. Gateway groups and subjects use the same identifier grammar. |
| Collectors and release | -3 | One Python module owns streamed digest, byte equality and the three evidence digests. Packaging and verification share archive naming. |

The store module, inventory module and Grype report gained lines where they took ownership of previously duplicated operations. Python collector imports and the new module add packaging surface but eliminate implementations maintained by separate collector families. Other increases come from explicit result construction, shared owner methods or imports. No runtime or deployment dependency was added.

## Performance

The same host ran 21 repetitions per archive size using the locked release builds. Values are process medians in milliseconds. RSS is the maximum first-import process RSS in KiB.

| Components | First import, before / after | Reimport, before / after | RSS, before / after |
|---:|---:|---:|---:|
| 10 | 7.003 / 6.386 | 5.346 / 4.740 | 18,164 / 17,840 |
| 1,000 | 14.234 / 13.706 | 11.961 / 11.623 | 21,856 / 22,108 |
| 10,000 | 83.188 / 82.092 | 78.305 / 73.315 | 86,792 / 87,416 |

Loopback median session latency was 0.138 / 0.127 ms for one client and 0.528 / 0.516 ms for four clients. Idle run-due process latency was 4.086 / 3.972 ms. A single paired application rebuild took 1.84 s longer. These host samples describe the measured workloads. They give no statistical bound on production throughput, long-running memory or build time.

## Verification

- Rust 1.100.1 ran `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo build --release --locked` and `cargo test --locked`. On both revisions, 138 unit and 25 integration tests passed. The default suite marked 38 tests ignored. Four baseline socket tests initially failed in the sandbox and passed with loopback access. The package declares no selectable Cargo features.
- Each of PostgreSQL 18.7, MySQL 8.4.10 and MariaDB 11.8.9 passed eight explicitly invoked ignored contracts plus populated database transfer, package behavior, catalog registration and API audit fixtures. SQLite was exercised by the default suite and independently by the transfer fixtures. All six permutations of the three server families passed migration chains against SQLite. Each checked 17 populated tables, rollback after interruption, overwrite refusal and subsequent generated IDs. Local Docker could not start its shim. The MySQL-family tests used isolated user namespaces with cached server images.
- Compared the help output of all 84 CLI command paths byte for byte. The candidate read the baseline inventory and recorded new work. After restoring the backup, the baseline executable reopened it with the original provenance and inventory.
- `qualification/api_audit.py`, `organizations.py`, `package_behavior.py` and `ticket_sync_test.py` exercised authorization, isolation, audit outcomes, behavior evidence and ticket bindings. JavaScript navigation, headless Chrome submission, Python collector identity, native archive layouts, signed release verification and Java attribution replay passed. The native collector regression passed on both revisions with real Go, Cargo, NuGet, Valgrind and Mono. The WALA adapter compiled with cached JDK and WALA jars. The Linux archive checks exercised installed JS and PHP traces.
- A dated OSV query of all 343 Cargo.lock registry coordinates returned one pre-existing informational unmaintained-crate advisory for chrono 0.4.45. The lockfile is identical across revisions. Migrating date libraries affects serialized time and risk-policy contracts and falls outside a dependency-preserving refactor. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)

## Second pass and remaining complexity

Repeat inventory, clone detection and complexity measurement used both source revisions. Post-consolidation review found an additional Java attribution SHA-256 implementation, replaced in commit ce88993, and remaining OSV selector parsing, consolidated in d1e46d7. The remaining windows include SQLx bind chains and boilerplate imports, different transaction guards, and separate deployment and collector schemas. File-level decisions accompany the metrics. The largest new textual windows were inspected alongside their callers. A shared macro for a single target-registration statement was rejected because it would hide dialect-specific SQL and row types.

- SQLx needs distinct row types, placeholders, native ID creation, collation, lease semantics and locking. Single-statement adapters retain these differences in view. A runtime SQL translator would expand the dispatch surface and obscure transaction checks.
- The scheduler distinguishes lease loss, partial success, retry, stale selection and allowed network actions. A single generic retry loop could change delivery or disclosure behavior.
- The risk-policy evaluator remains the largest measured function at 207 lines, down from 211. The graph analyzer remains at 189. Their typed status transitions, authorization and per-evidence checks have different failure semantics. Mechanical splitting offered no shared implementation.
- AdvisoryProvider and tracker Transport retain deterministic offline test seams. The doctor Reader has typed database implementations. Domain/store module cycles remain secondary to the task-specific data contracts. Normalized file windows and syntax heuristics cannot prove semantic minimality or absence of dead code on every dynamic path.
- Native Python, Ruby, Java and PowerShell components retain package-runtime, classpath or OS integration responsibilities that cannot be moved into Rust without changing their installed dependencies. Legacy operator launchers remain supported standalone entry points.
- Production credentials and live customer services were not used. Test fixtures exercise the relevant interface contracts. Native platform outcomes are recorded separately below.

## Reproducing the measurements

[Detailed metrics](metrics.md) lists the language and subsystem totals, file/function rankings, embedded exclusions and reproducible production LOC calculation. The evidence bundle contains both inventories, excluded source ranges, top-30 file/function lists, language and subsystem deltas, per-file coverage, complexity measurements, duplicate-window IDs, contract logs and measurement scripts. From a checkout of each revision, run `bash metrics.sh OUTPUT` using the scripts from the bundle, then run `python3 complexity.py . OUTPUT /path/to/rust-code-analysis-cli`, `python3 line_classes.py . OUTPUT` and `python3 windows.py . OUTPUT`. The parser scripts require Python, tree-sitter, the Rust, JavaScript, Ruby and Java grammars, and networkx. The paired build used the same temporary source path and dependency cache and recompiled the application each time. Inventory timing used `python3 bench/inventory.py EXE --repeats 21 --components N` for each listed size. Native runtime checks used local non-production identities and isolated databases.

## Hosted qualification and implementation history

The hosted [PR checks](https://github.com/infinri/A.S.E/actions/runs/49341924108), [database contracts](https://github.com/infinri/A.S.E/actions/runs/49341923899) and [Compose smoke test](https://github.com/infinri/A.S.E/actions/runs/49341924049) passed on the production implementation. The [full release matrix](https://github.com/infinri/A.S.E/actions/runs/49341944500) records platform-specific packaging, native service installation, signed upgrade and restore results for that revision. Its configured runners are Linux x86-64, Linux ARM64, Apple silicon macOS and Windows x86-64. Intel macOS has a separate release process documented in the repository.

| Commit | Implemented change |
|---|---|
| `0f4338a` | Dashboard submission and reachability requests |
| `df65c8e` | Packaged artifact integrity and native archive naming |
| `ce88993` | Java attribution replay uses the shared digest |
| `072cbf4` | API cursor, parsed inventory response and gateway identifier checks |
| `d1e46d7` | Coordinated CLI, domain, provider and database changes |

This report and its tables are outside the production LOC calculation. The package manifest explicitly selects its guides, so the refactoring report is excluded from native release archives.
