# A.S.E. production engineering audit

[Scanner and intelligence interoperability audit](interoperability.md) · [External application product qualification](product-capability.md)

[December 22 V2 functional acceptance audit](functional-acceptance-2026-12.md) · [December 23 final candidate record](../rebuild/v2-candidate.md)

## Executive summary

The review started at master commit `12cb3f9894cb9baba5d24d6fea7020cb6732bd91`, which matched the remote master ref. The initial inventory covered 303 tracked files: 178 production and operational inputs, 61 supporting files and 64 exclusions. Release packaging and operator-facing evidence collectors live under `qualification/` and are included. Dedicated qualification programs, fixture builders, benchmarks and regression tests are excluded from cleanup.

The largest measured improvements were in SQLite catalog registration and concurrent API responsiveness during launcher verification. The SQLite fix costs about 400 KiB on the measured database. A separate dashboard fix prevents a local policy file from being sent after its target or session changes. The API now distinguishes a missing target from a storage failure during inventory import. The resulting code still has substantial policy, transport and backend-specific logic. Test results and measurements below apply to the named revisions and fixtures.

No critical or high-severity finding was confirmed. Medium findings cover stale dashboard submission, database lookup cost, event-loop blocking, misleading error and CI outcomes, live-contract workflow selection, and incorrect guidance on upload credentials. Low findings cover graph bounds, repeated validation and queries, module responsibilities and documentation drift. Detailed registers give the evidence, causes, disposition and affected paths.

| Register | Contents |
| --- | --- |
| [Findings register](findings.md) | Severity, implementation, verification and open performance limitation |
| [Application findings](application.md) | Six findings, per-file caller and failure-path review, retained duplication, independent review and health contention experiment |
| [Persistence findings](persistence.md) | Query plans, transactions, recovery, data transfer, leases, SQLite migration and live server checks |
| [Operations findings](operations.md) | Frontend, deployment, packaging, CI and operator documentation |
| [Production inventory](current/inventory.tsv) | Current file disposition, nonblank production line counts, findings and verification |
| [Baseline inventory](baseline/inventory.tsv) | Classification before implementation, including all excluded files |
| [Historical per-file line counts](file-line-counts-2026-12.md) | Baseline and draft PR measurements with physical and production line counts |
| [Paired storage benchmark data](storage-performance-2026-12-23.json) | Constrained SQLite runs and legacy-format upgrade control |
| [Exact candidate package manifest](v2-rc1-linux-x86_64-manifest.json) | Linux x86-64 bundle, lockfile and SBOM digests |
| [Duplication ledger](duplication.md) | Dispositions for 406 repeated four-line windows in 135 groups and structural comparisons |
| [Measurements and verification](verification.md) | Before/after measurements, release methodology, commands and test coverage |
| [December 16 release performance audit](performance-2026-12.md) | Four database engines, the Infinri resource profile, and the Portfolio Overview optimization |
| [December 22 API tail latency investigation](api-tail-2026-12.md) | Mixed API traffic during assessment and the limits of the measured latency target |
| [December 22 V2 capacity qualification](capacity-2026-12.md) | Isolated resource tiers, assessment queue, scanner I/O and concurrent HTTP capacity |
| [Portfolio Overview optimization](portfolio-optimization-2026-12.md) | Projection and caching impact during assessments and dashboard startup |
| [Portfolio Overview reliability](portfolio-reliability-2026-12.md) | Correctness and interactive performance with 100 projects and assessment traffic |
| [December 22 recovery drills](recovery-drills-2026-12.md) | Worker, scanner, catalog and delivery recovery on disposable fixtures |
| [December 22 V2 reliability qualification](reliability-2026-12.md) | Sustained 1 vCPU workload, recovery drills and persistence checks |
| [V2 Portfolio scalability follow-up](scalability-followup-2026-12.md) | 100-project latency, dashboard admission, projection validation and deferred endurance |
| [V2 storage audit](storage-2026-12.md) | Workspace cleanup, database growth, catalog refresh and deployment storage |
| [Architecture diagrams](architecture.md) | Entry points, database adapters, inventory and vulnerability processing, worker and delivery lifecycles |

**COL-01, medium.** The shipped Go and Cargo collector compared entire executable or archive pairs using two `read_bytes()` calls. NuGet, npm and Composer also materialized whole members alongside their installed copies. Native and managed collectors now compare bounded file or archive streams. NuGet stages the verified DLL using a streamed copy. Limits on supported formats, complete-file-set validation, content equality and package checks still apply. Independent tests checked equal, truncated, extended and changed content across chunk boundaries. Two equal, sparse 64 MiB files required 134,222,299 bytes of peak Python allocations before the change and 533,622 afterward (CPython tracemalloc, 11 comparisons per implementation). These values describe the comparison, not the peak memory of an entire collector process.

## Removal ledger

| Removed or moved | Safety evidence |
| --- | --- |
| Two local digest predicate definitions and two inline copies | All four implementations accepted 64 ASCII hexadecimal digits with either case. Their production callers now share `input::is_sha256_hex`. Lowercase-only formats retain their own validation. |
| Per-byte signature string formatting | The existing hex dependency produces the same lowercase encoding without per-byte string allocation. |
| Five inline bearer-token syntax checks | One crate-private predicate owns length and visible ASCII checks. Identity, destination scope and distinctness remain at their respective call sites. |
| Repeated latest-evaluation report, scan and generation queries | Concrete SQLx adapters share static read definitions while retaining backend placeholders, ordering, projection and row handling. See persistence register for adapter details. |
| Second derivation of package registry identity on import | Both serialized hash inputs reuse the result for the same package. The input fields and order are unchanged. |
| Whole-buffer file comparisons in collectors | Bounded comparison reads both streams through EOF. Existing independent authentication of artifacts is preserved. |
| Middleware, deployment assessment, dashboard rendering and outbox bodies moved to dedicated functions or modules | These are relocations. HTTP routes, package-behavior operation names, backend lease checks and renderer events remain reachable. See independent review in application register. |

No crate, migration, provider, supported platform, shell launcher or public CLI command was removed. No blanket warning suppression was added.

## Measurement conventions

The TSV metrics record nonblank physical lines, including comments and configuration. The totals include the lockfile and operational data. The audit reports and their tables are excluded from application metrics. Rust test sections were identified from syntax attributes and macro bodies. The test-section table also lists excluded fixture routines in mixed Python collectors. Branch estimates count Rust function entry plus decisions, match arms, short-circuit operators and error propagation. A coarse estimate can flag a function for review; it does not measure its cognitive complexity. Explicit crate-root references supplement the dependency and responsibility review. They omit implicit and relative references. Cargo dependency resolution across targets is in [cargo-dependencies.tsv](cargo-dependencies.tsv).

Four-line duplication windows use stripped, nonblank lines, exclude test sections and require more than 70 bytes per window. Counts include overlapping matches, SQL migrations and repeated declarations. They are not a percentage of duplicated business logic. Raw locations, source function spans and embedded-test ranges are available under [baseline](baseline/) and [current](current/).

## Engineering decisions and limits

Keep the current binary entry point and typed database adapters. The entry point already delegates parsing and dispatch; backend-specific SQL implements meaningful transaction and locking differences. Preserve the operator-visible CLIs around optional Python, PHP, Java, Ruby and provider tooling. Keep dedicated policy functions when a unified abstraction would mix different evidence or consent requirements.

The largest remaining Rust function is `risk_policy::Activation::apply`, with separate cases for distinct evidence and deployment scopes. The CLI advisory dispatcher has the largest measured branch count. These remain maintenance costs. The audit covered production responsibilities and concrete failure cases. Full semantic equivalence for every path, every possible upstream response, every database query plan, external tracker or identity tenant, and every native service supervisor has not been established. The Linux workload results are not fleet-wide performance predictions.
