# Measurements and verification

Baseline `12cb3f9894cb9baba5d24d6fea7020cb6732bd91`. Final production and operator-guide revision `ff77d05db682a944d016ff75291b20e0c444fca8`. Subsequent audit-only commits carry the report and review evidence.

| Metric | Before | After | Difference |
| --- | ---: | ---: | ---: |
| Production and operational files | 178 | 181 | +3 |
| Nonblank production and operational lines | 31,444 | 31,512 | +68 |
| Nonblank production lines in largest Rust module (api.rs) | 998 | 820 | -178 |
| Largest Rust function, physical lines | 266 | 211 | -55 |
| Largest dashboard function, physical lines | 232 | 160 | -72 |
| Raw repeated four-line windows | 411 | 406 | -5 |
| Cyclomatic sum across measured source files | 5,850 | 5,851 | +1 |
| Cognitive sum across measured source files | 2,589 | 2,600 | +11 |
| Direct crates including Windows-only dependency | 37 | 37 | 0 |
| Stripped Linux release binary, bytes | 29,672,448 | 29,699,584 | +27,136 |
| Warm executable startup median ms | 2.363 | 2.328 | -0.035 |
| Warm executable startup p95 ms | 2.964 | 3.088 | +0.124 |
| Idle worker, single run-due process median ms | 4.154 | 3.707 | -0.447 |
| Idle worker, single run-due process p95 ms | 5.249 | 4.55 | -0.699 |
| Authenticated session, one client median ms | 0.118 | 0.12 | +0.002 |
| Authenticated session, one client p95 ms | 0.135 | 0.19 | +0.055 |
| Authenticated session, four concurrent clients median ms | 0.503 | 0.491 | -0.012 |
| Authenticated session, four concurrent clients p95 ms | 0.861 | 0.795 | -0.066 |
| Cold executable pages, median ms | 9.452 | 10.231 | +0.779 |
| Cold executable pages, p95 ms | 10.033 | 10.778 | +0.745 |
| 10 components, first import, median ms | 6.088 | 5.997 | -0.091 |
| 10 components, first import, max rss kib | 17,708 | 18,288 | +580 |
| 10 components, repeat import, median ms | 4.475 | 4.718 | +0.243 |
| 10 components, repeat import, max rss kib | 17,708 | 18,288 | +580 |
| 1,000 components, first import, median ms | 12.916 | 12.921 | +0.005 |
| 1,000 components, first import, max rss kib | 22,116 | 21,864 | -252 |
| 1,000 components, repeat import, median ms | 11.01 | 11.289 | +0.279 |
| 1,000 components, repeat import, max rss kib | 22,256 | 21,884 | -372 |
| 10,000 components, first import, median ms | 72.928 | 82.493 | +9.565 |
| 10,000 components, first import, max rss kib | 87,052 | 86,708 | -344 |
| 10,000 components, repeat import, median ms | 69.079 | 77.249 | +8.17 |
| 10,000 components, repeat import, max rss kib | 87,072 | 86,836 | -236 |
| SQLite catalog batch median ms (indexed workload) | 1,535.73 | 15.9 | -1,519.83 |
| Database file after catalog batch, bytes | 1,261,568 | 1,671,168 | +409,600 |
| Idle worker positioned reads, calls | 12 | 12 | 0 |
| Idle worker positioned reads, bytes | 34,452 | 34,452 | 0 |

## Method

- The baseline and candidate came from clean local clones, using the native release builder, the locked dependency graph and Rust 1.100.1. The Cargo release manifest contains the executable target, source revision, SBOM and archive hashes. Both bundles were verified with a disposable Ed25519 key. The upgrade fixture rejected changed archives and signatures, preserved the original inventory and restored the prior database for rollback.
- The startup test launched a new process for each of 31 samples. The cold-page test used 21 invocations per dedicated executable copy after fsync and POSIX_FADV_DONTNEED on that file. Shared libraries and other host caches remained warm. On the idle worker path, each run started against initialized SQLite storage with zero jobs and local-provider permission. A separate single-process strace run observed no successful network connect or positioned write. Syscall bytes are not a SQL query count.
- API latency includes creating a loopback HTTP connection, authenticating and reading the complete session response. The single-client run measured 101 requests after warm-up. Four clients issued 100 requests in total. P95 uses nearest rank. The [application register](application.md) separately measures a session request competing with a 128 MiB health-check hash.
- `bench/inventory.py` ran eleven first and eleven repeated imports for each component count, with one fresh target per pair. Its process measurements include CLI startup and SQLite operations. The memory column is maximum process RSS. All timings came from one shared Linux host. Small changes, including slower cases, lack isolated-host replication or confidence intervals.
- The [persistence register](persistence.md) records the separately measured SQLite migration experiment, CPU time, database size, engine versions, source query plans and candidate alternatives. Wire bytes per query and application-wide SQL counts were not instrumented.
- rust-code-analysis 0.0.25 measured Rust, JavaScript, Java and Python with the inventoried test lines blanked to preserve source locations. Its output is in the two complexity tables. Aggregates include file-level spaces and closures and reflect parser support, including limitations with Rust macros. The separate Rust function table uses tree-sitter-rust 0.24.2 and a different explicit branch estimate. Neither number estimates dead-code LOC. No unused runtime dependency or wholly dead production module was confirmed.

## Verification evidence

| Verification | Command or evidence | Outcome |
| --- | --- | --- |
| Formatting, compilation, lints | `cargo fmt --all -- --check`, `cargo check --locked --all-targets`, `cargo clippy --locked --all-targets -- -D warnings` | Passed on Linux with pinned toolchain |
| Default Rust suites | `cargo test --locked` | 138 unit and 25 integration tests passed. Cargo marked 38 ignored by default. Separate contract and native runs cover selected ignored tests. |
| CLI and API contract surface | Recursively compared all 84 command help pages from the two release executables and 34 router declarations | Identical public help and route declarations. The corrected import storage-failure status is covered by integration test. |
| Database contracts | Eight verified-TLS contracts each on PostgreSQL, MySQL and MariaDB, plus SQLite tests and all twelve directed transfers | Passed; see persistence register for backup, interrupted write and outage recovery |
| Operational and dashboard paths | Graph CLI/API, package-behavior TLS transport and dashboard, organization isolation, package layout, Java attribution, CPython and npm/Composer identity fixtures | See operations and application registers for the exact tested paths |
| Packaging and recovery | `qualification/release.py build` and `qualification/signed_upgrade.py` against both exact Linux release bundles | Passed, including negative signature and archive verification |
| Hosted verification | [Baseline run](https://github.com/infinri/A.S.E/actions/runs/49324135352) and [draft PR checks](https://github.com/infinri/A.S.E/pull/83/checks) | Baseline passed. PR checks track the review head and include platform, database and container workflows. |

The report records bounded test outcomes. Native Intel macOS packaging, live customer identity and tracker services, all upstream releases, complete runtime query counts, and exhaustive fault injection remain unverified. Production credentials and customer data were unnecessary for these runs.

The historical SQLx migrations remain byte-identical to baseline. The change adds one SQLite migration. The archive at the final production revision has SHA-256 `b8af032f3e819ef5dbcbfa13cdabbb8bddbe3daeec57e20afef4d61094b52954`, and its Linux executable has SHA-256 `55fa849a07806af5f997d063e74eedfa8992553e4ab0c124d06575b1db82c4fb`. No release artifact was published.
