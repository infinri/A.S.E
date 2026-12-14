# Persistence audit

At baseline `12cb3f9894cb9baba5d24d6fea7020cb6732bd91`, the storage scope contained 26 Rust source files (including the facade), four SQL projections and 43 historical migration files. The file inventory records production line counts and test exclusions. The candidate adds an outbox module and SQLite migration 0018.

## Findings and resolutions

| ID | Severity | Location | Evidence, cause and disposition |
|---|---|---|---|
| DB-01 | Medium | `store/bulk.rs::register_sources`, SQLite | SQLite joined each catalog entry to an unindexed source column. With 12,001 existing targets and 1,000 inputs the plan was a virtual-table scan followed by `SCAN t LEFT-JOIN`. Added nonunique index `targets_source_lookup` in migration 0018. The same query now performs `SEARCH t USING COVERING INDEX targets_source_lookup (source=?)`. The index permits existing targets that share a source. |
| DB-02 | Low | `store/package_behavior.rs` | Evidence import, assessment, API/CLI projections and outbox claim SQL lived in one module. Moved delivery listing, queueing, route eligibility and lease acquisition into `store/package_behavior/outbox.rs`. Preview and queue still call the same live assessment, and claim revalidates the owner, current observation, exception and review state. Compared the entire extracted block to baseline, including its regression test. Only the visibility of two items changed within the block. |
| DB-03 | Low | `AdvisoryStore::latest_evaluation_report` | Three sets of adapter queries read the latest evaluation report, latest OSV scan ID and evaluation generation. The latter two also have direct adapter callers. Consolidated these reads with the static `advisory_reads!` macro, retaining concrete methods, PostgreSQL numbered parameters, question-mark parameters, and their original row and null handling. Removed the duplicated query bodies. All three operate on the pool outside a transaction. |
| DB-04 | Low | `store/package_behavior.rs::import` | Constructing the normalized package registry key twice allocated the same strings twice for a single import. Compute it once and serialize it in the same two inputs. Package behavior fixtures exercise duplicate and related evidence receipts. |

The API target lookup also changed as part of the application review. Its storage method preserves the SQLx error type through the context added for a missing target.

## Responsibility and failure-path review

| Files under `src/` | What was traced |
|---|---|
| `store.rs`, `store/targets.rs` | Target registration and optional schedule or declaration share a transaction. Snapshot metadata reads exclude raw bytes. Import binds immutable bytes to their digest, records provenance, then publishes the target head. SQLite serializes schema upgrades with a write lock. |
| `store/mysql.rs`, `store/postgres.rs` | TLS connection options, credential-safe connection errors, migration serialization, generated IDs, UTC timestamps, same-target lock acquisition and snapshot publication. MySQL and MariaDB share one InnoDB adapter. |
| `store/advisory.rs`, `store/lifecycle.rs`, `store/mysql/advisory.rs`, `store/postgres/advisory.rs` | Traced latest scan selection, evaluation generation, superseding scans, selected observation, route publication and occurrence state changes. Failure to insert a current evaluation stops publication. Absence applies only to successful exact package selectors. |
| `store/schedule.rs`, `store/mysql/schedule.rs`, `store/postgres/schedule.rs` | Traced selection-generation checks, generation and expiry fences, permission predicates and backoff. SQLite uses one write statement to claim a schedule. Servers use row locking. MySQL evaluates the next due date before updating the previous failure count. |
| `store/notifications.rs`, `store/mysql/notifications.rs`, `store/postgres/notifications.rs` | Traced manual enqueue, route watermarks, last-attempt recovery and lease finalization. Delivery completion compares the ID, key, state, attempt and expiry. PostgreSQL uses locked candidates. MySQL and MariaDB select bounded IDs first to avoid lock contention from filtered scans. |
| `store/remediation.rs`, `store/mysql/remediation.rs`, `store/postgres/remediation.rs` | Traced fixed scan, affected observation, selected inventory and optional Grype cross-check through episode insertion and reopening. The target write transaction also updates notification watermarks. |
| `store/exceptions.rs`, `store/mysql/exceptions.rs`, `store/postgres/exceptions.rs` | Traced duration and printable audit fields, occurrence ownership, active-exception exclusion and fenced revocation. Server transactions acquire the target lock before checking. |
| `store/mysql_occurrences.sql`, `store/postgres_occurrences.sql`, `store/sqlite_occurrences.sql`, `store/server_current_evaluation.sql` | Compared latest remediation and active exception projections, clock representations and current-scan predicates with the lifecycle and ticket queries. MySQL converts binary identity columns for SQLx string decoding. |
| `store/portable.rs` | Checked table order, identity bumping, null markers, column types, binary preservation and destination emptiness locks. A mismatch aborts the destination transaction. The table roster matches the 17 populated business tables in the transfer fixture. |
| `store/api_audit.rs`, `store/exposure.rs`, `store/java_reachability.rs` | Traced journal outcomes to a single unfinished intent, bounded cursor reads, historical/current/resolved exposure classification, deployment-scoped evidence insertion and selector matching on pinned reads. |
| `store/package_behavior.rs`, `store/package_behavior/outbox.rs` | Reviewed idempotent evidence insert, bounded immutable membership cache, paged correlation, decision history, route preview and enqueue, conditional claim and terminal handling. Read-time ownership and exception decisions remain live. |
| `store/bulk.rs` | Traced page normalization, same-page duplicates, existing-source matching, ownership preservation, empty input and concurrent registrations. SQLite takes an immediate transaction, PostgreSQL uses a table lock and InnoDB a bounded session lock. |

## Migration and duplication dispositions

- **Inventory and provenance**. SQLite 0001 through 0003 and server 0001 through 0002 use backend-specific identity and snapshot references. SQLite 0003 fills observation IDs for legacy snapshots and scans. Its digest-based head is also used by the portable transfer mapping.
- **Lifecycle, exceptions, schedules and notifications**. SQLite 0004 through 0009 and server 0002 through 0005 contain repeated state constraints and history columns. SQLx verifies historical migration checksums. Retain all versions independently. SQLite and PostgreSQL partial indexes and MySQL composite indexes serve different planner and storage requirements.
- **Remediation and workers**. SQLite 0010 through 0013 and server 0006 through 0009 preserve historical episode IDs, optional cross-checks, default OSV permissions and selection generations. The nullable refresh timestamp preserves unknown legacy refresh time.
- **Audit, package behavior and Java evidence**. SQLite 0014 through 0017 and server 0010 through 0013 add audit intent history, normalized receipts, outbox rows, selector digests and operational lookup indexes. Transfer excludes engine-generated columns while preserving application identifiers and evidence bytes.
- **New SQLite index**. Before adding 0018 the production schema had no target source index. No SQLx count or doctor check hardcodes version 17. PostgreSQL 18.1 used a hash join and scanned the 12,000-target relation once for the same batch shape. Its observed warm query took 2.39 ms, including input construction. Server migrations did not change.
- **Adapter SQL**. Kept the separate target import writes for conflict handling, UTC formatting and row locks. Kept the separate source eligibility, schedule claiming, expiration and routing SQL for clock, lock and bind semantics. Kept separate remediation watermark deletes for SQLite JSON iteration, PostgreSQL arrays and MySQL chunked binary binds. The common remediation insert predicate and occurrence-to-package recurrence rules already have shared implementations.
- **Read projections**. PostgreSQL lateral joins, SQLite scalar subqueries and MySQL text conversions remain local to the three occurrence projections. The shared server evaluation fragment uses its snapshot-ID joins. SQLite uses target and digest. Metadata-only inventory reads and the query that includes the SBOM share joins while selecting distinct projections. In particular MySQL import readback and selected-head read repeat the same snapshot field list, including digest and UTC conversions. They use different FROM clauses and different predicates and return types. The short static projection remains a maintenance duplication. Sharing it would require another SQL fragment or extending the `snapshot_reads!` macro to both query contexts. The inventory and transfer contracts check digest, provenance and timestamp handling.

## Verification and limits

The SQLite upgrade rehearsal created 12,001 targets at version 17, preserved a backup and upgraded using the candidate executable. Version 18 retained all target IDs and 12,000 distinct sources, including the duplicate. Restoring the backup to a different path allowed the prior binary to read the identical target list. The prior executable rejects the newer migration ledger. A binary rollback therefore needs the matching pre-upgrade backup.

The server runs used isolated databases, loopback and verified TLS. They exercised scheduled rematching, local publication, live deployment policy, correlation, advisory persistence, outbox competition and retries, reopening and the CLI inventory contract. Each contract started on its own database. Additional CLI fixtures exercised a populated 17-table transfer, bulk registration, authenticated audit and package behavior. These runs cover the selected engine versions. They do not establish planner efficiency for every production query, cross-server failover guarantees, or the behavior of every supported server release. A separate release-binary run passed all six permutations of the three servers between an initial SQLite copy and a final SQLite destination. Each permutation started with fresh databases. All twelve directed pairs were covered. For each copy the fixture verified the 17-table row count and hash manifest, original IDs, binary and case-sensitive evidence, and the generated ID floor.

### Release benchmark

Each process ran `ase --database fixture.db add-batch page.json --owner ops` on a fresh copy of its database. Both versions received the same sorted page of 1,000 canonical GitHub source strings. The database started with 12,001 targets, 12,000 distinct source strings and 500 page matches. Seventeen paired runs alternated which executable went first. Each invocation created exactly 500 targets, preserved the 500 existing matches and assigned the requested owner only to the 500 new targets. Every result passed SQLite integrity and foreign-key checks.

| Metric | Baseline | Candidate |
|---|---:|---:|
| Process wall time, median | 1,535.73 ms | 15.90 ms |
| Process wall time, nearest-rank P95 | 3,893.59 ms | 57.96 ms |
| Process user + system CPU time, median | 1,525.71 ms | 11.59 ms |
| Database bytes after batch | 1,261,568 | 1,671,168 |

The index cost 409,600 bytes on this fixture. The time includes process startup, schema check, transaction and JSON response. Database copies and integrity checks ran outside the timer. With 17 observations, nearest-rank P95 is the slowest observation. Host load and filesystem caching affect the absolute latency. The baseline executable SHA-256 was `a875ea9894113c5c24b69d273b6a7ccf3a103b0d737d305b37c73dc94ab4d8b8`; the candidate was `b1a3d5860f0cfd25c6cc2a50038ec42fa698710fb570aad583afd03c8705bdae`.

### Server results

| Engine | Verified TLS contracts | Additional fixtures |
|---|---:|---|
| PostgreSQL 18.1 | 8 passed | Package behavior, catalog batch, populated transfer, authenticated API audit |
| MySQL 8.4.10 | 8 passed | Package behavior, catalog batch, populated transfer, authenticated API audit |
| MariaDB 11.8.9 | 8 passed | Package behavior, catalog batch, populated transfer, authenticated API audit |

The Linux runs used `cargo test --locked --no-run --message-format=json` to identify the unit and integration executables, then `--ignored --exact` for the engine-specific tests and the shared live deployment policy test. The PostgreSQL CLI inventory contract used a database-level repeatable-read default. Test application profiles enforced verified TLS. The CLI fixtures were `qualification/package_behavior.py`, `tests/fixtures/catalog_batch.py`, `tests/fixtures/database_transfer.py` and `qualification/api_audit.py`. Every fixture that required empty databases received its own.

A separate Linux fault injection capped the candidate process's maximum file size at 8,192 bytes above the populated SQLite database and attempted a deployed import of 2,000 components. The CLI returned exit 1 and SQLite extended I/O error 778. After reopening, the old head, selection generation, snapshots and provenance matched their pre-import values. Both integrity and foreign-key checks passed. The same import under normal file limits succeeded and published generation 2. This exercised a failed write and retry, without filling the host filesystem.

The release binary also passed `qualification/database_outage.py` on PostgreSQL 17.12, MySQL 8.4.10 and MariaDB 11.8.9. Each isolated fixture stopped its SQL server after the HTTPS receiver accepted the first payload but before completion was persisted. After restart, the row remained leased, no early retry occurred, and the second attempt after expiry delivered an identical payload and idempotency key. Final state was delivered, with two attempts.

### Server catalog-registration investigation

On 12,000 existing targets and a page of 1,000 canonical sources with 500 matches, MySQL 8.4.10 used a hash join and MariaDB 11.8.9 used a block nested-loop join. Five warm candidate-selection calls including container client startup took median 90 ms and 1,323 ms respectively. MariaDB catalog registration at this scale remains a performance limitation. A prefix index on 191 source characters and a collation-aware equality prefilter reduced MariaDB to 74 ms, but both engines rejected that comparison with error 1267 on a preexisting source column using utf8mb4_unicode_ci and a different default JSON_TABLE collation. Testing only a binary comparison avoided error 1267 but regressed MySQL to 2,114 ms. A binary set difference ran quickly on those two versions, but EXCEPT would raise the MySQL 8.0 minimum. The existing byte-exact query remains in both adapters. [MySQL 8.0 set operation compatibility](https://dev.mysql.com/doc/refman/8.0/en/set-operations.html)

After commit `ff77d05` consolidated the three advisory reads, fresh test executables passed all 24 selected live SQL contracts. All three servers also passed the package behavior, concurrent batch registration, 17-table round trip and authenticated API audit fixtures again. Format and locked all-target strict Clippy checks passed. The six-permutation transfer matrix, outage tests and timing figures above were run before that final read-only refactor.
