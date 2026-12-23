# A.S.E. V2 storage audit

December 23, 2026. Baseline `dab5f31`, compared with the storage candidate on local fixture workloads. The targeted 1 vCPU and 2 GiB replay found no reproducible material performance regression. [Reproduction and operations](../rebuild/storage-management.md)

## Workspace cleanup

| Scope | Allocated bytes | Notes |
| --- | ---: | --- |
| December 22 pre-cleanup checkout | 199,430,000,000 approximately | Earlier 211 GB figure used a different inventory boundary. |
| December 22 filesystem recovery | 151,807,934,464 | All 36 listed Grype payloads and 11 listed SQLite replay files were removed. The 36 Grype payloads accounted for 139,610,165,248 bytes. |
| December 23 checkout before catalog retirement | 49,240,649,728 | Includes A.S.E. runtime, evidence, build output and Git. |
| December 23 checkout after catalog retirement | 41,532,645,376 | Both approved Grype payloads were removed, freeing 7,708,004,352 allocated bytes. |

The live laptop deployment accounted for 4.21 GB, including 3.85 GB of catalog, 187.7 MB of pinned provider executables, 135.5 MB of SQLite files and 34.0 MB of backups. The checkout's Rust build directory accounted for 3.40 GB. Most remaining workspace storage serves development, release or qualification. The earlier cleanup verification archive occupies 1.62 GB. The remaining audited SQLite files include distinct results, native and portable recovery tests, or small dependency fixtures.

Both retired payloads matched SHA-256 `5f1284a08bd88e00bf13d7016c043ac87a34bb5b19815638d755703955829db8`. The retained payload is under `var/state/ase-deployment-bench.hTwvyP/output/catalog/catalog/6/`. The preflight checked open handles and active Docker bind mounts. The retained payload passed a postflight checksum check. Run-specific metadata, logs and recovery evidence were kept. The two original paths and the retained path are recorded in `var/state/storage-cleanup-evidence-2026-12-22/catalog-retirement-2026-12-23.tsv`.

The copies came from qualification launchers that isolated page residency for cold trials and gave refresh tests a private writer. The filesystem allocated a full copy for those trials. Ordinary qualification can now use a pinned read-only seed. A successful cold trial can retire its verified duplicate automatically while keeping the original residency measurement and import metadata. In the shared-mode smoke, two scheduled assessments reused scan and evaluation 1 and kept 39 retrievable findings. The entire run directory occupied 475,136 allocated bytes. An independent offline test ran two Grype processes against the same read-only mount. Both returned the same four finding keys, and the catalog inode, size, modification time and directory listing matched before and after.

## Production storage model

A.S.E. already keys inventory snapshots by project and content digest, stores observations separately and points each project at its selected inventory. Repeated scheduled scans of unchanged inventory against the same Grype catalog reuse saved scan and evaluation IDs. A changed catalog or inventory creates a new assessment tied to the evidence available at that time. Current occurrences, history, verification and notification watermarks refer to those records. The storage audit kept those references and historical reports. Explicit scans, changed catalog observations, terminal delivery records and audited mutations can still add rows.

Inventory was the largest avoidable encoding cost. In the archived 100-project seed, raw inventories occupied 91,750,520 bytes across 100 snapshots. New compressible inventories use bounded lossless zlib through the existing dependency. Exact raw exports, digests, isolation and portable comparison continue to use the original bytes. Small or incompressible blobs, older rows, advisories, evaluations and external evidence retain their existing representation. The new migrations are additive. Repacking into a fresh destination through the portable transfer can compact legacy data with a verified rollback copy.

Project purge removes project-owned evidence transactionally and fences active leases. The durable purge ID and audit receipt remain, and organization-wide package evidence stays available to other projects. Backups and external exports follow their own retention schedules. SQLite and server engines can hold deleted pages for reuse, so row deletion and immediate filesystem savings are separate measurements. Expired assessment leases are reclaimable, and notification retries reach a terminal state.

## Workload and results

Each paired run used five projects with the existing npm, Python, Composer and polyglot fixture mix, 1,374 total components, pinned Syft 1.57.2 and Grype 0.122.0, and the same v6.1.11 catalog. Each project ran once, twice unchanged, then twice with version changes. The five rounds produced 25 successful attempts per engine and build. The two unchanged rounds reused all five first-round scans and evaluations. The two changed rounds preserved separate history. Notifications were disabled for the sizing workload. The existing lifecycle tests exercised delivery and remediation separately.

| Engine | First round, baseline → packed, MB | Fifth round, baseline → packed, MB | Unchanged assessment allocation, baseline → packed, kB | Changed assessment allocation, baseline → packed, kB |
| --- | ---: | ---: | ---: | ---: |
| SQLite | 4.97 → 0.70 | 14.36 → 1.57 | 0.0 → 0.0 | 939.2 → 86.4 |
| PostgreSQL 17.12 | 9.66 → 9.64 | 10.56 → 10.39 | 7.4 → 7.4 | 81.9 → 68.0 |
| MySQL 8.4.10 | 5.73 → 1.44 | 11.29 → 2.87 | 9.8 → 6.6 | 545.6 → 136.0 |
| MariaDB 11.8.9 | 2.69 → 1.25 | 12.45 → 3.01 | 314.6 → 24.6 | 661.9 → 152.4 |

The allocation rates are observed deltas divided by ten assessments in each pair of rounds. SQLite includes the main file with no WAL bytes at the sampled boundaries. PostgreSQL uses database size, which includes system tables and already compresses large values. The InnoDB figures are data and index allocation estimates, sampled at the round boundary, with MySQL metadata expiry disabled. Page allocation, reuse and refreshed estimates affected the server figures, particularly MariaDB. Server measurements exclude engine logs and instance-wide files.

There were zero new snapshots, observations, scans or evaluations in either unchanged round on all four engines. After the last round, stored inventory fell from about 13.76 MB to 1.00 MB on every engine. An independent comparison matched all five complete final provider reports, including 140 findings and 1,363 inventory PURLs per engine and build. All 15 raw SQLite inventory digests per build matched their original stored digest. The 1,374 components in the fixture include records beyond those exposed as PURLs.

## Constrained performance verification

Two pairs of Linux x86-64 release builds used Rust 1.100.1, the same 100-project SQLite fixture, the same pinned providers and read-only catalog, and fresh network-disabled containers on one pinned CPU with a 1 vCPU quota, 2 GiB RAM and zero swap. The baseline used the original SQLite file. The candidate used a verified packed restore of that file. The existing projection replay measured the first and warmed Overview, one changed assessment with nine unchanged controls, and one source rollback. Four paced Overview clients ran during each assessment phase. The order was baseline, packed, packed, baseline.

| Measure | Baseline runs | Packed runs |
| --- | ---: | ---: |
| Ten-job phase wall time | 29.23–29.39 s | 28.62–29.20 s |
| Ten-job phase CPU | 28.89–29.12 CPU s | 28.25–28.84 CPU s |
| Rollback phase wall time | 5.23–5.25 s | 5.03–5.04 s |
| Peak cgroup memory, including file cache | 502.1–505.0 MiB | 399.2–411.2 MiB |
| Sampled peak anonymous plus kernel memory | 310.4–311.9 MiB | 289.5–307.6 MiB |
| First Overview | 1,333–1,387 ms | 941–961 ms |
| Median of five warm serial Overview reads | 47.23–49.74 ms | 47.60–47.79 ms |
| Active Overview p95, ten-job phase | 370.31–382.67 ms | 359.46–414.07 ms |

All trials completed both phases with zero assessment failures, held leases or OOM events. The original 100 inventories, scans and evaluations and all 2,960 original occurrences survived in every replay. All 102 decoded snapshot digests matched in each completed database. One packed run increased active Overview p95 by 43.76 ms compared with the first baseline. The second packed run was 23.21 ms faster than the second baseline. Both builds exceeded the existing 250 ms Overview p95 sizing target at 100 projects and four active clients. Use the separately qualified 2 vCPU tier when that target applies. [Hardware sizing](scalability-followup-2026-12.md#hardware-sizing-on-the-candidate)

An in-place upgrade control kept all 100 legacy rows raw and packed the two new rows. The ten-job phase took 31.26 s and 31.05 CPU s, active Overview p95 was 376.95 ms, and peak cgroup memory was 501.4 MiB.

The paired release binaries were identified by SHA-256 `ffef8ab9ec8742259d96c6b481b7b268a8660972cd29cb62f727bd0fd7b73c9b` (baseline) and `bf7ec37ce8b7acd56a5c0e62f99ecea4ce49828ec2935820a81582eeedb14cf5` (candidate). The local receipts, cgroup samples, launcher and comparison are retained in `var/state/storage-final-2026-12-23/`. The server engine evidence above covers storage growth and correctness. The constrained CPU, memory and dashboard measurements cover SQLite.

## Catalog refresh and recovery

The retained December 22 Grype catalog occupied approximately 4.18 GB. A real raw refresh activated the December 23 build over a private copy with catalog age and hash validation enabled. Starting allocated usage was 4,177,068,032 bytes, peak was 8,352,063,488 bytes across 878 samples at 20 ms, and final was 4,175,011,840 bytes. The approximately 4.17 GB standalone raw import source was outside the sampled directory. Plan separately for the bytes of an online download archive.

An interrupted import left 67,244,032 allocated bytes of staging data. The original catalog hash, status, metadata and four lodash finding keys survived. Removing the abandoned stage returned to baseline. Retry activated the new build and preserved the four expected keys. The active catalog is independent of the application database engine.

Two concurrent runs of the shared-catalog qualification launcher used one read-only catalog with independent workspaces and cgroups. Each returned 39 retrievable findings and reused its own scan and evaluation on reassessment. The shared payload and metadata hashes, inodes, sizes and modification times matched before and after both runs. Refresh qualification kept its writer in a private cache.

The final binary repacked the retained 100-project SQLite database from 95,502,336 to 10,223,616 bytes (89.3%). Stored inventory fell from 91,750,520 to 6,657,533 bytes (92.7%). The decoded SHA-256 matched the original digest for all 100 inventories. The SQLite online backup restored at 10,223,616 bytes, with all 20 portable table manifests, migration checksums, integrity and foreign-key checks verified. Purging one project removed its snapshot and freed 28,672 bytes for SQLite reuse. The older executable rejected the upgraded migration ledger.

The release candidate read the same raw inventory bytes after in-place migration and after packed restore. All 100 decoded inventory digests matched the originals in both databases. On a disposable restored copy, raw export rejected an incomplete header, a declared size above 16 MiB, output exceeding the declared size, a corrupt checksum, a truncated stream and trailing bytes. Each error returned no inventory bytes. Restoring the original record restored the exact export.

Native PostgreSQL, MySQL and MariaDB backups of the measured workload were restored to fresh databases using vendor tools. Archive digests, migration ledgers and the 20-table portable manifests verified before post-restore project purge. The PostgreSQL custom archive was 0.67 MB. The MySQL and MariaDB hex-blob SQL dumps were each about 2.53 MB.

The final Linux x86-64 build passed formatting and Clippy with warnings denied, plus 174 unit and 25 CLI regressions. Live qualification passed eight database contracts per server engine and the package-behavior, monitoring lifecycle, portable transfer and project purge fixtures. The lifecycle fixture confirmed fresh-catalog reassessments record evidence, a failed provider does not publish an incomplete result, and remediation still detects fixes and reopening. External-service tests remained opt-in.

Production changes add 101 Rust lines and remove 11, excluding the new unit test, and add eight SQL migration lines. Benchmark and documentation changes are outside that count.

## Deployment budget

The SQLite estimates use the measured empty database plus the average first or materially changed assessment cost across the five-project mix. The three-version scenario has one initial and two materially changed assessments per project. The year example adds twelve material changes per project after onboarding. Additional fresh-catalog assessments and delivery, audit and backup retention require their own allowance.

| Projects | Baseline SQLite after three versions, MB | Packed SQLite after three versions, MB | Packed SQLite after one year, MB |
| ---: | ---: | ---: | ---: |
| 1 | 3.08 | 0.52 | 1.38 |
| 5 | 14.36 | 1.57 | 5.89 |
| 10 | 28.46 | 2.88 | 11.52 |
| 50 | 141.28 | 13.37 | 56.58 |
| 100 | 282.31 | 26.47 | 112.90 |

Applying the same three-version extrapolation to the packed server results gives the following application database sizes. The estimates assume the same mix of project inputs and omit server logs, backup staging, and instance-wide data. InnoDB allocation estimates have limited precision at this sample size.

| Projects | PostgreSQL, MB | MySQL, MB | MariaDB, MB |
| ---: | ---: | ---: | ---: |
| 1 | 9.26 | 1.35 | 1.44 |
| 5 | 10.39 | 2.87 | 3.01 |
| 10 | 11.81 | 4.77 | 4.98 |
| 50 | 23.15 | 19.97 | 20.71 |
| 100 | 37.32 | 38.98 | 40.37 |

For the measured 1–100 project mix, provision at least **16 GiB of usable A.S.E. data volume** for the application, one shared catalog, verified replacement staging, a short rollback window and scanner scratch. Keep the operating system, images and independent backup retention outside that budget. Provision **24 GiB** when the same volume routinely holds raw refresh input or local backups. The steady catalog and pinned scanner executables alone use about 4.37 GB. Allow roughly 110 MB of scanner scratch per active scan for the measured pins and capped Grype input, plus source checkout, OCI extraction and other workload-specific input space. On a separate database server, add engine files, WAL or binlogs, maintenance and backup staging to the measured database trend. Recheck the budget after a catalog format, workload or retention change.

## Scope and remaining costs

The dominant runtime floor is one catalog per compatible scanner schema and trust domain. Package inventories, provider provenance, reports, historical transitions, audit records, destinations and remediation receipts remain part of the database budget. Database journals, WAL, binlogs, scratch space and backup storage scale with the deployment. Cold qualification, package builds and replay archives belong on development or qualification volumes. Retain original interruption fragments and unique native archives according to the qualification evidence policy.

Historical copies were removed only after explicit approval. One additional December 16 payload matching the current laptop catalog remains an immutable replay input, separate from the active mutable cache. Older compilation artifacts owned by another account and any evidence-bearing duplicates remain subject to their approved retention decision. The audit did not change the live laptop profile or deploy the candidate.
