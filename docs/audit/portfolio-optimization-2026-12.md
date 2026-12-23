# Portfolio Overview and assessment contention

## Changes and compatibility

The [mixed API latency investigation](api-tail-2026-12.md) traced every mixed p95 tail sample to Overview and measured most application time in inventory decoding and SQLx row delivery. On the five-project frozen fixture, a full Overview request read 3,739,968 raw inventory bytes before counting technology identities.

Overview now derives ordered technology identities once for each cacheable, validated snapshot. On a subsequent request the database selects the authorized inventory heads and omits the raw blob only on an exact snapshot ID and digest match. The API merges identities using the same rules as Technologies. The request still charges the original raw byte count and applies the same row order, row cap, byte budget, duplicate handling and incomplete-result flag. A missing, oversized or invalid projection takes the existing inventory parsing path. Warm cache entries are pinned across each query, so another request evicting a projection cannot invalidate a row whose blob was omitted.

There is no stored relation for normalized and inferred package, framework, technology and language identities. A database aggregate over the original CycloneDX and SPDX JSON would need to reproduce canonical package names, package version distinctions, nested components, subject handling, deduplication, scope and limit order for every engine. The shared SQL query handles row and blob selection on SQLite, PostgreSQL, MySQL and MariaDB. The existing Rust classifier remains authoritative. This preserves legacy snapshots and portable transfers without a schema change, backfill or migration checksum change.

The dashboard now fetches `/api/health/operations` only when Overview or Notifications needs it and reuses that snapshot until refresh. The endpoint uses the same authenticated database and operational checks as full health. System Health still requests `/api/health`, which verifies the configured providers. An instance auditor can read either endpoint. Project credentials cannot read the instance health endpoints.

## Serial measurements

A.S.E. was built with Rust 1.100.1. The baseline is the archived `07e2dc8` release binary from the previous audit. Every performance run used the same x86-64 Ryzen 9 7940HS workstation, logical CPU 7, one vCPU, 2 GiB of RAM, no swap and no container network. Logical CPU 6 and the rest of the workstation remained shared. Each live assessment recreated the five lockfile projects and database. Each used the same pinned Syft 1.57.2, Grype 0.122.0 and December 22 catalog, with zero catalog pages resident at the start. The verification harness compared complete component and finding records and canonical SBOM contents. It excluded the generated CycloneDX serial and metadata timestamp from the SBOM hash.

Frozen trials used the same fully assessed SQLite backup, fresh authenticated connections and 100 unpaced five-route cycles. The order was baseline, projection, projection, baseline. The warmed short route mix used 500 requests per trial.

| Frozen replay | Mixed p50, ms | Mixed p95, ms | Mixed p99, ms | Overview p95, ms | Requests/s | API CPU, s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 0.43 | 51.39 | 58.22 | 58.22 | 88.73 | 5.52 |
| Projected Overview | 0.47 | 8.23 | 10.08 | 10.08 | 370.75 | 1.24 |

These values are medians of the individual trial results. Canonical response hashes matched on all five routes in all four runs. The projected build reduced mixed p95 by 84% and API CPU by 78%. The two additional fresh-process measurements captured the first Overview before warming the projection. The individual observations were 78.51 and 123.91 ms on baseline and 68.95 and 74.80 ms on the projected build. These four observations include startup-related variation and are too few to establish a cold improvement. A projection miss still reads and parses the inventory.

Peak API RSS in the two warmed runs was approximately 63 MiB on baseline and 53 MiB on the projected build. Anonymous RSS at the end of the runs rose from about 27.3 to 28.5 MiB. The cache has a 2 MiB retained projection payload budget and 32 entry limit per API process, plus allocator overhead. Concurrent requests can temporarily hold evicted entries until they finish. An API restart discards the projections.

## API latency while the worker runs

The live order was baseline, combined, combined, baseline, baseline, combined. The combined build includes the Overview projection and the dashboard change. The five routes in this HTTP probe omit both health endpoints, so the live API comparison measures the Overview change. Each probe cycle issued the five serialized requests over fresh connections, then waited 400 ms. The post-assessment probe used the same pace on the completed database while the worker waited for its next poll. Its three-second window had 34–40 requests, so p99 is effectively the largest sample.

| Workload and build | Mixed p50, ms | Mixed p95, ms | Mixed p99, ms | Achieved requests/s | Sampled cgroup CPU, s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Active assessment, baseline | 1.02 | 40.45 | 104.15 | 11.50 | 23.33 |
| Active assessment, combined | 1.15 | 11.50 | 18.73 | 12.07 | 22.19 |
| Post-assessment idle probe, baseline | 0.95 | 87.80 | 90.73 | 11.33 | 0.567 |
| Post-assessment idle probe, combined | 1.17 | 10.15 | 14.76 | 13.33 | 0.152 |

Active mixed p95 fell 72%. The combined runs measured 12.43, 11.50 and 9.29 ms, all below the earlier 39.23 ms target. Active Overview p95 fell from 104.15 to 18.73 ms. Its p99 remained higher than mixed p99 at 89.66 ms on the median, consistent with individual misses and shared scheduling pressure still influencing the most expensive route. The median mixed p50 increased by 0.13 ms during assessment. The response rate reflects the probe schedule.

Median assessment time was 27.83 s on baseline and 27.35 s on combined, with overlapping ranges of 25.86–29.36 and 25.73–28.14 s. Each trial published five successful scans and evaluations. All six retained 1,652 component records and 198 Grype findings. The canonical inventory, complete component and complete finding hashes matched. No measured HTTP request failed and no OOM kill occurred.

Median active peak A.S.E. anonymous RSS fell from 99.0 to 91.7 MiB. Median peak anonymous plus kernel memory for the whole cgroup was 186.7 and 190.5 MiB, respectively. In the completed-database idle probe, the A.S.E. anonymous peak fell from 46.4 to 28.3 MiB. Both arms reached roughly 2 GiB in total during assessment, including file cache. The cgroup read about 41.8 GB and wrote 0.49 GB per whole trial on both builds. The major remaining work is the scanner and catalog path. Grype process lifetimes accounted for about 21 seconds of the roughly 27-second queue drain in both arms. Those lifetimes were sampled, and the block counters also include staging and other cgroup traffic.

## Dashboard startup and worker priority

A separate Chromium comparison held the Overview projection constant and changed only the dashboard health path. It ran two independent containers per arm, with six fresh browser contexts per container. Median initial Overview rendering fell from 289 to 150 ms. The median per-trial p95 fell from 350 to 170 ms. With six samples per run, p95 and p99 both select the maximum. The API's median CPU time per startup fell from approximately 120 to 10 ms, and median process logical reads fell from 192 MB to 4.3 MB. Logical reads include cache hits. The physical block I/O from the live benchmark is a different measure. All four browser trials rendered the same health statuses, retained Notifications and verified Syft through full System Health.

The worker priority experiment kept the combined binary, one worker, cgroup limits and scanner settings identical. It applied Linux `nice +5` only to the timed assessment batches, which also affected their Syft and Grype children. The order was neutral, +5, +5, neutral. The two adjacent mixed p95 changes were 8.68 to 6.50 ms and 9.23 to 6.38 ms. The medians were:

| Timed worker priority | Mixed p50, ms | Mixed p95, ms | Mixed p99, ms | Achieved requests/s | Active cgroup CPU, s | Assessment, s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Neutral | 0.95 | 8.96 | 16.48 | 12.10 | 19.64 | 25.20 |
| `nice +5` | 0.68 | 6.44 | 10.12 | 12.30 | 19.56 | 25.41 |

The lower worker priority improved p95 in both pairs while the median drain took 0.20 s longer. Evidence hashes matched and total block I/O was about the same. This supports `Nice=5` as an opt-in `[Service]` value for the Linux `ase-monitor.service` worker when assessment queue age permits. Keep the API service at neutral priority for that configuration. Production defaults remain neutral. The two-pair experiment covers these small projects at one vCPU and 2 GiB.

## Verification and production change size

Release compilation, formatting, Clippy with warnings denied, and all 196 default release tests passed. The focused tests cover exact-pair blob suppression, mismatched-pair fallback, reselection and scope, and authorization and provider checks for the new health split. The lifecycle fixture passed on SQLite, PostgreSQL 18.1, MySQL 8.4.10 and MariaDB 11.8.9. It exercises the warmed Overview response, scope, inventory history, assessment reuse and recovery, notification queue behavior and remediation through rollback and verification.

The production diff adds 266 nonblank Rust/JavaScript lines and removes 95, for 171 net. That count excludes Rust test modules, integration tests, qualification and documentation. The API retains a bounded derived projection and does the authoritative parse on a miss. Full provider checks now happen when System Health is requested. Scanner controls, database migrations and the serial assessment model use the existing implementation.

## Reproduce

The local evidence archive contains the runners, raw request and resource samples, profile and test logs, and binary and image identifiers. Place the scripts in a fresh directory under `var/state` inside the checkout. Use the archived `07e2dc8` baseline runtime, completed five-project SQLite backup and one valid pinned catalog from the mixed-tail audit. Build the projection-only and combined runtimes from the recorded source changes with the locked release toolchain. Place them in `cache-runtime/ase` and `combined-runtime/ase` beside the runners.

Run each row of commands to completion before starting the next one.

```bash
python3 -B compare.py frozen before cache cache before
python3 -B compare.py cold before cache cache before
python3 -B compare.py active before combined combined before before combined
python3 -B compare.py priority combined nice nice combined
python3 -B compare.py browser cache combined combined cache
bash database-check.sh
python3 -B summarize.py > analysis.json
```

The SQLite tests use fresh databases. The server lifecycle checks use disposable TLS loopback instances in the pinned engine images. The five live HTTP routes are `/`, `/app.js`, `/api/targets`, `/api/portfolio/overview` and `/api/portfolio/vulnerabilities`. Compare the resulting evidence hashes before interpreting latency and resource differences. A later replay needs a catalog that still passes Grype age validation.
