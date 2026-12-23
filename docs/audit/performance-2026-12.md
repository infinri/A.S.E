# A.S.E. release performance audit

The December 16, 2026 baseline is commit `f14ea07`, built with Rust 1.100.1 using `cargo build --release --locked`. The release binary SHA-256 is `ab26c0ed72851cf83947c92626c8152022290a4c202be2780ce7eef1c45598a5`. The candidate adds a scoped optimization to Portfolio Overview. The production baseline predates that change.

## Environment and workloads

The benchmark host was an x86-64 AMD Ryzen 9 7940HS workstation with Linux 6.17.0-40, NVMe storage and an existing shared workload. Deployment trials ran serially on logical CPU 7. The quota was one vCPU, the memory ceiling was 2 GiB and swap was disabled for the measured cgroup. The API, monitoring worker, database, providers and sampler shared those limits. Other workstation services and the sibling hardware thread remained available to the OS. Instance capacity and production latency objectives depend on a separate replay on the Infinri host.

Each deployment trial used a fresh database, a network-disabled container, verified database TLS on loopback for the server engines, and a private copy of the same Grype catalog verified to have zero resident catalog pages before the trial. The provider executables were Syft 1.57.2 and Grype 0.122.0. The December 15 catalog used 3,847,532,544 bytes for the database and SHA-256 `43fdae4dcd256598cbbcf7c5c0078ed62a389420ce4f6fe79d138beab84d87a5`. The 1-, 5- and 10-project portfolios used npm lockfiles with 30 through 1,000 dependency entries per project, with Composer and Python manifests on selected projects. The single-project case captured 35 components, the five-project case 1,652 and the ten-project case 3,304. An independent SQLite import workload tested CycloneDX inventories with 30, 1,000 and 6,000 components.

## Constrained baseline

Startup runs from process launch to the first successful authenticated API response. The readiness retry sleeps for up to 25 ms. Idle means the dashboard and a worker configured with a 60-second poll interval, sampled for eight seconds before request traffic. CPU percentages express a share of one vCPU. Peak CPU uses a sampled one-second window. RAM columns show cgroup memory and the anonymous plus kernel subtotal, in MiB. The sampled active cache-inclusive peak was approximately 2,048 MiB, with no OOM kills in the completed baseline runs.

| Engine | Projects | DB and schema / dashboard ready / empty worker, ms | Assessment, s | Idle CPU | Active mean / peak CPU | Idle total / anonymous + kernel, MiB | Active peak anonymous + kernel, MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SQLite | 1 | 114 / 31 / 7 | 6.22 | 1.2% | 67.1% / 93.6% | 28.1 / 16.8 | 157.2 |
| SQLite | 5 | 160 / 33 / 7 | 23.06 | 1.2% | 85.2% / 99.9% | 95.1 / 16.8 | 186.2 |
| SQLite | 10 | 119 / 32 / 6 | 74.90 | 1.2% | 73.3% / 99.9% | 21.5 / 16.8 | 255.7 |
| PostgreSQL 18.1 | 5 | 864 / 34 / 24 | 30.19 | 2.1% | 78.6% / 99.8% | 146.3 / 34.5 | 229.8 |
| MySQL 8.4.10 | 5 | 4,863 / 34 / 17 | 36.09 | 2.1% | 69.8% / 100.0% | 512.2 / 464.8 | 669.4 |
| MariaDB 11.8.9 | 5 | 1,330 / 35 / 17 | 28.52 | 1.4% | 80.7% / 99.9% | 156.4 / 113.5 | 306.8 |

PostgreSQL used 128 MiB shared buffers. MySQL and MariaDB used a 128 MiB InnoDB buffer pool. MySQL's disposable server disabled its X Protocol listener and binary log. Database and schema time includes starting a fresh server for server-backed profiles.

| Engine | Projects | Active HTTP samples | Active HTTP p50 / p95 / p99, ms | Active Overview p50 / p95 / p99, ms | Block read / write, decimal GB |
| --- | ---: | ---: | ---: | ---: | ---: |
| SQLite | 1 | 80 | 1.10 / 4.67 / 5.96 | 4.15 / 5.96 / 5.96 | 7.72 / 0.096 |
| SQLite | 5 | 269 | 1.12 / 33.89 / 101.00 | 14.11 / 101.00 / 111.14 | 38.62 / 0.487 |
| SQLite | 10 | 774 | 1.25 / 115.83 / 193.09 | 81.63 / 193.09 / 225.10 | 77.05 / 0.975 |
| PostgreSQL 18.1 | 5 | 345 | 1.46 / 41.87 / 114.96 | 14.84 / 114.96 / 122.18 | 38.57 / 0.542 |
| MySQL 8.4.10 | 5 | 410 | 1.40 / 36.01 / 107.71 | 17.02 / 107.71 / 250.16 | 38.60 / 0.775 |
| MariaDB 11.8.9 | 5 | 325 | 1.75 / 40.63 / 112.91 | 16.86 / 112.91 / 309.04 | 38.53 / 0.510 |

HTTP probes mixed dashboard HTML, JavaScript, targets, Overview and vulnerabilities. They made up to 12.5 sequential loopback requests per second with a fresh connection per request. Percentiles use nearest rank on successful responses. No HTTP errors were observed in these completed runs. Per-endpoint p99 at fewer than 100 samples is the maximum or near-maximum observed latency. Registration, assessment and verification wrote one scan and one evaluation per project. Block I/O is the whole cgroup's `io.stat` total, including database, executable staging and catalog activity. Its similar read volume across engines supports investigating catalog pressure separately from SQL.

In the SQLite five-project run, sampled Syft lifetimes were 0.61–1.01 s and Grype lifetimes were 3.13–3.74 s. The ten-project run recorded 0.61–1.12 s for Syft and 5.56–7.40 s for Grype. These are observed process lifetimes sampled at approximately 100 ms. The worker total also includes provider staging, storage, evaluation and scheduling.

A separate large lockfile project produced 6,008 components and 50 saved findings in 13.98 s on SQLite. Syft and Grype were observed for 2.52 s and 9.95 s respectively. Active CPU averaged 92.1% of one vCPU, anonymous plus kernel memory peaked at 677.6 MiB and no process was OOM-killed. Mixed HTTP p50 / p95 / p99 was 1.00 / 334.13 / 410.35 ms across 115 successful requests. Overview alone reached 410.35 ms p95 on 23 samples. The saved database was 13.55 MiB.

The pinned 20 KiB Debian OCI fixture took 7.22 s to discover, scan and evaluate on SQLite. It produced four components and 55 saved findings, matching the finding count in the earlier [server benchmark](../rebuild/server-benchmark.md#postgresql-deployment-on-the-constrained-host). Observed Syft and Grype lifetimes were 0.50 and 6.16 s. The cgroup peaked at 166.4 MiB anonymous plus kernel, and its 90 active HTTP requests succeeded.

SQLite ended at 335,872 bytes for one project, 4,141,056 bytes for five and 8,056,832 bytes for ten, including remaining SQLite sidecars. At five projects, PostgreSQL's logical database size was 9,787,071 bytes and its cluster directory was 50,644,491 bytes. MySQL estimated 1,425,408 bytes for A.S.E. table and index data within a 209,147,476-byte data directory. MariaDB estimated 2,768,896 bytes within a 156,885,524-byte data directory. These engine-specific accounting measures include different metadata and log overheads.

| Synthetic SQLite SBOM size | First import median, ms | Repeat import median, ms | Repeat peak RSS, MiB | DB after 20 targets, MiB |
| ---: | ---: | ---: | ---: | ---: |
| 30 | 5.74 | 4.15 | 17.8 | 0.32 |
| 1,000 | 11.47 | 9.92 | 22.2 | 2.70 |
| 6,000 | 45.98 | 44.02 | 57.7 | 15.32 |

Import timings include CLI startup and serialization. The repeated large import remains close to first-import cost. These are whole-command timings.

Using captured Grype and OSV evidence for two public Cargo package versions, correlation took **5.09 / 6.49 / 6.88 ms** and first Grype evaluation took **6.87 / 8.10 / 8.17 ms** at p50 / p95 / p99. Each phase had 30 successful CLI runs, including startup, on a fresh copy of the same prepared database. Correlation returned one match and evaluation persisted one tracked advisory.

A live check of the same two public Cargo package versions took 0.53 s for OSV matching and 1.96 s for evaluation with CISA KEV and FIRST EPSS. Peak CLI RSS was 20.7 MiB and 22.9 MiB respectively. OSV reported two package queries with no skipped components. Both enrichment sources covered the one requested CVE. This was one public-network sample and contains no request-level timing breakdown.

## Native query and storage diagnostic

Each engine imported the same three CycloneDX SBOMs with 30, 350 and 6,000 generated npm, PyPI, Cargo, Composer and Go package identities. The query joined the current inventory heads, observations and snapshots for the three targets and returned the raw inventory payloads. The test replayed the query 100 times after one warm read. The mean includes fetching and copying the results and uses each engine's native client. SQLite used Python's in-process SQLite driver, and the server clients used local sockets. The diagnostic measures a representative read path with its client cost, while the deployment matrix measures the TLS application path.

| Engine | Full DB storage before / after, MiB | CLI import for 30 / 350 / 6,000 components, ms | Mean current inventory read, ms |
| --- | ---: | ---: | ---: |
| SQLite | 0.24 / 0.89 | 6.65 / 6.89 / 50.27 | 1.41 |
| PostgreSQL | 47.47 / 47.65 | 24.31 / 22.76 / 74.85 | 3.17 |
| MySQL | 205.24 / 209.10 | 19.21 / 19.69 / 78.21 | 3.16 |
| MariaDB | 156.55 / 158.46 | 15.78 / 19.95 / 83.00 | 3.67 |

SQLite used three primary-key lookups and a temporary B-tree for ordering. PostgreSQL used a bitmap index scan on snapshot target IDs, a hash join over the heads and an observation primary-key lookup before sorting. MySQL walked the observation primary key backward and joined by primary key. MariaDB applied a primary-key range filter on heads and used filesort for ordering. These plans describe a three-record workload.

## Before and after

The tested candidate binary had SHA-256 `8aef111e55b731103811d17fa51d90ab39284ca6c066a3351114424a74783994`. The paired HTTP replay used one frozen ten-project database, a single pinned CPU and one reused authenticated HTTP connection per process. The candidate, baseline, baseline, candidate sequence gave two independent processes per build. An earlier pair was excluded because a benchmark image build overlapped its first replay. Every route received 200 timed requests per process after warm-up. The table averages the two per-process nearest-rank percentiles for each build.

| Route | Baseline p50 / p95 / p99, ms | Candidate p50 / p95 / p99, ms |
| --- | ---: | ---: |
| `/api/portfolio/overview` | 87.56 / 94.28 / 98.54 | 78.25 / 85.72 / 88.64 |
| `/api/portfolio/overview?target=1` | 1.77 / 1.87 / 1.95 | 1.73 / 1.83 / 1.87 |
| `/api/portfolio/technologies` | 77.31 / 89.35 / 96.45 | 75.78 / 83.81 / 89.50 |
| `/api/portfolio/vulnerabilities` | 6.44 / 8.48 / 10.22 | 6.12 / 7.36 / 8.48 |

Overview p95 fell 9.1%, and mean server CPU per 200 Overview requests fell from 17.56 to 15.75 s. The process's peak RSS after Overview averaged 66.4 MiB before and 66.0 MiB after. The control routes show variation between runs, so the exact timing deltas are specific to this replay. The four response bodies matched their baseline canonical JSON hashes.

The candidate's cold five-project run was slower than the single baseline run. Assessment took 35.54 s versus 23.06 s, and mixed active HTTP p95 was 37.21 ms versus 33.89 ms. The measured improvement applies to Overview on the frozen read workload. Both runs stored all 1,652 identical component records and all 198 identical complete Grype finding records. The candidate's unchanged replay took 21.91 s and reused the same five scan and evaluation IDs. There were no OOM kills or HTTP errors in either candidate phase.

## Dashboard during assessment

Chromium used a disposable operator API token on the explicit loopback origin. It shared the one-vCPU, 2 GiB cgroup with A.S.E. and its providers. The first rendered Overview took 499.84 ms before and 382.78 ms after, one navigation each. The following samples time an in-app route change through visible content and two animation frames while the worker processed five projects.

| View | Baseline / candidate samples | Baseline p50 / p95 / p99, ms | Candidate p50 / p95 / p99, ms |
| --- | ---: | ---: | ---: |
| Projects | 75 / 77 | 66.88 / 101.09 / 111.10 | 66.77 / 100.22 / 116.96 |
| Vulnerabilities | 75 / 77 | 100.19 / 131.29 / 176.36 | 100.14 / 145.77 / 183.88 |
| Overview | 74 / 77 | 115.96 / 233.86 / 332.10 | 101.21 / 250.09 / 300.12 |

The browser-bearing baseline and candidate drained the queue in 46.69 s and 47.81 s, with anonymous plus kernel peaks of 383.3 and 387.7 MiB. Both trials completed without an OOM kill or browser sample error. The candidate rendered the median Overview navigation sooner, while its p95 increased. The route timings use token authentication.

## Password sign-in follow-up

Chromium 134.0.6998.35 returned HTTP 204 for the password POST on HTTP loopback, then rejected the `__Host-ase-session` cookie with `InvalidPrefix`. The browser sent no session cookie and received HTTP 401 from `/api/session`. The notification fixture now serves the captured dashboard links over loopback HTTPS using the disposable fixture certificate, pinned by its public key in Chromium. The rerun verified the unauthenticated HTTP 401, a password-authenticated HTTP 200, the host-prefixed Secure, HttpOnly, SameSite=Strict cookie, and visible evidence at both captured Slack links. All four initial and four remediation deliveries passed, including the rate-limit retry and interrupted-sender recovery.

## Memory accounting

The December 16 SQLite five-project runs reached a sampled cgroup total of 2,048 MiB. At that same sample, Linux attributed 1,984.6 MiB to file pages on the baseline and 1,882.2 MiB on the candidate. Inactive file pages accounted for 1,907.9 and 1,862.0 MiB, respectively. The anonymous plus kernel peaks, taken over all samples in the phase, were 186.2 MiB and 201.4 MiB.

The sampler now records shared memory separately from other file pages and totals the anonymous RSS of A.S.E. processes. Cgroup `file` includes tmpfs and shared memory. `inactive_file` counts filesystem-backed memory on the inactive reclaim list. Immediate reclaim depends on the state of those pages. Anonymous plus kernel includes all processes in the cgroup, along with kernel allocations. A.S.E. anonymous RSS sums the API and worker when both are running. Linux updates RSS counters asynchronously, and aggregate RSS can count shared mappings more than once. File cache still consumes the 2 GiB budget and reclaim can affect provider I/O and request latency. [Linux cgroup memory accounting](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory) · [Linux process memory counters](https://docs.kernel.org/filesystems/proc.html#process-specific-subdirectories)

## December 22 replay

[Follow-up investigation of the mixed API p95 signal](api-tail-2026-12.md).
[Portfolio Overview optimization and worker-priority replay](portfolio-optimization-2026-12.md).

The baseline and candidate were rebuilt with Rust 1.100.1 in the same container. The December 15 Grype catalog failed its five-day age check, so both builds used one pinned December 22 catalog with age and hash validation enabled. Each trial used a fresh SQLite database and started with zero resident catalog pages. The five-project workload ran on the same workstation and logical CPU 7 with one vCPU, a 2 GiB memory limit and no swap. The workstation still hosted other services.

The table gives the median of three independent trials per build and the observed range in parentheses. Latency percentiles were calculated for each process run before taking the median.

| API-only measure | Baseline | Candidate |
| --- | ---: | ---: |
| Cold assessment, s | 30.47 (29.46–32.41) | 28.70 (28.60–33.34) |
| Mixed active HTTP p95, ms | 39.23 (35.45–58.37) | 44.50 (36.91–53.97) |
| Active Overview HTTP p95, ms | 156.39 (100.22–167.20) | 107.25 (106.77–173.26) |

The previous 54% cold-assessment slowdown did not recur. The candidate was faster in two of the three adjacent pairs. Mixed active HTTP p95 was higher in two pairs, by 5.27 ms and 1.46 ms, and lower by 4.40 ms in the other. Treat that tail increase as a possible regression under contention. The active Overview p95 favored the candidate on the median, with substantial overlap between the trial ranges.

| Chromium and API measure | Baseline | Candidate |
| --- | ---: | ---: |
| Cold assessment, s | 40.97 (40.78–42.83) | 38.78 (35.77–40.34) |
| Mixed active HTTP p95, ms | 62.14 (60.15–66.19) | 53.03 (46.69–55.48) |
| Projects navigation p95, ms | 117.26 (113.22–133.70) | 109.67 (99.29–116.90) |
| Vulnerabilities navigation p95, ms | 166.41 (147.11–194.90) | 164.97 (150.89–165.25) |
| Overview navigation p95, ms | 268.31 (250.98–293.83) | 233.57 (232.43–284.02) |

The browser regressions did not recur consistently. Overview p95 improved in all three adjacent pairs. Vulnerabilities p95 moved in both directions. Each route had 57–62 successful navigation samples per trial.

In the API-only runs, at the sampled cgroup peak of about 2,048 MiB, 1,869–2,000 MiB was file memory excluding shared memory, of which 1,825–1,979 MiB was inactive file memory. The phase peaks were 180–198 MiB for anonymous plus kernel and 99–107 MiB for A.S.E. anonymous RSS. These ranges describe separate samples and cover both builds.

Across 12 trials, all 60 project assessments succeeded, with no HTTP or browser sample errors and no OOM kills. All trials saved five scans and five evaluations. The 1,652 complete component records and 198 complete Grype findings had matching canonical hashes across both modes and builds. Request percentiles and memory peaks were recalculated from the raw records. The replay covers a shared workstation, one five-project SQLite workload and a fresh catalog. It leaves production-host latency, other engines under repeated contention, and the cause of the remaining mixed HTTP tail variation open. [Run metadata, measurements and ignored-test inventory](performance-2026-12-22.json)

## Ignored release tests

The 39 ignored tests have explicit runtime prerequisites. The default suite keeps them opt-in.

| Class | Tests | Execution prerequisite |
| --- | ---: | --- |
| Server database contracts | 22 | Seven tests per engine for PostgreSQL, MySQL and MariaDB, plus one shared policy test. The engine-specific contracts cover inventory, provider correlation, scheduled publication, scheduled rematch, advisory persistence, outbox routing and retry, and remediation. The [database contract workflow](../rebuild/development-testing.md#disposable-server-database-contracts) runs the shared policy test once per engine with a fresh database and TLS. |
| Public endpoints | 7 | Two OSV unit tests, one CISA KEV and FIRST EPSS unit test, and four CLI tests for OSV version matching, remediation and rollback, reevaluation, and public source catalogs. They require live service access and send public fixture identifiers. |
| Local native providers | 5 | Syft lockfile discovery, Syft OCI and rootfs discovery, Grype CycloneDX scanning, Grype affected and patched SPDX evaluation, and the Syft/Grype Debian evidence replay. These require verified provider executables and, where applicable, a valid preseeded catalog and the required local fixtures. |
| Public endpoints and native providers | 5 | CLI tests for OSV/Grype cross-checking and RustSec, PySec, application, and Go rollback or regression. These require both public OSV access and verified Grype with a valid catalog. |

Two opt-in tests passed offline on the follow-up candidate with the pinned tools. Syft discovered the local npm lockfile, and Grype evaluated affected and patched SPDX subjects using the fresh catalog. The remaining 37 were classified from the compiled test log and source declarations. Release compilation, formatting, Clippy with warnings denied, and all 196 default tests passed. The SQLite lifecycle recheck passed, and the rebuilt baseline and candidate returned the same canonical JSON hashes for all four frozen portfolio routes.

## Notification processing

The network-disabled fixture used real A.S.E. HTTPS and SMTP clients against four loopback TLS receivers. Enqueueing one synthetic evaluation for four destinations took 4.59 ms. The first send command took 66.36 ms and the verified-remediation command took 62.77 ms. Receiver timing starts at sender invocation and includes preceding work in the sequential batch.

| Receiver | Initial receipt, ms | Verified-remediation receipt, ms |
| --- | ---: | ---: |
| Slack | 10.07 | 7.51 |
| Teams | 14.35 | 11.31 |
| HTTPS webhook | 18.09 | 14.86 |
| SMTP | 62.99 | 59.94 |

The initial generic webhook receipt responded with HTTP 429. Once its retry was due, the receipt arrived 11.02 ms after invoking the sender, and the command finished in 12.94 ms. The retry preserved its idempotency key. The fixture also reclaimed a sender interrupted before acknowledgement after its lease expired. Configured retry and lease wait times are separate from the command and receiver timings.

## Redundant work

Overview used the same paths as the detailed Technologies view to construct names, versions, per-technology project sets, descriptions and JSON detail for its four category counters. The candidate collects the same deduplicated identities with the same limits for Overview and allocates full details for the Technologies view. Both paths use the same inventory decoding, PURL normalization, classification, target authorization, and truncation rules. The candidate changes neither SQL schema nor provider workflows.

An unchanged scheduled recheck can retain scan and evaluation IDs while still running Syft and invoking Grype to read and validate catalog status. On the tested pair of versions, verified staging copies about 179 MiB of executables across those two subprocesses before counting any other I/O. Staging guards against a provider binary changing between verification and execution, so the measured paths retain it. When only CycloneDX timestamp or serial changes, inventory comparison can decode both JSON documents to confirm equivalence. The prospect of removing processing here requires phase attribution and an equivalent integrity and evidence contract.

OSV batches up to 100 package selectors per query before pagination. It deduplicates advisory detail requests by advisory ID and limits them to eight concurrently during a scan. The evaluation code fetches KEV for a nonempty CVE set, may use a mirror on failure, and sends batches of up to 50 CVEs to EPSS with at most 200 CVEs per evaluation. These counts describe the code paths. A transport trace is needed to quantify retries, request counts and response sizes for a live portfolio.

## Catalog cost and operating configuration

An empty-cache refresh downloaded 230.1 MB of interface traffic and installed a 3.59 GiB catalog in 102.27 s. The sampled install phase used 48.93 CPU seconds, peaked at 226 MiB anonymous plus kernel memory, and filled the 2 GiB cgroup with file cache and other charges. The up-to-date check took 1.70 s, received 12.2 kB and used approximately 0.05 sampled CPU seconds. The full catalog trial, including status validation, recorded 9.86 GB of block reads and 4.47 GB of block writes. A separate December 16 replacement trial from the [deployment feasibility report](../rebuild/deployment-feasibility-2026-12.md) took 103.9 s and reached 7.17 GiB of transient disk usage.

- Start the Infinri pilot with SQLite, one worker and one small project, then stagger up to five small daily schedules after replaying its actual inputs. At five fixtures SQLite had the lowest idle anonymous plus kernel memory and the shortest assessment in this run. Keep saved evidence and the authenticated dashboard operational while checking host I/O pressure, API p95 and queue age.
- Use the 1 vCPU / 2 GiB / no-swap cgroup as the measured initial envelope for the service and its providers. That budget was saturated once file cache was charged. A 2 GiB instance with an OS and other services still needs a headroom check. Where MySQL is required, its sampled idle anonymous plus kernel charge was about 465 MiB on the tested profile. Budget a server process separately when it is hosted outside the application cgroup.
- Maintain the catalog on fast local storage and reserve at least 8 GiB for refresh working space on that filesystem, plus separate space for the application, database, logs, backups and scan scratch. Refresh off-host or outside the assessment window. A current-catalog check took seconds, while a full install consumed roughly 49 CPU seconds and substantial I/O.
- Qualify vendor-heavy projects and concurrent workers separately. Historical evidence found materially higher Syft memory on a vendor-heavy checkout and an OOM at 768 MiB with the default Syft settings. Use the measured `syft_memory_limit_mib` deployment guidance when testing that tighter envelope. [Constrained checkout measurements](../rebuild/deployment-feasibility-2026-12.md#syft-memory-tuning)

## Coverage limits

The audit used pinned production code paths, controlled local fixtures and one live public intelligence sample. Independent code reviews covered the service and notifications, persistence and catalog, and inventory and intelligence. The primary measurement queue serialized runs on the same host.

The results cover the four database engines on a common five-project workload. Other portfolio sizes and the browser runs used SQLite. Remaining qualification includes hosted Slack, Teams, SMTP and webhook latency, private Git and registry acquisition, optional native reachability providers, and the actual Infinri VM. Allocation, per-statement SQLx and remote request traces are measurement gaps. The available evidence includes query plans, process samples and static call counts.

The candidate passed formatting, optimized compilation, release Clippy with warnings denied, 196 release tests, and the SQLite data lifecycle qualification. The default suite left 39 platform, live integration, and dedicated database tests ignored. The credential tests rejected group-writable fixture directories under the workstation's default umask. The full regression run passed with an owner-only umask.

## Reproduce

Use a Linux x86-64 benchmark host with Docker and cgroup v2. Keep the same logical CPU and host load across comparisons. Build the baseline and candidate separately, copy each executable to its own runtime directory as `ase`, and record both SHA-256 digests. The pointers below refer to the archived catalog, disposable CA files and pinned tool binaries, which are independent of the application checkout.

```bash
cargo build --release --locked
docker build --target mariadb -t ase-local:deployment-bench-mariadb -f bench/deployment-engines.Dockerfile bench
docker build --target mysql -t ase-local:deployment-bench-mysql -f bench/deployment-engines.Dockerfile bench
docker build --target postgresql -t ase-local:deployment-bench-postgresql -f bench/deployment-engines.Dockerfile bench
docker build --target browser -t ase-local:deployment-bench-browser -f bench/deployment-engines.Dockerfile bench

export ASE_BENCH_RUNTIME="$BASELINE_RUNTIME"
export ASE_BENCH_PROVIDERS="$PINNED_PROVIDER_DIRECTORY"
export ASE_BENCH_CACHE="$FROZEN_GRYPE_CACHE_DIRECTORY"
export ASE_BENCH_TLS="$DISPOSABLE_TLS_DIRECTORY"
export ASE_BENCH_IDLE_SECONDS=8
mkdir -p "$OUT"
for engine in sqlite mariadb postgresql mysql; do
  bash bench/deployment.sh "$engine" 5 "$OUT/$engine-5" "$CPU"
done
for projects in 1 10; do
  bash bench/deployment.sh sqlite "$projects" "$OUT/sqlite-$projects" "$CPU"
done
python3 bench/deployment_summary.py "$OUT"/{sqlite-1,sqlite-5,sqlite-10,mariadb-5,postgresql-5,mysql-5}

for size in 30 1000 6000; do
  taskset -c "$CPU" python3 bench/inventory.py "$BASELINE_RUNTIME/ase" --components "$size" --repeats 20
done
taskset -c "$CPU" python3 bench/assessment.py "$BASELINE_RUNTIME/ase"
for runtime in "$CANDIDATE_RUNTIME" "$BASELINE_RUNTIME" "$BASELINE_RUNTIME" "$CANDIDATE_RUNTIME"; do
  taskset -c "$CPU" python3 bench/portfolio.py "$runtime/ase" "$OUT/sqlite-10/ase.db" --repeats 200
done

ASE_BENCH_RUNTIME="$CANDIDATE_RUNTIME" ASE_BENCH_UNCHANGED=1 \
  bash bench/deployment.sh sqlite 5 "$OUT/optimized-sqlite-5" "$CPU"

ASE_BENCH_BROWSER=1 ASE_BENCH_IMAGE=ase-local:deployment-bench-browser \
  bash bench/deployment.sh sqlite 5 "$OUT/browser-5" "$CPU"

bash bench/deployment.sh catalog 0 "$OUT/catalog" "$CPU"
```

The TLS fixture uses a disposable `ca.pem`, a server certificate `server.pem` with 127.0.0.1 in its IP SAN, and a private `server.key` with mode 0600. The server databases and users are created inside the trial containers. Download and replacement tests require public Grype catalog access. For replacement, set `ASE_BENCH_CATALOG_SEED` to a verified older catalog. Allow disk for a private 3.58 GiB catalog copy per portfolio trial and keep unrelated monitoring, builds, browsing and catalog traffic outside the benchmark window. The Docker image build uses upstream engine images and a Python package repository. Record the resulting image IDs for later comparisons.

The browser run adds authenticated Chromium navigation to the active assessment and records time through visible content and two animation frames. Keep it separate from the CLI and API-only resource runs. The notification transport fixture is documented in [Notifications](../rebuild/notifications.md#reproduce-local-four-destination-delivery). Mount the qualification directory and a writable results directory, supply the release executable and pass `--metrics` for command and receiver times.

To repeat the five-project comparison, use the same validated catalog snapshot for both builds while the catalog is within Grype's age limit. A fresh catalog may change the matched findings and work per assessment. Run the API-only and Chromium replays serially. In each mode the December 22 order was baseline, candidate, candidate, baseline, baseline, candidate. Keep the two runtime directories and set `ASE_BENCH_CACHE` to the chosen snapshot as above.

```bash
for browser in 0 1; do
  trial=0
  for build in baseline candidate candidate baseline baseline candidate; do
    trial=$((trial + 1))
    if [ "$build" = baseline ]; then
      runtime=$BASELINE_RUNTIME
    else
      runtime=$CANDIDATE_RUNTIME
    fi
    ASE_BENCH_RUNTIME="$runtime" ASE_BENCH_BROWSER="$browser" \
      bash bench/deployment.sh sqlite 5 "$OUT/repeat-$browser-$trial-$build" "$CPU"
  done
done
python3 bench/deployment_summary.py "$OUT"/repeat-*
```

For the native SQL and storage diagnostic, reuse the database images and baseline runtime above. Use an ordinary non-root host account. The PostgreSQL container needs a passwd entry matching that account for local peer authentication.

```bash
for engine in sqlite postgresql mysql mariadb; do
  trial="$OUT/query-$engine"
  mkdir "$trial"
  image="ase-local:deployment-bench-$engine"
  if [[ "$engine" = sqlite ]]; then image=ase-local:deployment-bench-mariadb; fi
  args=()
  for file in ca.pem server.pem server.key; do
    args+=(-v "$ASE_BENCH_TLS/$file:/tls/$file:ro")
  done
  if [[ "$engine" = postgresql ]]; then
    printf 'root:x:0:0:root:/root:/bin/sh\nbench:x:%s:%s:bench:/work:/bin/sh\n' "$(id -u)" "$(id -g)" > "$trial/passwd"
    args+=(-v "$trial/passwd:/etc/passwd:ro")
  fi
  docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
    --user "$(id -u):$(id -g)" --cpuset-cpus "$CPU" --cpus 1 --memory 2g --memory-swap 2g \
    -v "$PWD/bench:/benchmark:ro" -v "$BASELINE_RUNTIME:/runtime:ro" -v "$trial:/work" \
    "${args[@]}" --entrypoint /usr/bin/python3 "$image" /benchmark/database_workload.py "$engine"
done
```

Use the generated 6,000-entry lockfile project for the large discovery replay. It contains npm, Composer and Python manifests and can be shared without company dependencies or credentials.

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/bench" python3 - "$OUT" <<'PY'
from pathlib import Path
import sys
from deployment import create_project
create_project(Path(sys.argv[1]) / "large-input", 3, 6000)
PY
ASE_BENCH_PROJECT="$OUT/large-input/application-03" \
  bash bench/deployment.sh sqlite 1 "$OUT/large-sqlite" "$CPU"
```

For the Debian OCI replay, set `DEBIAN_OCI_ARCHIVE` to the fixture with SHA-256 `4a98dbc18f026e08808b3e3f615022fbfbc067a06acc0b5ecd8af55e0a9b45de`.

```bash
ASE_BENCH_PROJECT="$DEBIAN_OCI_ARCHIVE" ASE_BENCH_SOURCE_KIND=oci-archive \
  bash bench/deployment.sh sqlite 1 "$OUT/sqlite-oci" "$CPU"
```

The read-only browser image also runs the loopback notification fixture. This command sends test deliveries to four local aliases and verifies the links after password sign-in over fixture HTTPS. The fixture generates the CA and uses a separate disposable database. Omit the positional `/output` argument to run the transport checks alone.

```bash
mkdir -p "$OUT/notification"
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  --cpuset-cpus "$CPU" --cpus 1 --memory 2g --memory-swap 2g --user "$(id -u):$(id -g)" -e HOME=/tmp \
  --add-host hooks.slack.com:127.0.0.1 --add-host teams.test:127.0.0.1 \
  --add-host audit.test:127.0.0.1 --add-host smtp.test:127.0.0.1 \
  -v "$BASELINE_RUNTIME/ase:/ase:ro" -v "$PWD/qualification:/fixture:ro" -v "$OUT/notification:/output" \
  ase-local:deployment-bench-browser /usr/bin/python3 /fixture/notification_delivery.py /ase /output \
  --metrics /output/timings.json
```

For a single live intelligence sample, import the public Cargo inventory from the captured fixture and enable each lookup explicitly. This sends two public library versions to OSV and uses public advisory or CVE identifiers for enrichment.

```bash
mkdir -p "$OUT/live-osv"
python3 -c 'import json,sys; json.dump(json.load(sys.stdin)["inventory"], sys.stdout)' \
  < tests/fixtures/regex-provider-snapshot.json > "$OUT/live-osv/inventory.json"
db="$OUT/live-osv/ase.db"
"$BASELINE_RUNTIME/ase" --database "$db" add fixture:public-regex
"$BASELINE_RUNTIME/ase" --database "$db" import "$OUT/live-osv/inventory.json" --target 1 --context deployed
/usr/bin/time -f '%e s %M KiB peak RSS' "$BASELINE_RUNTIME/ase" --database "$db" \
  scan --target 1 --provider osv --allow-provider-upload
/usr/bin/time -f '%e s %M KiB peak RSS' "$BASELINE_RUNTIME/ase" --database "$db" \
  evaluate --target 1 --provider osv --allow-advisory-lookup
```

Run candidate verification outside the measurement window. The owner-only umask is needed for the credential tests on a workstation with group-writable default creation permissions.

```bash
cargo fmt --all -- --check
cargo clippy --release --locked --all-targets -- -D warnings
(umask 077 && cargo test --release --locked)
python3 qualification/data_lifecycle.py "$CANDIDATE_RUNTIME/ase"
```
