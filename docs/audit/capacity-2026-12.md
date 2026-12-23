# A.S.E. V2 capacity qualification

The fixed build qualified 50 monitored projects with a complete global Overview on every tested tier. All four tiers completed the larger 100-project assessment burst on the original measured build. At 100 projects the global display reported partial results, so use project-scoped evidence when operating at that size. For an initial 50-project production deployment with regular catalog refreshes, budget 4 vCPU and 8 GiB, then validate the project's real mix and cold-storage behavior on the intended host.

The December 22, 2026 capacity matrix used disposable SQLite profiles on a Linux x86-64 Ryzen 9 7940HS workstation. Each trial ran in its own Docker cgroup v2 with CPU quota and affinity to distinct physical cores, a hard RAM ceiling, zero swap, and no external network. The API, workers, scanners, notification receiver and driver shared each limit. Other workstation processes shared the NVMe device. No trial contacted Infinri.

## Workload

Each five-project group contains 30 npm dependencies, 30 Python requirements, a 100 npm and 50 Composer application, a 150 Composer application, and a polyglot application with 750 npm, 200 Composer and 50 Python dependencies. The one-project trial uses the first npm fixture. These inputs combine pinned real package identities with generated packages. Actual inventories also include application components that Syft discovers.

Four concurrent clients fetch dashboard HTML and JavaScript, targets, Overview and Vulnerabilities on loopback, then wait 400 ms before each repeat. The driver concurrently submits one immediate authenticated schedule per target. Foreground workers claim due jobs, run pinned Syft and Grype, publish evidence, and deliver Slack summaries to an isolated TLS receiver. The receiver returns Slack's expected acknowledgment and records idempotency keys. A separate read-only SQLite connection samples due schedules, leases, assessment completion and outbox state every 250 ms.

The matrix reused a read-only Grype catalog on the host's shared page cache. Page residency and cgroup charging varied over the trials. Earlier private-copy measurements document the first-touch impact. [Portfolio assessment contention](portfolio-optimization-2026-12.md)

## Measurement conventions

- Nearest-rank percentiles use successful HTTP requests. Errors are counted separately. Per-route p99 is close to the maximum in small samples.
- Assessment completion includes scheduling and ends at the first 250 ms sample reporting every target successful. Drain completion also requires all expected deliveries. Per-job service time uses the database's integer-second start and finish timestamps.
- CPU percentages in raw evidence use one vCPU as 100%. Cgroup RAM includes charged file pages. The anonymous plus kernel subtotal helps distinguish working memory from reclaimable cache.
- Physical I/O is cgroup block accounting. Logical I/O uses the driver's process counters after workers and their waited-for scanners exit. This includes driver traffic and excludes the still-running API process. Provider staging is on bounded tmpfs, so those writes increase logical traffic and RAM.
- Idle samples cover the dashboard and one empty worker polling every 60 seconds. The fixture covers local lockfile collection and offline advisory matching. Remote acquisition, external enrichment and deployment-specific project mixes need separate replays.

## Capacity criteria

The hosting guidance uses an explicit evaluation target of zero HTTP or assessment errors, one saved assessment and one accepted first notification per target, an audited queue drain before the next hourly assessment, and Overview p95 at or below 250 ms with four clients. Use a complete global Overview when choosing the interactive project limit. A run can qualify the assessment workload while the global Overview returns a partial result.

The worker comparison uses concurrent foreground workers against the same database and scans on the same catalog. The closed-loop HTTP ramp uses a settled copy of one database, so it measures HTTP saturation independently of assessment traffic. Its rate and percentiles describe the observed client mix. A host purchase needs headroom for the real scanner inputs, cold catalog reads, retention policy, and other services.

## SQLite matrix results

The cells show assessment and notification drain in seconds with one, two, four and four workers, respectively. Scheduling requests and queue sampling are included.

| Projects | Inventory components | 1 vCPU / 2 GiB | 2 vCPU / 4 GiB | 4 vCPU / 8 GiB | 8 vCPU / 16 GiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 32 | 2.77 | 2.77 | 2.77 | 2.77 |
| 5 | 1,374 | 23.32 | 12.81 | 9.55 | 9.04 |
| 10 | 2,748 | 43.13 | 25.11 | 14.59 | 14.07 |
| 25 | 6,870 | 133.10 | 64.26 | 37.00 | 31.43 |
| 50 | 13,740 | 320.14 | 135.35 | 69.69 | 61.57 |
| 100 | 27,480 | 771.42 | 298.82 | 151.05 | 127.02 |

| vCPU | Projects | Samples / errors | Req/s | Mixed HTTP p50 / p95 / p99, ms | Overview p50 / p95 / p99, ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 25 | 5,955 / 0 | 44.73 | 1.52 / 38.20 / 51.48 | 27.70 / 51.11 / 89.54 |
| 1 | 50 | 9,945 / 0 | 31.06 | 3.72 / 185.45 / 984.33 | 44.02 / 984.33 / 1708.42 |
| 1 | 100 | 12,502 / 0 | 16.20 | 6.16 / 895.18 / 3968.85 | 56.47 / 3968.85 / 4646.99 |
| 2 | 25 | 2,845 / 0 | 44.25 | 2.49 / 44.06 / 79.11 | 26.16 / 73.62 / 130.92 |
| 2 | 50 | 4,351 / 0 | 32.05 | 4.77 / 163.57 / 845.57 | 48.79 / 845.57 / 1358.88 |
| 2 | 100 | 5,286 / 0 | 17.59 | 7.31 / 810.99 / 2850.32 | 61.77 / 2850.32 / 3346.08 |
| 4 | 25 | 1,615 / 0 | 43.57 | 3.56 / 48.11 / 80.74 | 31.21 / 80.74 / 107.94 |
| 4 | 50 | 2,241 / 0 | 31.76 | 5.58 / 158.52 / 825.45 | 48.69 / 825.45 / 1142.23 |
| 4 | 100 | 2,820 / 0 | 18.66 | 9.66 / 625.07 / 2557.40 | 76.59 / 2557.40 / 3022.84 |
| 8 | 25 | 1,444 / 0 | 45.83 | 1.20 / 30.48 / 49.31 | 23.39 / 46.23 / 74.25 |
| 8 | 50 | 2,130 / 0 | 34.56 | 2.26 / 129.98 / 741.13 | 32.05 / 741.13 / 859.97 |
| 8 | 100 | 2,646 / 0 | 20.81 | 3.48 / 560.99 / 2302.40 | 37.99 / 2302.40 / 2655.43 |

The 100-project resource measurements are below. CPU is the mean number of busy vCPUs. Memory is peak cgroup total and peak anonymous plus kernel. Block I/O uses decimal GB. Logical activity includes cached reads and writes to tmpfs.

| vCPU | Idle CPU / RAM, MiB | Active CPU | Active total / anon+kernel, MiB | Block read / write, GB | Logical read / write, GB | Peak leases / queued alerts |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.012 / 19.2 | 1.00 | 602.4 / 384.3 | 0.001 / 0.316 | 855.8 / 19.1 | 1 / 4 |
| 2 | 0.013 / 22.2 | 1.98 | 861.3 / 558.9 | 0.000 / 0.165 | 855.8 / 19.1 | 2 / 7 |
| 4 | 0.010 / 19.2 | 3.89 | 1376.7 / 884.2 | 0.000 / 0.165 | 855.8 / 19.1 | 4 / 12 |
| 8 | 0.013 / 22.2 | 4.98 | 1259.3 / 787.3 | 0.000 / 0.165 | 855.8 / 19.1 | 4 / 12 |

The 24 primary trials completed with zero mixed HTTP errors, assessment failures, or OOM kills. Each target published one scan and one evaluation and received one accepted notification. At 100 projects the SQLite database was approximately 95.5 MB. All 2,960 matches were reachable through per-target triage. The global Overview also reported 2,960 matches and 100 projects, with the partial-results flag set and the unassessed count omitted. Global completeness therefore reached its measured limit between the 50- and 100-project cells even on 8 vCPU. Overview p95 also increased between 25 and 50 projects while the same four clients made requests.

The 100-project scans recorded about 856 GB of logical reads per tier on the pinned 4.18 GB catalog and provider inputs. Most reads were served from the shared host cache. Earlier isolated cold runs read about 41.8 GB from the block device for five projects. Catalog I/O and SSD performance can change the hosting result materially. [Cold catalog evidence](portfolio-optimization-2026-12.md)

## Worker sweep at 25 projects

| vCPU | Workers | Assessments/min | Drain, s | Overview p95, ms | Active peak anon+kernel, MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 11.27 | 133.10 | 51.11 | 283.6 |
| 1 | 2 | 9.67 | 155.10 | 110.99 | 427.4 |
| 2 | 1 | 15.53 | 96.56 | 32.11 | 276.6 |
| 2 | 2 | 23.34 | 64.26 | 73.62 | 418.0 |
| 2 | 4 | 25.29 | 59.31 | 138.90 | 620.4 |
| 4 | 2 | 30.51 | 49.42 | 41.06 | 357.6 |
| 4 | 4 | 40.54 | 37.00 | 80.74 | 631.2 |
| 8 | 2 | 30.95 | 48.47 | 34.99 | 354.9 |
| 8 | 4 | 47.72 | 31.43 | 46.23 | 633.6 |
| 8 | 8 | 74.36 | 20.17 | 53.01 | 959.2 |

One worker was fastest at 1 vCPU. At 2 vCPU, four workers drained in 59.31 and 62.58 s across two runs, compared with 64.26 s at two workers. In the first four-worker run, Overview p95 rose from 74 to 139 ms and peak anonymous plus kernel memory rose from 418 to 620 MiB. The first launcher exited after collecting valid results because its shell file changed during execution. A separate run confirmed the four-worker result. Four and eight workers gave the best observed drain times at 4 and 8 vCPU respectively. The 25-project worker comparison measures short bursts. The 100-project 8 vCPU result used four workers.

## Browser, storage and memory faults

On 2 vCPU and 4 GiB, Chromium ran alongside four HTTP clients and two assessment workers. First Overview rendering took 175 ms. With 23 samples per view, the in-app p95 was 83 ms for Projects, 118 ms for Vulnerabilities and 101 ms for Overview. The five-project drain took 13.82 s. An unchanged reassessment took 5.75 s and reused all five scan and evaluation IDs. The receiver still held exactly five accepted idempotency keys.

A 16 MiB scanner scratch mount produced five ENOSPC failures. Each schedule recorded a retry. The database retained no incomplete inventories, scans or evaluations. Reopening the same profile with ordinary scratch space recovered all five assessments, and SQLite integrity and foreign-key checks passed.

A separate 128 MiB hard memory cap reached 128 MiB and recorded two OOM kills. No assessment or notification completed. The driver observed one failed schedule, one active lease and three due jobs before stopping the run. This fault is below the smallest deployment tier. Restarting the same workspace at 2 GiB, checking the SQLite journal, and making the schedules due through the CLI recovered all five inventories, scans, evaluations and outbox rows without an outstanding lease. The full deployment matrix recorded no OOM kills.

## API saturation and projections

The closed-loop ramp shared one settled 100-project SQLite snapshot across the four resource tiers. Rate counts successful API responses per second and omits the HTML and JavaScript routes. Each level ran for ten seconds plus in-flight completion. Clients sent the next request immediately, including after a rejection.

| vCPU | Successful API/s at 1 / 4 / 16 / 32 clients | Overview p95 at 1 / 4 / 16 / 32 clients, ms | API 429 rate at 16 / 32 clients |
| ---: | ---: | ---: | ---: |
| 1 | 5.86 / 5.45 / 2.43 / 3.08 | 651 / 2,432 / 7,999 / 7,866 | 99.83% / 99.78% |
| 2 | 6.30 / 6.36 / 5.48 / 5.50 | 597 / 2,380 / 4,101 / 4,325 | 99.50% / 99.56% |
| 4 | 6.29 / 6.21 / 4.98 / 5.12 | 606 / 2,353 / 5,046 / 4,874 | 99.66% / 99.69% |
| 8 | 6.40 / 6.19 / 5.23 / 4.51 | 595 / 2,434 / 5,100 / 5,520 | 99.71% / 99.76% |

The successful response rate had already flattened between one and four unpaced clients. The eight-request in-flight API gate shed load at 16 and 32 clients. One 1-vCPU Overview request timed out at 16 clients. Rejections and timeouts in this overload probe sit outside the paced matrix results. Counting static responses in this ramp would inflate useful throughput because clients completed asset requests while the API rejected work.

The fixed 1 vCPU ramp had zero rejections through eight clients. At nine unpaced clients, the gate returned 429 for 99.10% of attempted API calls and the successful rate fell from 15.60 to 9.32 API responses/s. This identifies the observed admission threshold on the saturated workload.

All four original ramp runs returned identical settled Overview responses. A concurrent import added a unique package to a warmed project. The same server reported 31, then 32, then 31 packages in the scoped Overview when the import was reverted. The scoped technology search agreed after each commit. The instance-wide display stayed bounded.

## Database contention and correctness

PostgreSQL, MySQL and MariaDB each ran five projects with two workers and four HTTP clients in a 2 vCPU, 4 GiB cgroup. Each server used loopback TLS. The server-engine spot checks use bounded worker batches and include the database's CPU, RAM and I/O in the same cgroup. SQLite's matrix point used persistent workers and end-to-end notification delivery.

| Database | Assessment or drain, s | Successful HTTP samples | HTTP p50 / p95 / p99, ms |
| --- | ---: | ---: | ---: |
| SQLite | 12.81 | 620 | 1.44 / 11.57 / 28.14 |
| PostgreSQL | 12.33 | 600 | 1.34 / 11.99 / 24.17 |
| MySQL | 12.38 | 590 | 2.43 / 17.04 / 71.51 |
| MariaDB | 12.87 | 620 | 2.31 / 16.03 / 27.71 |

Every engine saved five scans and five evaluations and returned all 148 findings. The HTTP samples had zero errors. A direct Grype replay of the five saved SBOMs matched all 148 namespace, advisory and package keys. The lifecycle fixture checked simultaneous claimants, catalog and severity changes, provider failures, retained historical findings, and affected to verified to rollback to verified. It observed two remediation episodes, two confirmations, one rollback alert and zero confirmations for an unverified fix or repeat.

## Catalog overlap

A local Grype import ran for 14.88 s while real Syft and Grype PIDs were active on four vCPUs and 8 GiB. Five projects saved all five scans and evaluations, and the import interval recorded about 7.18 GB of block reads and 4.18 GB of block writes. Grype accepted the reinstalled catalog with the same schema and build and a different import digest. A direct replay against the reinstalled catalog matched all 148 finding keys from the overlapping assessments. The launcher's original artifact check expected an identical digest and reported a failure after the import and assessments succeeded. The updated check validates catalog identity by schema, build and Grype validity, and retains both digests for comparison. This measured reinstall contention. The changed-advisory and rollback checks used the controlled lifecycle fixture.

## Engineering fixes and paired results

A retryable failure in a full four-job batch made the foreground worker sleep a full poll before claiming again. The [worker](../../src/onboarding.rs) now continues after a full batch. In the five-project fault replay, the first source was temporarily unavailable and the next three jobs succeeded. The fifth job's start moved from 15 seconds after the fourth finish to the same database second. The failed target retained its 60-second retry schedule. All five targets recovered through the normal schedule and assessment commands, and SQLite integrity checks passed.

The [technology projection](../../src/api/portfolio.rs) keeps up to 128 entries within its existing 2 MiB retained identity budget and emits each inferred language once per inventory. First-seen order, digest-aware selection and the portfolio query's existing bounds determine the result. The frozen replay used the same SQLite backup, CPU, client sequence and seed on both binaries.

| Frozen Overview clients | Baseline p50 / p95 / p99, ms | Fixed p50 / p95 / p99, ms | Baseline / fixed responses/s |
| ---: | ---: | ---: | ---: |
| 1 | 239.39 / 251.17 / 262.64 | 47.81 / 54.96 / 62.44 | 4.30 / 20.49 |
| 4 | 957.26 / 1,066.95 / 1,070.73 | 190.90 / 225.94 / 230.85 | 4.17 / 20.24 |

The 50-project Overview response was identical. The four-client replay lowered logical reads per response from 123.6 MB to 47.4 MB and peak API anonymous RSS from 94.7 MiB to 69.7 MiB. On the frozen 100-project case with four unpaced clients, useful API throughput rose from 5.45 to 17.14 responses/s and Overview p95 fell from 2,432 to 921 ms. Its Overview retained the partial-results flag and the same response hash.

The fixed release binary SHA-256 is `76ab739a08a38312d599282a11ee409c08595df0facb727ee0dad66673378b12`. Rust 1.100.1 passed formatting, locked offline release compilation, Clippy with warnings denied, and 171 unit plus 25 integration tests. The default test invocation left 39 opt-in tests ignored. The separate lifecycle qualification passed on SQLite, PostgreSQL, MySQL and MariaDB with the fixed binary.

## Measured operating limits and hosting guidance

The fixed 50-project replay passed the four-client Overview criterion, returned a complete global Overview, and published 50 evaluations and 50 accepted notifications on every tier.

| Tier | Recommended workers | 50-project drain before / after, s | Overview p95 before / after, ms | Fixed Overview p99, ms | Highest tested complete interactive portfolio |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 vCPU / 2 GiB | 1 | 320.14 / 329.40 | 984.33 / 146.23 | 182.03 | 50 |
| 2 vCPU / 4 GiB | 2 | 135.35 / 135.79 | 845.57 / 163.40 | 227.86 | 50 |
| 4 vCPU / 8 GiB | 4 | 69.69 / 83.22 | 825.45 / 192.77 | 257.08 | 50 |
| 8 vCPU / 16 GiB | 8 | 61.57 / 44.69 | 741.13 / 157.65 | 241.04 | 50 |

The 8 vCPU live replay combines the fix with an increase from four to eight workers. The frozen replays isolate the projection change. The live 1 and 4 vCPU drains increased while Overview became faster. The 2 vCPU drain was nearly unchanged. Two workers are the 2 vCPU recommendation because they offered a similar drain with lower latency and memory use than four.

The matrix and follow-ups verified identical canonical inventories, complete normalized Grype findings and durable occurrence states for 914 original, 200 fixed and 25 repeated assessments. The 100-project original runs covered 27,480 inventory components each and drained in 127 to 771 seconds. The complete interactive capacity at an untested count between 50 and 100 remains an estimate. The 250 ms p95 criterion is an engineering target for this replay.

Use 1 vCPU and 2 GiB for a small deployment that tolerates a roughly five-and-a-half-minute measured 50-project drain. Use 2 vCPU and 4 GiB when the same burst needs roughly two and a quarter minutes. Use 4 vCPU and 8 GiB when catalog residency and faster bursts matter. Use 8 vCPU and 16 GiB when the measured 45-second burst justifies the larger tier. For budgeting, allow around 12 GiB of free SSD space for the current catalog and two full working copies, plus operating system space, the database, retained history and backups. The workstation timings qualify the fixture workload. The proposed host's capacity is a deployment estimate until an isolated replay covers its storage, project mix and client arrival rate.

## Reproduce

Use a local Docker host with cgroup v2 and the existing [deployment image](../../bench/deployment-engines.Dockerfile). Set `ASE_BENCH_RUNTIME` to a directory containing the release binary named `ase`, `ASE_BENCH_PROVIDERS` to the directory containing the pinned provider binaries, and `ASE_BENCH_CACHE` to a valid Grype v6 cache. Grype checks the catalog's digest and freshness. The measured binary is the [combined projection and dashboard candidate](portfolio-optimization-2026-12.md) based on `07e2dc89a0bf4d7972ec23e8d14b396652320d32`.

| Artifact | SHA-256 |
| --- | --- |
| A.S.E. release candidate | `11393e6496b9819f75fc98402277c59920e7596cd8ee796647c4128b1f82fc63` |
| Syft 1.57.2 | `17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5` |
| Grype 0.122.0 | `a9f39bf31dbe7b863dc458aade4cb94c10f672921ff2393c0d018101e023e42c` |
| Grype database v6.1.11, 4,177,039,360 bytes | `7165567103ffe96eab7f8655eebcc7d5824131ac3e6edeee8c837ab25252ce38` |

Choose a physical-core affinity set that matches the local host topology. Run every command serially.

```bash
output=$(mktemp -d var/state/ase-capacity-replay.XXXXXXXX)
declare -A cores=([1]=6 [2]=6,8 [4]=4,6,8,10 [8]=0,2,4,6,8,10,12,14)
declare -A workers=([1]=1 [2]=2 [4]=4 [8]=4)
run_trial() {
  local cpu=$1 projects=$2 worker=$3
  ASE_BENCH_TMPFS="$((256 + 160 * worker))m" bash bench/capacity.sh sqlite \
    "$output/c$cpu-p$projects-w$worker" "${cores[$cpu]}" "$cpu" "$((2 * cpu))g" "$projects" \
    --workers "$worker" --clients 4 --capacity --simultaneous --deadline 1000
}
for projects in 1 5 10 25 50 100; do
  for cpu in 1 2 4 8; do
    run_trial "$cpu" "$projects" "${workers[$cpu]}"
  done
done
for pair in "1 2" "2 1" "2 4" "4 2" "8 2" "8 8"; do
  read -r cpu worker <<< "$pair"
  run_trial "$cpu" 25 "$worker"
done
PYTHONDONTWRITEBYTECODE=1 python3 bench/capacity_summary.py "$output" --compare-evidence > "$output/summary.json"
```

Retain `resources.csv`, `cgroup-final.json`, `active-io.json`, `queue.json`, `http.json`, the worker and delivery receipts, and the settled Overview. Run evidence comparisons after measurements. The comparison removes Syft's generated inventory serial and timestamp, then compares the canonical inventory, normalized finding records and durable occurrence states for each target across trials.

For the Chromium and unchanged-evidence replay, set `ASE_BENCH_IMAGE=ase-local:deployment-bench-browser` and run the five-project, two-worker SQLite cell into a fresh directory with `--browser --unchanged`. For the database spot checks, use the same CPU and worker count, select `postgresql`, `mysql` or `mariadb` in the launcher, and supply `ASE_BENCH_TLS` with `ca.pem`, `server.pem` and `server.key`. Generate a fresh fixture certificate with IP SAN 127.0.0.1. Use four clients and two workers. The SQLite-specific `--capacity --simultaneous` flags apply only to SQLite.

The [catalog launcher](../../bench/capacity_catalog.sh) verifies the local seed SHA-256 and imports the raw database into a writable private copy with networking disabled. Allow space for the seed copy and the import's temporary file. The diagnostic records the overlapping scanner PIDs and checks that the new catalog is valid and retains the schema and build.

```bash
export ASE_BENCH_CATALOG_SHA256=7165567103ffe96eab7f8655eebcc7d5824131ac3e6edeee8c837ab25252ce38
bash bench/capacity_catalog.sh "$output/catalog-overlap" 4,6,8,10 4 8g 5 2
```

For the read ramp, mount a completed trial directory read-only at `/seed`, mount the scripts read-only at `/bench`, and use a fresh writable `/work` with the same CPU and memory limits as the matrix. Use `/usr/bin/python3 /bench/capacity_api.py /seed/ase.db` as the container entrypoint and arguments. The script copies the database before writing the invalidation fixture. Add `--overview-only --levels 1 4 --seconds 12` for the paired 50-project replay.

The [queue and scratch fault harness](../../bench/capacity_faults.py) uses the launcher's `/runtime`, `/providers`, `/cache` and `/work` mounts. Invoke it in a disconnected container with `--expect delayed` for the original binary and `--expect immediate` for the fix. Use a separate control profile each time. Invoke `--fault scratch` with a 16 MiB `/tmp` tmpfs, then `--fault scratch-recover` with ordinary scratch and the same workspace. For the memory fault, use the five-project capacity invocation with `128m` RAM and a 90-second deadline, and inspect the recorded cgroup OOM events and SQLite state before restarting at 2 GiB.

To replay the fixed cells, reset `output` to a fresh directory, set `ASE_BENCH_RUNTIME` to the fixed binary's directory, and use the same `run_trial` function with `run_trial 1 50 1`, `run_trial 2 50 2`, `run_trial 4 50 4`, and `run_trial 8 50 8` in that order.
