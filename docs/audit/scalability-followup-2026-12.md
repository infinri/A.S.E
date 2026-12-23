# A.S.E. Portfolio scalability follow-up

The prior fixed release, `b65c2b1f39a4`, returned a complete 100-project Overview at 746 ms p95 with four paced clients and ten recurring assessments on 1 vCPU and 2 GiB. This follow-up compares the same fixture, exercises browser admission separately, and uses a real 24-hour clock for endurance. [Prior Portfolio baseline](portfolio-reliability-2026-12.md) [Earlier partial endurance run](reliability-2026-12.md)

## Portfolio Overview at 100 projects

The previous exact release `b65c2b1f39a4` and combined candidate `9fec99750573` ran on successive copies of the same settled 100-project SQLite fixture, candidate first. Each used one pinned logical CPU, 2 GiB RAM, zero swap and disconnected networking. Four clients probed authenticated Targets, Overview and operational health in sequence, paused 400 ms, then repeated. Ten scheduled assessments used real Syft and reused their existing Grype scan and evaluation IDs. The shared host and its storage remained active.

| Active measurement | Previous release | Candidate |
| --- | ---: | ---: |
| Overview p50 / p95 / p99, ms | 581.57 / 897.44 / 1,052.43 | 190.39 / 325.31 / 369.15 |
| Complete Overview responses | 175 / 175 | 305 / 305 |
| All HTTP responses, HTTP 200 | 525 | 915 |
| Assessments completed | 10 / 10 | 10 / 10 |
| Assessment drain, s | 49.74 | 50.43 |
| Sampled peak cgroup memory, MiB | 567.4 | 526.1 |
| OOM kills | 0 | 0 |

The candidate lowered p95 56% from the earlier 745.73 ms measurement and 64% from the adjacent 897.44 ms run. Candidate p95 remained 75.31 ms above the 250 ms target at 100 projects. Cold loads and workloads that change selected evidence have separate costs. The results cover four paced readers on the pinned SQLite fixture. Occurrence and technology drill-down paths retain detailed records.

An instrumented baseline run put the median application phases at 212.34 ms for findings, 229.30 ms for remediation plus activity, and 25.77 ms for warm technologies under concurrent assessment. SQLite stores its component count after the raw inventory BLOB. A direct projection replay of the 100 observations took 24.45 ms before the limit and 2.37 ms after selecting the ten recent IDs. Overview now chooses candidate inventory activity by descending date and lexical ID within the existing evidence cap before loading count data. It also counts findings without rendering thousands of detailed rows. Both display paths share the same finding correlation, age, severity, and completeness logic. The technology projection keys and byte and entry thresholds remained unchanged.

The independent frozen replay deliberately changed inventory dates to create reverse chronology and same-second ID ties. Across both versions, the normalized global and project-scoped Overview and Vulnerabilities response bodies matched byte for byte. SHA-256 was `2c1d533328ec19a19e7bff5281ddef6481fa4766b5439ffa376c0e8f2e48ea00`. The selected ten activity records matched the fixture's independent ordering query. The responses retained all 26,946 package identities and 2,960 provider matches. The mixed-provider finding unit fixture compares counts with and without detailed rows.

Backend production changes relative to the pre-qualification working source add 219 physical lines and remove 142, net 77, excluding tests. The changes span `src/api/portfolio.rs`, `src/api/portfolio/evidence_detail.rs`, `src/api/portfolio/findings.rs`, and `src/store/portfolio.rs`. No schema changes were needed.

The measured launchers, phase probes, comparison JSON and source differences are under `var/state/portfolio-scalability-2026-12-22`. Replay with the fixed capacity seed, pinned providers and local container using the retained launcher.

```bash
evidence="$PWD/var/state/portfolio-scalability-2026-12-22"
previous="$PWD/var/state/portfolio-reliability-2026-12-22/build/combined-runtime"
for trial in repeat-previous repeat-candidate same-input-previous same-input-candidate; do
  mkdir "$evidence/$trial"
done
bash "$evidence/run.sh" "$previous" "$evidence/repeat-previous" active.py
bash "$evidence/run.sh" "$evidence/candidate-runtime" "$evidence/repeat-candidate" active.py
python3 -B "$evidence/summarize.py" "$evidence/repeat-previous/active.json" "$evidence/repeat-candidate/active.json"
bash "$evidence/run.sh" "$previous" "$evidence/same-input-previous" equivalence.py
bash "$evidence/run.sh" "$evidence/candidate-runtime" "$evidence/same-input-candidate" equivalence.py
cmp "$evidence/same-input-previous/responses.json" "$evidence/same-input-candidate/responses.json"
```

## Concurrent dashboard admission

The previous dashboard fetched session, targets and profile at startup, then requested Overview and operational health in parallel. Overview uses neither targets nor profile. Operational health opens a database connection, checks the migration ledger and builds per-project detail even though Overview shows two status badges. In the previous browser evidence, those two concurrent data requests accounted for all HTTP 429 responses at eight and twelve users.

The dashboard now loads targets and the operator profile when a view first needs them. Each authenticated Overview startup makes one session read and one Overview read before rendering. The health request begins afterward and updates the two badges independently. Route generations guard writes to the dashboard during navigation, and refresh and logout clear cached session data. The API retains its eight-request limit, authorization checks and existing bounded retries. The dashboard change is 68 inserted and 30 removed production lines, net 38, against the prior fixed source.

A disconnected frontend-only A/B used the same 100-project SQLite backup, release `b65c2b1f39a4`, actual Chromium, one pinned vCPU, 2 GiB RAM, and zero swap. Both arms intercepted the same static asset request with the corresponding source, so the server binary and request admission logic stayed identical. Each level used one wave spaced 250 ms apart and two simultaneous waves. Each trial completed all 75 Overview starts, all 75 health updates and 15 sidebar transitions.

| Users | API requests, initial / revised | HTTP 429, initial / revised | Overview render p95, initial / revised |
| ---: | ---: | ---: | ---: |
| 1 | 15 / 9 | 0 / 0 | 324 / 317 ms |
| 4 | 60 / 36 | 0 / 0 | 1,208 / 1,153 ms |
| 8 | 141 / 72 | 21 / 0 | 2,030 / 2,436 ms |
| 12 | 236 / 131 | 56 / 23 | 3,281 / 3,350 ms |

The eight-user browser queue had zero HTTP 429s with the frontend change alone. At twelve users, the remaining rejections were all Overview requests during the simultaneous waves. The frontend comparison measures demand reduction. Latency still depends on the cost of admitted Overview requests.

The compiled combined release `9fec99750573` also rendered all 75 starts and health updates and passed all 15 sidebar transitions. It recorded zero raw HTTP 429s at one, four and eight users. The simultaneous twelve-user waves recorded 23 responses with HTTP 429, including 22 on Overview and one on operational health. The twelve-user staggered wave had zero 429s. Browser render p95 was 252, 1,284, 2,080 and 3,095 ms respectively, including assets and JavaScript execution. The serial direct API test against this release measured 1,406 ms on cold Overview and a 51.3 ms warm median. All 100 project IDs, 26,946 packages and 2,960 occurrences matched the independent evidence, and the 101st audit event did not mark the Overview partial.

In the compiled release's password-session test, Health loaded the target list once, and Configuration and Notifications reused the same list and profile. A project auditor stayed scoped to its allowed project. Cross-project lifecycle and instance-health reads returned HTTP 403. The fixture used pinned loopback HTTPS.

Reproduce using `var/state/dashboard-throughput-2026-12-22/run.sh` with `ASE_PORTFOLIO_CPU=10` on the same workstation topology or an equivalent free physical core. The script uses the existing cached browser image, network-disabled container, read-only seed, pinned provider binaries and catalog. Run `replay.py --levels 1 4 8 12 --activity --drilldowns` with the compiled runtime directory and a fresh writable output. The frontend-only replay adds `--asset /tool/app.initial.js` or `--asset /tool/app.candidate.js` and uses the same previous binary for both runs. Evidence directories are `control`, `frontend` and `combined`. The role checks use `route-contract.py` against the compiled runtime and synthetic password-auth accounts through a pinned loopback HTTPS fixture.

## Projection reuse, retention, and invalidation

The isolated replay used the 95.5 MB, 100-project capacity database, real pinned Syft and Grype, four paced Overview clients, a single worker, 1 vCPU and 2 GiB RAM with no swap. The source database, provider binaries and catalog were mounted read-only. The fixture cloned the database and project files into its private workspace. It launched the API and worker as separate processes, warmed the Overview, added three dependencies to project 3 and scheduled that project with nine unchanged controls. It then reverted the source and reassessed project 3 with the same warm API process.

The prior release's first Overview took 1,555.9 ms and read 894.6 MB of logical process input. Each of five immediate warm requests read 97.8 MB and took 110.7 to 121.4 ms. Logical process reads are the Linux `rchar` counter and include all sources read by the API process, including database reads satisfied by page cache. The direct cache contract separately confirms that a matching snapshot ID and digest suppress the inventory blob and that an incorrect digest fetches it.

The baseline returned 221 successful Overviews during changed and reverted assessments. The first candidate replay returned 235 and passed the same accuracy checks. Its warm median was 66.5 ms versus 115.8 ms and warm logical reads fell from 97.8 to 15.0 MB. The complete serial response values matched exactly. During the changed-inventory phase the single paired p95 increased from 744.75 to 973.28 ms, while rollback p95 fell from 859.81 to 509.27 ms. The candidate measurement overlapped compilation on separate cores and shared storage. Portfolio package totals moved from 26,946 to 26,947 and back. The unique canary package appeared only in the changed project, then disappeared. The reverted inventory matched the original after removing Syft's generated serial number and timestamp. Current findings returned to the original counts and the 11 additional findings remained tracked as historical evidence, with no remediation rows. All 100 original inventories, 100 scanner reports, 100 evaluations and 2,960 occurrence states matched after the replay. Both SQLite integrity checks passed. Sampled peak change-phase memory was 530.9 MiB including page cache and the cgroup recorded zero OOM kills.

After compilation finished, a serialized repeat on the same benchmark core measured changed-selection p95 of 657.67 ms on the baseline and 373.03 ms on the candidate. Rollback p95 was 817.65 and 369.15 ms. The baseline and candidate returned 238 and 237 successful responses across both phases. Serial warm median was 109.08 and 47.98 ms. Peak cgroup memory including page cache was 654.4 and 496.4 MiB. Both replays preserved the original evidence and passed every scope, queue and integrity assertion. The candidate missed the 250 ms target for this workload. The changed phase measurements varied with other host work across the two comparisons.

The retained projection regression fills the 128-entry cache, verifies FIFO eviction, fills the 3 MiB accounted identity budget and verifies byte-budget eviction. These caps apply to the reusable cache entries and accounted identity bytes. A request can hold a shared reference to an evicted entry until it finishes. The production admission gate and per-request portfolio limits still bound concurrent work. The 128 MiB inventory and 32,000-technology guards still apply to a view even when its input projections are already warm.

Replay `bench/projection_replay.py` in the existing network-disabled 1-vCPU benchmark container. Mount `bench` at `/bench`, the earlier `c1-p100-w1` directory at `/seed`, the release runtime at `/runtime`, and the pinned providers and catalog at `/providers` and `/cache`. Use a fresh writable `/work`, execute `python3 /bench/projection_replay.py`, and retain `projection-replay.json`, API and worker logs. Raw captured evidence is under `var/state/projection-scalability-2026-12-22`.

## Hardware sizing on the candidate

The exact candidate `9fec99750573` ran six serial hardware trials against fresh copies of the same settled SQLite seed. Each trial ran ten unchanged real assessments on a 100-project database with four paced API clients and one worker. The API warmed Overview once before the timed interval. The Linux host shared its storage with other processes. Docker networking was disabled, provider assets and catalog were mounted read-only, and swap was disabled. CPU masks added separate physical cores as quota increased.

| Trial order | CPU mask | vCPU / RAM | Overview samples | Overview p50 / p95 / p99, ms | Drain, s | Full-driver peak memory, MiB | Full-driver CPU, s |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 8 | 1 / 2 GiB | 241 | 126.71 / 234.38 / 393.81 | 34.87 | 554.9 | 36.59 |
| 2 | 8,10 | 2 / 4 GiB | 154 | 66.79 / 161.39 / 219.33 | 19.04 | 553.6 | 30.80 |
| 3 | 8,10,12,14 | 4 / 8 GiB | 142 | 72.63 / 208.69 / 235.51 | 18.04 | 499.9 | 33.33 |
| 4 | 8,10 | 2 / 2 GiB | 156 | 78.58 / 182.11 / 214.22 | 19.80 | 544.7 | 32.02 |
| 5 | 8 | 1 / 2 GiB | 246 | 129.34 / 234.02 / 404.36 | 35.85 | 508.4 | 37.68 |
| 6 | 8,10 | 2 / 2 GiB | 154 | 70.60 / 173.60 / 245.50 | 19.06 | 550.0 | 30.91 |

All 60 assessments succeeded and reused their original scan and evaluation IDs. All 3,279 HTTP requests returned 200, with complete counts in every one of the 1,093 Overview responses. Each restored seed copy retained 100 snapshots, scans, and evaluations and 2,960 occurrences. All six integrity and foreign-key checks passed. The CPU and peak memory counters include initialization and load for the complete driver. Drain durations and Overview percentiles cover the active interval.

For the measured 100-project workload, **2 vCPU and 2 GiB is the smallest tested configuration with consistent latency margin across repeat trials**. Its two p95 values were 173.60 and 182.11 ms, a 67.89 to 76.40 ms margin to the target. The new 1 vCPU trials both came within target with about 16 ms of margin, and the earlier exact-candidate test measured 325.31 ms at the same tier. The 2 vCPU control achieved the target while holding RAM constant. The 4 vCPU trial drained assessments about one second faster than the 2 vCPU/4 GiB trial and had higher observed p95. These six trials cover warm SQLite reads and unchanged reassessments.

A separate 2 vCPU and 2 GiB candidate run repeated the changed and reverted selection fixture with one worker and four readers. Overview p95 was 206.20 ms for the change phase across 154 responses and 205.20 ms for rollback across 28 responses. The worker completed all ten jobs in the change phase and the one rollback job, with no held leases or failures. Peak cgroup memory was 552.9 MiB and there were zero OOM kills. All 2,960 original occurrence states and the original inventory, scan and evaluation hashes matched. The result covers one controlled source change and one rollback. Cold startup, multiple simultaneous changes, catalog refresh contention and prolonged growth still need separate sizing evidence.

The changed-selection hardware run is retained at `var/state/projection-scalability-2026-12-22/hardware-2vcpu-2g`. Reproduce it with the retained `run-hardware-replay.sh`, `ASE_PROJECTION_CPU=8,10`, `ASE_PROJECTION_VCPUS=2`, the candidate runtime directory and a fresh output path.

Raw records, effective cgroup limits, the CPU topology and input digests are under `var/state/portfolio-scalability-2026-12-22`. Sample percentiles use the nearest rank. Reproduce each disconnected trial serially using the retained launcher. Its database and pinned catalog paths match the earlier active replay.

```bash
evidence="$PWD/var/state/portfolio-scalability-2026-12-22"
trial() {
  mkdir "$evidence/replay-$1"
  ASE_PORTFOLIO_CPU="$2" ASE_PORTFOLIO_VCPUS="$3" ASE_PORTFOLIO_RAM="$4" \
    bash "$evidence/run-hardware.sh" "$evidence/candidate-runtime" \
    "$evidence/replay-$1" hardware.py
}
trial 1vcpu-2g 8 1 2g
trial 2vcpu-4g 8,10 2 4g
trial 4vcpu-8g 8,10,12,14 4 8g
trial 2vcpu-2g 8,10 2 2g
trial 1vcpu-2g-repeat 8 1 2g
trial 2vcpu-2g-repeat 8,10 2 2g
python3 -B "$evidence/hardware_summary.py" "$evidence"/replay-*
```

## Regression, compatibility, and production line count

The frozen candidate passed locked offline release compilation, formatting, Clippy for all targets with warnings denied, 173 unit tests and 25 CLI integration tests. The test set includes a projection-retention boundary check and mixed-provider parity between the summary and detailed finding paths. The existing four-engine tests exercised warm invalidation and recent activity, package behavior, lifecycle, portable database transfer and native restore. PostgreSQL, MySQL and MariaDB passed eight opt-in contracts each. Each restore matched 25 fixture records across 19 tables and the SQLx migration ledger. SQLite ran the release executable. The server fixtures ran a debug executable compiled from the same frozen source. The warm Overview check changed inventory selection from a separate process, then verified the new current item, retained historical item, and unassessed status until evaluation. Use the existing [database contracts](../../qualification/database_contracts.sh) or the disconnected runner under `var/state/projection-scalability-2026-12-22`.

| Engine | Native fixture backup, s | Native fixture restore, s |
| --- | ---: | ---: |
| SQLite | 0.008 | 0.002 |
| PostgreSQL 18.1 | 0.228 | 0.245 |
| MySQL 8.4.10 | 0.114 | 0.365 |
| MariaDB 11.8.9 | 0.065 | 0.165 |

The production diff against the source of the previous fixed release adds 287 physical lines and removes 172, net 115. This is 219 additions and 142 removals in Rust and 68 additions and 30 removals in dashboard JavaScript. Test-only code, qualification scripts, generated output and documentation are outside this count. The change uses the existing database schemas and the existing authentication and request admission controls.

## Production endurance validation

The uninterrupted 24-hour run is deferred until live production validation. The local run and its postflight were stopped on request. The completed targeted benchmarks and regression tests are the qualification evidence for this change. The earlier isolated reliability results and the existing endurance methodology remain documented. [Reliability qualification](reliability-2026-12.md)
