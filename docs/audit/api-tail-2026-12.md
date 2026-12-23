# December 22 mixed API latency investigation

## Scope and controls

The baseline was `f14ea07` and the current implementation was `07e2dc8`. The active rerun used the exact binaries from the original comparison. Only Portfolio Overview of the five probed routes reaches a production code change between these revisions. SQL, bearer authentication, profile refresh and worker source are identical.

All comparisons ran serially on the same Ryzen 9 7940HS workstation, on logical CPU 7 with one vCPU, 2 GiB of memory, zero swap and no container network. The workstation and CPU 6, the other thread on the same core, remained shared. The active runs generated identical five-project fixtures, used fresh SQLite databases and checked zero resident pages on the same Grype catalog before each trial. Syft 1.57.2, Grype 0.122.0 and the December 22 catalog were pinned by hash. Assessment receipts matched across builds.

Each active probe cycle made one authenticated request to each of `/`, `/app.js`, `/api/targets`, `/api/portfolio/overview` and `/api/portfolio/vulnerabilities`, then slept for 400 ms. Connections were fresh and requests were sequential. The measured requests per second are the achieved probe rate under that schedule. The frozen replay used the same order and fresh connections, with no inter-cycle sleep, and reported serial throughput. Both dashboards read copies of the same fully assessed SQLite backup.

## Reproduction of the live signal

The table shows the median of the per-trial nearest-rank percentiles over four runs per build. The order was baseline, current, current, baseline, current, baseline, baseline, current. CPU seconds in the live row cover the sampled active interval for the entire cgroup. Frozen CPU seconds cover the API process over 600 requests per trial.

| Workload and build | Mixed p50, ms | Mixed p95, ms | Mixed p99, ms | Requests/s | CPU seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| Live assessment, baseline | 1.05 | 35.97 | 103.93 | 11.49 | 22.85 |
| Live assessment, current | 1.31 | 47.26 | 147.77 | 11.32 | 24.78 |
| Frozen completed database, baseline | 0.39 | 49.93 | 66.91 | 89.46 | 6.59 |
| Frozen completed database, current | 0.39 | 47.43 | 49.70 | 97.77 | 6.00 |

The four adjacent live p95 changes were +15.06, +26.48, −3.65 and +5.59 ms. The baseline met the 39.23 ms target in four of four trials and current met it in one of four. Across this and the earlier cohort, current was slower in five of seven adjacent pairs. Its median was 44.50 ms against 36.29 ms for baseline, with trial ranges of 32.63–59.10 and 32.61–58.37 ms. The live tail signal therefore recurred. The measurements alone leave its cause open.

All 137 observations at or above an active trial's mixed p95 cutoff came from Portfolio Overview. The same was true of all 107 cutoff observations in the earlier cohort. Since Overview accounts for about one fifth of the mix, mixed p95 lands near Overview p75. Without Overview, the new median-of-trials active p95 was 6.99 ms on baseline and 7.49 ms on current. The static and other API routes contributed no observations at the mixed cutoff.

Every response on all five frozen routes matched its baseline canonical hash. Current reduced frozen mixed p95 in both pairs and used 9% less API CPU per 600 requests on the median. Both frozen sets start with a complete five-project portfolio and run without the 400 ms pause. These p95 values describe the steady-state diagnostic workload. The 39.23 ms target applies to live assessment.

## Worker and data-state controls

A second active comparison held the worker executable at the baseline digest and swapped only the dashboard. Both processes used the same evolving database. This replay timestamped each request and captured Overview package counts, provider-match counts and unassessed-project counts after timing the response. The order was current, baseline, baseline, current.

| Build with pinned worker | Mixed p50, ms | Mixed p95, ms | Mixed p99, ms | Probe requests/s | Active cgroup CPU, s | Active dashboard CPU, s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 1.11 | 52.03 | 133.98 | 11.29 | 23.80 | 1.46 |
| Current | 1.04 | 47.27 | 100.22 | 11.43 | 23.21 | 1.32 |

The two paired p95 changes were −16.97 and +7.46 ms. All 127 active Overview requests per build belonged to progress states observed on both builds. Reweighting Overview to the same state proportions gave p75 of 52.73 ms on baseline and 49.86 ms on current. At 631 packages and 124 provider matches, the median request took 48.86 ms on baseline and 37.19 ms on current, with 21 observations per build. By the 1,630-package state, the medians were 112.85 and 89.19 ms, with 20 observations per build.

Grype was present at the request midpoint for 53 of the 66 Overview observations at or above the mixed p95 cutoff in these four trials. Presence was estimated from process samples about 100 ms apart. It establishes observed overlap, and Grype occupies most of the provider interval. In the same runs the cgroup recorded seconds of CPU, I/O and memory pressure and milliseconds of CPU quota throttling. These counters include the dashboard, worker, providers and probe.

A separate syscall trace of the current dashboard during shared-database assessment recorded 4,283 SQLite file-lock operations. Two read-lock attempts returned `EAGAIN` in one burst. The successful retry started 3.44 ms after the first denial. This shows that SQLite write contention can occur. The burst is small compared with the repeated Overview tail events. Linux run-queue wait accounting was disabled on the host. The trace and the source measurements were collected separately from the headline latency trials.


The next control put the dashboard on the frozen database and the same pinned worker on its own database. The two processes and scanners still shared the CPU, memory ceiling and filesystem. In chronological pairs, baseline to current mixed p95 was 113.12 to 161.62 ms, then 141.31 to 137.42 ms. On each build, mixed p95 was much higher during scanner activity than during its own pre-assessment probes, which used the same seed, process, 400 ms pause and connection policy. The pre-assessment windows were four seconds and contained 45 requests each. This shows that large Overview tails occur with scanner contention while SQLite writes use a separate database. The build-to-build change moved in both directions.

## Source-timed Overview

The diagnostic builds were rebuilt from both revisions and checked for distinct executable digests. An initial profile pair was excluded after the digest check showed that Cargo had reused the baseline executable. Each measurement below is a median over 50 authenticated Overview requests on the same frozen five-project database. The temporary probes counted requested Rust allocation bytes and timed SQLx waits separately from synchronous row callbacks. Stage timings can overlap. SQLx waits include scheduling and result transfer.

| Overview stage | Baseline, ms | Current, ms |
| --- | ---: | ---: |
| Application request wall time | 47.408 | 45.756 |
| Portfolio project query | 0.101 | 0.110 |
| Waiting for inventory rows | 11.014 | 10.472 |
| Inventory decoding and technology accounting in row callbacks | 30.060 | 30.448 |
| Technology processing, including SQL wait and result construction | 40.736 | 39.595 |
| Findings reading and processing | 3.104 | 3.899 |
| Activity assembly | 1.606 | 1.656 |
| Configuration reload including blocking-thread dispatch | 0.035 | 0.032 |
| Bearer verification | 0.00071 | 0.00071 |
| Configuration mutex acquisition | 0.00002 | 0.00002 |
| JSON response encoding | 0.022 | 0.032 |

The current request made about 272,853 allocations compared with 304,036 on baseline, a 10% reduction. Requested bytes fell from 60.18 to 58.08 MB per request. These totals measure allocation traffic. Resident memory is a separate quantity. Inventory decoding and SQLx delivery dominate typical Overview service time in both revisions. The authentication, mutex and encoding measurements are too small to explain the reported millisecond increase.

With the source timers active and the worker writing a separate database, median SQLx observation wait rose from 17.12 to 24.20 ms during scanner activity on baseline and from 14.09 to 25.02 ms on current. Median observation callback time under competition was 68.20 ms and 70.31 ms, respectively. Median configuration load took about 0.12 ms on both and median response encoding took at most 0.07 ms. The profiled active app-side Overview p95 was 189.29 ms on baseline and 184.22 ms on current. Elapsed spans include time spent descheduled. Each build had one instrumented contention trial, so the phase timings identify where requests wait and do not estimate a build-specific production tail.

## Disposition

The mixed p95 increase recurs in the live probe, and the current build fails the 39.23 ms threshold in five of seven headline runs. The exact-state replay and the progress-matched live comparison both favor the current Overview implementation. With a frozen dashboard database, scanner activity raises the tail substantially and the baseline/current direction changes with trial order. The lock trace shows a small retry burst, and the source profiles show lower allocation traffic and little time in authentication, locks in the configuration path or response encoding.

The evidence supports keeping the existing Overview optimization. It establishes sensitivity to shared resource pressure and to the assessment state sampled by the closed-loop mix. The remaining live p95 gap has no demonstrated code-level cause, and the 39.23 ms target is still unqualified for consistent live operation on this shared host. These results cover the SQLite fixture, operator bearer requests and the pinned scanner workload. They leave per-request apportionment of scheduler and I/O waits open.

Formatting and release Clippy with warnings denied passed on pristine `07e2dc8`. All 196 default release tests passed, with 39 opt-in tests ignored. Every measured HTTP request succeeded. The frozen responses matched on all five routes, active worker evidence matched, and no benchmark cgroup reported an OOM kill.

## Reproduce

The raw evidence archive contains the drivers and per-request records. Run the drivers from a fresh sibling directory under `var/state` in the checkout. Supply the original `baseline-runtime/ase` and `candidate-runtime/ase` plus one validated `catalog/6` snapshot. The drivers use the pinned provider directory and the completed SQLite backup at `var/state/performance-f14ea07/sqlite-5/ase.db`. Use a stand-alone checkpointed copy of the same backup. The expected database SHA-256 and image IDs are recorded in the archive. Use the same catalog for both builds while it passes Grype's age and integrity checks.

```bash
python3 -B replay.py api
python3 -B summarize.py runs > active-analysis.json
python3 -B matched.py frozen --count 120 baseline candidate candidate baseline
python3 -B matched.py evolving candidate baseline baseline candidate
python3 -B matched.py contended baseline candidate
python3 -B matched.py contended candidate baseline
python3 -B compare-states.py matched > progress-analysis.json
bash build-profiles.sh
python3 -B matched.py frozen --instrumented --count 50 baseline candidate
python3 -B matched.py contended --instrumented candidate baseline
python3 -B matched.py evolving --trace-locks candidate
python3 -B inspect-matched.py matched > matched-analysis.json
bash verify-release.sh
```

Run each command to completion before starting the next one. The diagnostic allocator and request timers exist only in the extracted source trees. Lock tracing requires child `ptrace` access and is kept separate because it perturbs latency.
