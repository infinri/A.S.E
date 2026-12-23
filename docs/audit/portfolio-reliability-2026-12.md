# Portfolio Overview reliability at 100 projects

The subsequent candidate reduced Overview latency and startup request volume on the same 100-project fixture. [Scalability follow-up](scalability-followup-2026-12.md)

## Coverage

On December 22, 2026, a cold API process and subsequent warm requests returned a complete Overview for the 100-project capacity fixture. The starting point was a read-only copy of the earlier 95,502,336-byte SQLite database, with one selected Syft inventory and one saved Grype evaluation per project. Expected values came from the selected CycloneDX inventories and persisted Grype reports and occurrences. [Capacity qualification](capacity-2026-12.md)

| Metric | Expected | Previous fixed build | Revised build |
| --- | ---: | ---: | ---: |
| Registered and actively monitored projects | 100 | 100 | 100 |
| Package identities | 26,946 | 18,864 | 26,946 |
| Other technology identities | 163 | 115 | 163 |
| Languages | 3 | 3 | 3 |
| Provider matches | 2,960 | 2,960 | 2,960 |
| Distinct advisories | 53 | 53 | 53 |
| High, medium and low findings | 1,260 / 1,580 / 120 | 1,260 / 1,580 / 120 | 1,260 / 1,580 / 120 |
| Unassessed projects | 0 | Omitted | 0 |
| Partial counts flag | False | True | False |

Selected inventories totaled 91,750,520 raw bytes and the derived projections used about 2.35 MB. The previous guardrails stopped technology accounting at 64 MiB of raw inventories or 20,000 identities, whichever came first. The 2,000-occurrence guardrail also forced the unassessed count to be omitted. The revision gives the current-inventory views bounded 128 MiB and 32,000-identity budgets, a 3 MiB retained projection budget, and a 4,000-occurrence limit for the findings reader. The other evidence readers retain their existing report budgets. [Overview and Technology reader](../../src/api/portfolio.rs) [Findings reader](../../src/api/portfolio/findings.rs)

The Projects pages returned all 100 project IDs and the Technology and Vulnerability drill-downs returned 26,946 packages and 2,960 occurrences with complete-result flags. With the aggregate limits corrected, a legitimate monitoring-schedule POST appended the 101st audit entry. The previous code marked the Overview partial even though the project, inventory and finding totals stayed identical. The corrected Overview showed the newest audit entry and nine preceding items, with complete counts. The Activity view reported that its displayed audit records reached its limit. [Overview and Activity](../../src/api/portfolio.rs)

## Dashboard concurrency and active monitoring

Each comparison ran on Linux x86-64 with CPU 8 pinned, one vCPU of quota, 2 GiB of RAM, zero swap, and no external network. Other workstation activity shared the host and storage device. Chromium ran inside the same resource group as the API. At each concurrency level, one wave opened pages at 250 ms intervals and two waves opened them together. Each user had a separate browser context and used the same local operator credential to perform dashboard session, profile, target, Overview and operational health reads. The one- and four-user waves also loaded Projects, Vulnerabilities and Overview through the sidebar.

The least expensive reads could also be rejected because they share the eight-request admission gate with Overview. The dashboard now retries authenticated reads with up to six seconds of jittered backoff per read, honors a server retry interval within that budget, and clears failed cached operational health reads. The combined candidate rendered all 75 starts and completed every operational health read. At eight and twelve users the API continued to shed requests during startup bursts. Dashboard reads retried successfully. Each build also completed all 15 sidebar transitions with zero HTTP errors. [Dashboard request handling](../../dashboard/app.js)

| Browser users | Starts rendered, previous | Starts rendered, combined | HTTP 429 responses, previous / combined | Successful startup p95, previous / combined, ms |
| --- | ---: | ---: | ---: | ---: |
| 1 | 3/3 | 3/3 | 0 / 0 | 1,229 / 387 |
| 4 | 12/12 | 12/12 | 0 / 0 | 2,316 / 1,237 |
| 8 | 17/24 | 24/24 | 18 / 19 | 7,284 / 2,656 |
| 12 | 17/36 | 36/36 | 39 / 63 | 4,991 / 4,103 |

The first serial Overview after API readiness took 2,097.53 ms on the previous fixed build and 1,759.81 ms on the combined build. The median of the next ten calls was 371.55 and 125.67 ms, respectively. These timings came from one process launch per build. The browser percentiles include only successful starts and use the nearest rank, so p95 often selects the largest sample.

A separate active run started ten due jobs against a copy of the 100-project fixture and ran four users continuously. Each user requested Targets, Overview and operational health, then waited 400 ms. The worker recaptured the local inventories with pinned Syft and reused the existing Grype scan and evaluation IDs because the evidence was unchanged. Each run ended when all ten schedules had succeeded and carried no active lease. Cgroup memory is sampled and includes charged file pages. The active run used HTTP clients. Chromium startup and navigation were measured separately.

| Active workload metric | Previous fixed build | Combined build |
| --- | ---: | ---: |
| Assessment drain, s | 67.38 | 45.98 |
| HTTP responses and errors | 300 / 0 | 558 / 0 |
| Complete Overview responses | 0 / 100 | 186 / 186 |
| Overview p50 / p95 / p99, ms | 2,112.62 / 2,772.97 / 2,950.88 | 420.49 / 745.73 / 1,099.95 |
| Sampled peak total cgroup memory, MiB | 570.2 | 626.2 |
| OOM kills | 0 | 0 |

The complete 100-project Overview exceeded the prior 250 ms active p95 criterion for the 1 vCPU and 2 GiB tier. The assessment and latency figures come from one active replay per build on shared workstation storage. The 24-hour reliability run is tracked separately. [Reliability qualification](reliability-2026-12.md)

## Reproduce

The local evidence directory is `var/state/portfolio-reliability-2026-12-22`. It contains the offline launcher, the coverage JSON files, individual browser and API samples, and source and binary digests. The archived fixed build is `76ab739a08a38312d599282a11ee409c08595df0facb727ee0dad66673378b12`. The combined build is `b65c2b1f39a4c5f26c746e7b2c960f96742923a55d85019ff9509797ad879968`. The combined build passed formatting, locked offline release compilation, Clippy with warnings denied, and 172 unit and 25 integration tests. There were 39 opt-in tests outside the default release test invocation.

Use the completed `var/state/capacity-2026-12-22/c1-p100-w1` fixture, the local `ase-local:deployment-bench-browser` image, and the pinned Syft, Grype and catalog from the capacity replay. The launcher mounts the fixture, inputs and binaries read-only, uses a separate writable output directory per trial, and starts Docker with networking disabled and pulls prohibited. Choose an available physical core, set `ASE_PORTFOLIO_CPU` to its logical CPU, and use the same core for each comparison.

```bash
evidence="$PWD/var/state/portfolio-reliability-2026-12-22"
mkdir -p "$evidence/replay-browser" "$evidence/replay-active"
bash "$evidence/run.sh" "$evidence/build/combined-runtime" "$evidence/replay-browser" \
  replay.py --levels 1 4 8 12 --activity --drilldowns
bash "$evidence/run.sh" "$evidence/build/combined-runtime" "$evidence/replay-active" active.py
```

Verify the cold and warm Overview against the independent expected counts. Compare drill-down totals, the Activity response after the additional audit entry, and all observed render and HTTP statuses. Report percentiles on successful responses and count rejected requests separately.
