# A.S.E. V2 reliability qualification

The user stopped the isolated endurance run on December 22, 2026 after 5 hours and 26 minutes of measured workload on release binary SHA-256 `b65c2b1f39a4c5f26c746e7b2c960f96742923a55d85019ff9509797ad879968`. The observed window covered eleven assessment cycles, the forced API restart and the first planned advisory fixture change. The six-hour catalog reinstall and the remaining endurance window were outside this run. The separate fault drills and four-engine regressions have their own measured results.

## Endurance workload

- A Linux Docker cgroup pins one logical CPU to a single physical core and enforces a one-CPU quota, 2 GiB RAM and zero swap. The SQLite API, one foreground worker, real Syft 1.57.2 and Grype 0.122.0, four paced HTTP clients, and local Slack-compatible TLS receiver share the cgroup. Docker networking is disabled and there are no published ports. The local receiver hostname resolves to loopback within the container.
- Ten locally monitored projects repeat the npm, Python, npm/Composer and larger mixed lockfile profiles from the [capacity qualification](capacity-2026-12.md). Each target schedules Grype and inventory refresh every 30 minutes. One previously unchanged project gains pinned vulnerable dependencies every three hours to exercise continued delivery. Other projects provide unchanged controls. A separate fixture check added the first phase dependencies and increased one project from 42 to 53 observed findings, retained all 42 prior findings, and delivered one additional notification in 4.54 seconds. The worker polls every five seconds and delivers to the explicit fixture route. These controlled inputs retain the initial vulnerable packages.
- The Grype v6.1.11 catalog was built December 22 at 06:20:55 UTC. The runner imports the pinned local database into a private writable cache every six hours. This exercises real catalog installation; the pinned input represents an unchanged upstream catalog. Local failure drills cover changed responses and interruptions separately.
- The runner kills the dashboard process at hour two and relaunches it after a 15-second outage. Worker and assessment continuity are observed across that window. The process relaunch is performed by the harness, so its time includes an explicit supervisor delay. Separate drills kill a claimed worker and observe the lease transition.
- Four clients cycle through dashboard assets, targets, Overview and Vulnerabilities with a three-second pause. Request records include route, response status, elapsed time and latency. The methodology records each raw 429, distinguishes transport failures during the outage, and computes latency percentiles over HTTP 200 responses. The separate Portfolio verification uses actual Chromium navigations for legitimate user bursts.
- Every five seconds the runner records cgroup CPU usage and throttling, total and anonymous plus kernel memory, memory limit and OOM events, block I/O, workspace and SQLite file size, server-side TCP connection states, scheduled jobs, active leases, successful and failed assessment timestamps and notification state. The SQLite database has no TCP connection count. The test snapshots request and receiver results incrementally so they remain readable if a run fails early.

### Live shakedown and restore

The first workload shakedown enrolled projects before creating the configured catalog cache. The next registered an owner with no matching notification route. After correcting the setup order and owner, the earlier capacity build passed a short shakedown that began at 1:17:50 p.m. Central. The final release started a fresh database and 24-hour clock at 1:27:54 p.m. Central. Only the final release run contributes to its duration.

The capacity-build shakedown completed its first ten assessments and delivered ten distinct receipts by the 125-second sample, with no due schedules or held leases at that sample. An online backup from the live fixture restored ten raw inventories, ten provider reports, ten evaluations and 296 observed occurrences. SQLite integrity and foreign-key checks passed. Copy and API startup took 0.067 s and 0.108 s, respectively. Targets, Overview and Vulnerabilities each returned HTTP 200 on the restored database. The final release reached the same ten assessments and ten distinct deliveries by its 90.1-second sample. Its isolated baseline restore matched the same evidence counts, passed both integrity checks and served all three reads successfully. Backup copy took 0.021 s and dashboard readiness took 0.103 s.

### Measured 5-hour, 26-minute run

The final sample was recorded at 6:53:54 p.m. Central, 19,560.1 seconds after start. The runner captured 3,913 samples with a maximum sample gap of 5.04 seconds. The workload and automatic postflight containers were stopped. A separate offline post-stop restore completed using the persisted database.

| Measure | Result |
| --- | --- |
| Assessments | 110 succeeded, 11 per project, zero failures |
| Assessment queue | Peak nine due and one active lease. Zero due jobs and zero leases at stop |
| Dashboard traffic | 129,140 HTTP 200 responses, zero HTTP 429 responses, 100 connection failures during the induced outage |
| Overview latency | p50 14.34 ms, p95 23.55 ms, p99 29.38 ms across 25,828 successful responses |
| Dashboard recovery | First successful Overview 16.12 s after SIGKILL and 1.05 s after relaunch |
| CPU | Mean 5.20% of one vCPU. 18.06 ms of recorded CPU throttling |
| Memory | 2 GiB peak including file cache. Anonymous plus kernel memory peaked at 288.4 MiB and ended at 128.7 MiB. Zero OOM kills |
| SQLite file growth | 253,952 B to 10,235,904 B including initial assessments. Growth after the first drain was 471,040 B |
| Workspace growth | 32.25 MB including database and measurement logs, excluding the already installed catalog baseline |
| Cgroup block I/O | 456.73 GB reads and 60.08 MB writes |
| Sampled active API connections | Peak three |
| Notification delivery | 11 durable deliveries and 11 distinct accepted keys, zero duplicates or reconciliation mismatches. Peak backlog three |
| Findings and restore | 307 observed findings. All 296 initial occurrence states and initial inventory, scan and evaluation hashes preserved. One new inventory, scan, evaluation and accepted notification after the fixture change |

The database backup copied in 0.021 s and the restored API was ready in 0.104 s. SQLite integrity and foreign-key checks passed, and all three authenticated routes returned HTTP 200. Total cgroup RAM includes reclaimable cached pages, and the partial run cannot establish 24-hour memory, storage, catalog refresh or recovery behavior. The interrupted catalog drill remains a separate observation.

The raw streamed measurements are in `var/state/endurance-2026-12-22/final-run`. The stopped-run summary and restore receipts are in `var/state/endurance-2026-12-22/final-postflight/partial-summary.json` and `partial-restore.json`.

### Reproduce and inspect

Use the locally cached benchmark image, the pinned benchmark sources and binary, and a fresh private output directory. Set `ASE_BENCH_RUNTIME`, `ASE_BENCH_PROVIDERS` and `ASE_BENCH_CACHE` using the [capacity qualification](capacity-2026-12.md). Choose a core that matches the local host topology. Allow space for the seed, installed catalog, replacement during import, database and logs.

```bash
output=$(mktemp -d "$PWD/var/state/ase-endurance.XXXXXXXX")
mkdir "$output/scripts" "$output/run"
cp bench/{endurance,deployment,capacity_fixtures}.py "$output/scripts/"
docker run --detach --pull never --network none \
  --add-host hooks.slack.com:127.0.0.1 \
  --cpuset-cpus 6 --cpus 1 --memory 2g --memory-swap 2g \
  --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:mode=1777,exec,size=416m \
  -v "$output/scripts:/bench:ro" -v "$output/run:/work" \
  -v "$ASE_BENCH_RUNTIME:/runtime:ro" -v "$ASE_BENCH_PROVIDERS:/providers:ro" \
  -v "$ASE_BENCH_CACHE:/seed:ro" -e PYTHONDONTWRITEBYTECODE=1 \
  -e ASE_BENCH_SYFT_MEMORY_LIMIT_MIB=192 --entrypoint /usr/bin/python3 \
  ase-local:deployment-bench-mariadb /bench/endurance.py --seconds 86400
PYTHONDONTWRITEBYTECODE=1 python3 bench/endurance_summary.py "$output/run"
```

Run [the restore check](../../bench/endurance_restore.py) from the same disconnected image and binary in a fresh writable `/work`. Mount the active run read-only at `/source` and pass `/source/ase.db` once the initial ten jobs have drained. Save the resulting JSON outside the active run directory. After a full run ends, repeat with `/source/backup.db` and `--baseline` pointed at the initial JSON. For a stopped run with no final backup, use `/source/ase.db` from the stopped profile. The restore test compares the raw inventory, scan and evaluation hashes for each retained ID and checks the initial occurrence states. It then boots A.S.E. against the restored database and reads the three authenticated routes.

The run directory holds `events.jsonl`, `samples.jsonl`, `http-*.jsonl`, `worker.log`, `catalog.log`, `receipts.jsonl` and the final `result.json`. Require at least 86,400 seconds between workload start and finish, review sampling continuity and fault outcomes, and reconcile the receiver keys with durable deliveries before qualifying the run. A partial summary can be produced while the container is running. Final release data is under `var/state/endurance-2026-12-22/final-run`. The prior shakedown is under `run-3` in the same directory.

## Application and worker recovery

A separate crash drill restored the ten-project SQLite snapshot, started the dashboard under Docker's on-failure restart policy, and sent SIGKILL to the dashboard child process. Docker restarted it once. The first probe failed and the next returned HTTP 200 from Targets, Overview and Vulnerabilities. All three response hashes matched the pre-crash responses. The kill-to-verified-read interval was 0.893 seconds, including the local Docker commands and probe polling.

The candidate recovered an interrupted assessment 604.439 seconds after an unexpected worker kill. The replacement claimed it three seconds after the original 600-second lease expired, kept 35 findings and the existing outbox row, and cleared the lease. The fixture had to terminate a scanner that outlived the direct worker PID kill. The same active foreground worker whose scanner hit the 120-second timeout recovered 66.352 seconds after the timeout. The exact final release recovered from an injected scanner exit in 63.313 seconds.

Killing a Grype catalog import after it staged 109,248,512 bytes left the previous catalog valid and its checksum unchanged. An assessment succeeded within 16.736 seconds after the kill, including verification. Retrying the import took 37.898 seconds. The vendor importer left a 104.2 MiB partial staging file. See the [recovery drill evidence and recipes](recovery-drills-2026-12.md). The foreground worker requires service supervision for process exits. Expired persisted assessment leases control claim eligibility after a replacement starts.

## Disk and memory faults

Five jobs hit ENOSPC in a 16 MiB scanner scratch tmpfs. Each scheduled a 60-second retry and released its lease. The database held zero inventory snapshots, provider scans or evaluations after the failures. After restoring normal scratch space and launching a foreground worker on the same database, all five jobs drained in 79.1 seconds. The recovery left five inventories, five scans, five evaluations and 148 occurrences with no held leases. The replay used the original schedules and passed SQLite integrity and foreign-key checks.

A separate 128 MiB cgroup showed one OOM kill with a 128 MiB peak. The sampled queue held one lease and three immediately due jobs. Restarting against the same database at 2 GiB leaves the original retry and lease timestamps in place. All five jobs drained 428.5 seconds after the restart. The held job completed seven seconds after its original lease expired. The recovered database had five scans, five evaluations, 148 occurrences and five queued deliveries. SQLite integrity and foreign-key checks passed. The reduced limit is a deliberate fault drill below the 2 GiB deployment tier.

Replay the disk fault with [the capacity fault harness](../../bench/capacity_faults.py) and a 16 MiB tmpfs. For a natural recovery, restart the worker with a larger tmpfs and the same profile. Poll schedule success and lease state without resetting schedules. Use [the capacity launcher](../../bench/capacity.sh) with a `128m` cap, five projects and one worker for the OOM drill. Start the worker again at 2 GiB using the persisted profile and observe the original lease expire.

## Portfolio Overview and dashboard traffic

The revised 100-project Overview matched 26,946 package identities, 163 other technology identities, three languages, 2,960 finding matches, 53 distinct advisories and zero unassessed projects. Its complete result stayed complete after the recent Activity feed exceeded its own cutoff. The 1 vCPU active test ran ten real reassessments and four paced HTTP clients. All 186 final-release Overview responses were complete. Overview p95 fell from 2.77 s to 0.746 s and remained above the 250 ms target. Sampled peak cgroup RAM was 626 MiB including cached pages, with no OOM kills.

Actual Chromium users received admission rejections during eight- and twelve-user waves. The final release rendered all 24 of 24 eight-user pages and all 36 of 36 twelve-user pages, compared with 17 of 24 and 17 of 36 on the previous fixed build. The final release recorded 19 and 63 HTTP 429 responses at those levels. Read retries recovered all tested renders. The dashboard now retries read requests with bounded backoff and recovers from a transient operational health error. The server's in-flight API limit stays at eight. Exact browser results, workload design and reproduction commands are in the [Portfolio Overview qualification](portfolio-reliability-2026-12.md).

## Database recovery and backup

The fixed capacity binary (`76ab739a08a38312d599282a11ee409c08595df0facb727ee0dad66673378b12`) ran against disposable PostgreSQL 17.12, MySQL 8.4.10 and MariaDB 11.8.9 servers. Each used a fresh internal Docker network, verified TLS, and a synthetic loopback HTTPS receiver. The fixture killed the server after the receiver took the request and before releasing HTTP 200. The sender failed to commit while the server was down. The saved lease blocked another attempt after the server restarted. After the real 120-second lease expired, a new invocation sent the identical body and idempotency key, recorded delivery, and suppressed further attempts. The receiver observed two HTTP requests and applied one action using its idempotency cache. This is an at-least-once delivery path requiring receiver-side idempotency when acceptance precedes acknowledgement.

| Server | Hard stop to SQL readiness | First send to durable delivery |
| --- | ---: | ---: |
| PostgreSQL 17.12 | 1.548 s | 120.250 s |
| MySQL 8.4.10 | 2.627 s | 119.470 s |
| MariaDB 11.8.9 | 1.556 s | 119.803 s |

A second drill left the same authenticated dashboard process running during each forced stop and restart. `/api/targets` returned HTTP 500 while the database was unavailable. Once SQL readiness returned, the first API request returned HTTP 200 and matched the pre-outage response byte for byte. That request took 21 ms on PostgreSQL, 30 ms on MySQL and 14 ms on MariaDB. On the final Rust candidate, kill to SQL readiness took 1.603, 2.771 and 1.583 seconds respectively. The first API request after readiness succeeded in 53, 32 and 11 ms. Durable notification delivery took 120.328, 119.785 and 120.124 seconds from the first send, with the same retry and receiver-side idempotency behavior.

Separate network-disabled regressions ran the package behavior, monitoring lifecycle, and interrupted transaction and portable transfer fixtures on all four databases. A failed provider added zero assessments or notifications and preserved the last known findings. Fresh unchanged evidence added zero notifications, and the affected, verified, rollback and verified-again sequence retained both remediation episodes and emitted two confirmations and one rollback alert. Both the fixed baseline and the candidate with the final Rust changes (`ae0c09141d7c029ab8c3cf10409efed16a8fbebd55a23afadfc8aa8a656b5347`, debug) passed. The candidate also passed 172 unit tests, 25 CLI tests, 24 opt-in server contracts (eight per engine), `cargo fmt --all --check`, and Clippy for all targets with warnings denied. Each database restored all 25 business records across 19 tables with matching content digests and full SQLx migration ledgers. The restored copy allocated target ID 403 and the application detected the deliberate post-restore mismatch. SQLite integrity and foreign-key checks passed. The candidate archive sizes and timings describe the small fixture.

| Engine | Backup | Restore | Application verification | Archive bytes | Migration rows |
| --- | ---: | ---: | ---: | ---: | ---: |
| SQLite | 0.003 s | 0.003 s | 0.026 s | 253,952 | 21 |
| PostgreSQL 18.1 | 0.115 s | 0.165 s | 0.075 s | 67,900 | 16 |
| MySQL 8.4.10 | 0.165 s | 0.465 s | 0.097 s | 35,260 | 16 |
| MariaDB 11.8.9 | 0.064 s | 0.164 s | 0.084 s | 36,001 | 16 |

Replay the Rust contracts with [the database contract workflow](../../qualification/database_contracts.sh). The local runner used the same test selection and created a fresh database for each test. Reproduce the [native backup and restore](../rebuild/server-backup.md#reproduce-the-populated-recovery-check) with `python3 tests/fixtures/database_transfer.py "$ASE_BINARY" source.toml` and a fresh restore database, then compare the complete migration ledger and run `ase --config source.toml migrate-database --to-config restored.toml --verify-only`. SQLite uses its online backup API into a checksummed archive and restores the archive to a new database file before verification. Reproduce the notification interruption with `python3 qualification/database_outage.py <postgresql|mysql|mariadb> --binary "$ASE_BINARY"`. The local evidence directory `var/state/reliability-db-2026-12-22` retains the runners, raw logs, manifests, migration ledgers and backup checksums. The final matrix receipts are under `sqlite-exact-candidate`, `postgres-exact-candidate`, `mysql-exact-candidate` and `mariadb-exact-candidate`. The subsequent dashboard-only JavaScript change passed all CLI integration tests again. The optimized combined release `b65c2b1f39a4c5f26c746e7b2c960f96742923a55d85019ff9509797ad879968` served the same JavaScript bytes as the revised source.

## Provider availability and pacing

On the earlier capacity release, the OSV worker retried 60.055 seconds after HTTP 429 despite a 90-second `Retry-After`. The fix carries the header through the HTTP response error and applies a retry floor when it releases the schedule lease. The final release retried at 90.037 seconds after 429 and 120.054 seconds after the subsequent HTTP 503. The retry kept the previous scan and evaluation and left the finding observed.

When both CISA KEV endpoints and FIRST EPSS returned 503, the qualification build saved the OSV evaluation with optional enrichment marked unavailable. The finding stayed observed, and enrichment recovered on the next scheduled assessment after 300.280 seconds. The exact final-release notification worker retried HTTP 503 in 30.018 seconds and HTTP 429 in 29.896 seconds, using the same idempotency key and body. [Provider and notification drill details](recovery-drills-2026-12.md)

## Confirmed delivery boundary

A receiver returned 429 during the delivery fixture. A.S.E. retried with the same key and body, and a repeat enqueue reused the stored delivery ID. In a separate trial the receiver accepted the request and the worker died before recording that acceptance. After the 120-second lease expired, A.S.E. sent the same key and body again. A receiver that deduplicates on the key applied one downstream action. Slack incoming webhooks still need receiver-side validation for this ambiguous acknowledgement case. An application-side retry alone cannot establish whether an earlier request took effect.
