# A.S.E. V2 recovery drills, December 22, 2026

The bounded drills use isolated Docker containers with a 1 vCPU quota pinned to one logical CPU, a 2 GiB memory limit, no swap, and no network other than container-local loopback. The projects and HTTP responses are synthetic. Assessment runs use the pinned Syft and Grype executables and the captured December 22 Grype catalog. All scanner timeouts and leases use the production clocks and policy.

The comparison build is the previous capacity release binary, SHA-256 `76ab739a08a38312d599282a11ee409c08595df0facb727ee0dad66673378b12`. The initial follow-up uses the shared offline Rust debug qualification binary, SHA-256 `1ed1b963dbe617adca72aefda9dba3c825780535d051ba8427b9b743d9b62865`. The final release has SHA-256 `b65c2b1f39a4c5f26c746e7b2c960f96742923a55d85019ff9509797ad879968`. Runtime identities, receipts, worker output, and SQLite state are under `var/state/reliability-faults-2026-12-22/`.

## Faults and recovery

| Case | Observation |
| --- | --- |
| Grype exits with status 23 | The worker recorded a retry and retained the previous scan and evaluation. The assessment succeeded 64.354 seconds after the failure on the comparison build, 66.453 seconds on the debug follow-up, and 63.313 seconds on the final release. The final release retained both the original and refreshed inventory and a single pending notification. |
| Grype blocks | A.S.E. killed and reaped the scanner at 120.043 seconds on the comparison build and 120.018 seconds on the follow-up. The same worker retried and succeeded 64.750 and 66.352 seconds later, respectively. |
| Worker killed during Grype scan | The replacement worker claimed the job 3 seconds after the original 600-second lease expired. Recovery took 604.134 seconds on the comparison build and 604.439 seconds on the debug follow-up. Both retained all 35 findings. The follow-up kept the existing pending notification and cleared the lease. |
| OSV returns 429 with `Retry-After: 90` | The comparison worker retried after 60.055 seconds, before the requested interval. The fix carries the validated header through the response error and uses it as a floor when releasing the job's lease. The debug follow-up persisted 90 seconds and retried after 90.084 seconds. The final release retried after 90.037 seconds. Both numeric and HTTP-date values use the existing one-hour bound. |
| OSV returns 503 | The comparison worker retried after 120.057 seconds, the second step of its normal schedule backoff. The debug follow-up retried after 120.106 seconds and the final release after 120.054 seconds. Both OSV failures preserved the original scan and evaluation and kept the advisory observed. |
| CISA KEV primary and mirror and FIRST EPSS all return 503 | The assessment saved its OSV evidence and marked both optional enrichment sources unavailable. The restored local fixtures published successful enrichment on the next scheduled assessment 300.280 seconds later. |
| Grype catalog import killed during staging | The fixture interrupted the import after 109,248,512 bytes had been staged. The active catalog's checksum and status held. The next assessment succeeded within 16.736 seconds, including checksum and status checks. Retrying the import produced a valid catalog in 37.898 seconds. The interrupted import's 104.2 MiB staging file remained. |
| Notification receiver returns 429 | The outbox kept the delivery in retry state and retried after 29.383 to 30.151 seconds on the debug follow-up and 29.896 seconds on the final release. The retry had the same payload and idempotency key. All four transports and their corresponding verified-remediation receipts passed. |
| Notification receiver returns 503 | The final release's foreground worker retried automatically after 30.018 seconds. The receiver observed two identical POSTs with the same idempotency key and the outbox recorded one delivered row. |
| Sender killed after receiver acceptance | A separate run reclaimed the delivery after its 120-second lease for Slack and for the generic webhook. Each receiver observed two identical POSTs with the same idempotency key about 119.76 seconds apart on the debug follow-up. The generic webhook interval was 119.695 seconds on the final release. The outbox retained one delivered row. HTTP receivers can process both submissions if they lack idempotency support. |

The scanner scenarios began with one saved assessment and 35 observed findings. After a failure, the fixture compares the SHA-256 of every existing scan and evaluation report, the advisory occurrence states, and the notification rows. The successful retry adds one scan and one evaluation, keeps all 35 findings observed, and clears the retry count and lease. The failure fixture uses the same scanner pin throughout the scenario. A small launcher calls real Grype when healthy and exits or blocks when an injected fault is enabled.

The worker crash drill kills the worker after observing a scanner process and a durable lease. The harness starts a replacement worker, verifies that the old lease prevents early reclamation, then waits for the original lease to expire. The crash is process-scoped. A scanner can outlive a worker killed directly by PID, so the fixture checks for the orphan and kills it. The packaged systemd unit restarts the worker on failure.

## Running the drills

Use absolute paths to a compatible A.S.E. executable, the directory containing the pinned local Syft and Grype binaries, and the captured Grype catalog. The catalog replay also checks the read-only database seed against its SHA-256 before use. The examples require the locally cached qualification image containing Python, OpenSSL, and the executable's runtime libraries. Choose an available CPU and use a new writable output directory for each drill.

```bash
run_recovery() {
  local output=$1
  shift
  mkdir "$output"
  docker run --pull never --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --cpuset-cpus "$ASE_RECOVERY_CPU" \
    --cpus 1 --memory 2g --memory-swap 2g --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:mode=1777,exec,size=512m -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$PWD/bench:/bench:ro" -v "$ASE_RECOVERY_BINARY:/ase:ro" \
    -v "$ASE_RECOVERY_PROVIDERS:/providers:ro" \
    -v "$ASE_RECOVERY_CATALOG:/cache:ro" -v "$ASE_RECOVERY_CATALOG:/seed:ro" \
    -v "$output:/work" \
    --add-host api.osv.dev:127.0.0.1 --add-host www.cisa.gov:127.0.0.1 \
    --add-host raw.githubusercontent.com:127.0.0.1 --add-host api.first.org:127.0.0.1 \
    --entrypoint /usr/bin/python3 ase-local:deployment-bench-mariadb "$@"
}

mkdir -p "$ASE_RECOVERY_OUTPUT"
run_recovery "$ASE_RECOVERY_OUTPUT/scanner-error" /bench/recovery_worker.py error
run_recovery "$ASE_RECOVERY_OUTPUT/scanner-timeout" /bench/recovery_worker.py block
run_recovery "$ASE_RECOVERY_OUTPUT/worker-crash" /bench/recovery_worker.py crash
run_recovery "$ASE_RECOVERY_OUTPUT/catalog" /bench/recovery_catalog.py
run_recovery "$ASE_RECOVERY_OUTPUT/provider" /bench/recovery_provider.py --natural-intelligence
```

The provider fixture uses TLS certificates from its own temporary CA and verifies that the authorized provider hostnames resolve to loopback. Pass `--expected-first-delay 60` to reproduce the pre-fix OSV retry. The fixture exercises CISA's secondary URL when the primary returns 503. The natural intelligence scenario waits the regular 300 seconds for the next refresh. The catalog drill copies the pinned database to its own writable cache, excludes any staging paths present before the new import, and interrupts real Grype after observing a partial staging file. After interruption it compares the active database checksum and metadata against the original. It runs an assessment before retrying the import, then checks the activated catalog's validity and build timestamp.

Use the [four-transport qualification](../rebuild/notifications.md#reproduce-local-four-destination-delivery) with `--interrupt webhook` and `--interrupt slack` in separate containers. Pass `--foreground-outage` to check that the continuous worker automatically retries a webhook that returns HTTP 503. Pass `--metrics /output/timings.json` to retain receiver timings and the observed retransmission count.
