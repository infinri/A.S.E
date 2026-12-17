# Deployment feasibility on one vCPU and 2 GiB

**Safe with restrictions in the isolated benchmark. Production approval is pending.**
Start with one sequential A.S.E. worker, SQLite, and at most five small projects.
A 2 GiB Droplet running other services needs its own headroom measurement.
Production headroom verification is deferred to the operator. The benchmark
and all workload tests ran on the workstation.

## Measured portfolio runs

The baseline used the release build of `b5d025e`, Syft 1.57.2, Grype 0.122.0,
and the December 16 Grype catalog. Each run used one pinned logical CPU,
a one-CPU quota, 2 GiB RAM, zero swap, a fresh database, a private cold catalog
copy, and a network-disabled container. The dashboard served authenticated
requests while one foreground worker ran the queue. MariaDB 11.8.9 shared the
same cgroup and used a 128 MiB InnoDB buffer pool and verified loopback TLS.
The host was a Ryzen 9 7940HS workstation with local NVMe. Its CPU and disk
latencies do not represent the Droplet.

The fixed portfolio uses 30 to 1,000 npm dependencies per project, known
affected public dependency versions, and Composer and Python manifests in
selected projects. All runs recorded one Grype scan and evaluation per project.
SQLite and MariaDB reported the same finding counts per project.

| Database | Projects | Discover and assess | Idle RAM, cgroup / anonymous + kernel | Peak RAM, cgroup / anonymous + kernel | Idle / active mean / one-second peak CPU | Active HTTP p95 / max | A.S.E. database or full MariaDB datadir |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SQLite | 1 | 5.1 s | 89 / 16 MiB | 2,048 / 157 MiB | 1.15% / 69.5% / 97.6% | 4.8 / 12.3 ms | 0.32 MiB |
| SQLite | 5 | 33.5 s | 17 / 16 MiB | 2,048 / 190 MiB | 1.11% / 67.7% / 99.9% | 30.9 / 125.7 ms | 3.95 MiB |
| SQLite | 10 | 82.5 s | 17 / 16 MiB | 2,048 / 256 MiB | 1.19% / 60.9% / 100.0% | 98.4 / 219.9 ms | 7.68 MiB |
| MariaDB | 1 | 5.7 s | 149 / 113 MiB | 2,048 / 249 MiB | 1.46% / 65.8% / 99.1% | 8.2 / 10.1 ms | 144.7 MiB |
| MariaDB | 5 | 34.5 s | 154 / 113 MiB | 2,048 / 301 MiB | 1.26% / 67.1% / 99.9% | 40.1 / 134.9 ms | 149.6 MiB |
| MariaDB | 10 | 82.2 s | 123 / 113 MiB | 2,048 / 379 MiB | 1.29% / 61.4% / 99.9% | 93.0 / 292.0 ms | 152.9 MiB |

CPU is normalized to one CPU, and idle includes the sampling harness. The
HTTP figures combine the dashboard HTML and JavaScript, target inventory
listing, portfolio overview, and vulnerabilities requests at up to 12.5
requests per second. All 2,680 active requests in the baseline matrix
succeeded. At 10 projects, portfolio overview p95 was 157 ms with SQLite and
139 ms with MariaDB. Vulnerabilities p95 was 13 and 16 ms, respectively.
These timings measure response delivery over loopback before browser rendering.

The cold-start tests initialized and migrated SQLite in 114–213 ms and
MariaDB in 1.13–1.24 s. The first authenticated A.S.E. API response took
5–33 ms after starting the dashboard on an initialized database. An empty
worker's first cycle took 5–16 ms. Build, image pulls and provisioning were
excluded. Across the matrix, sampled Syft subprocess lifetimes were 0.61–1.33 s
per project and sampled Grype lifetimes were 3.74–19.54 s. The sampling
resolution was about 100 ms.

There were no OOM kills in the six baseline runs. Linux charged the cold
catalog's file cache to the cgroup and reclaimed pages under pressure.
Anonymous plus kernel charges after 12 seconds of recovery were 27–55 MiB
for SQLite and 128–201 MiB for MariaDB. Cache-inclusive recovery readings
remained up to about 1.94 GiB. MariaDB's A.S.E. schema used an estimated
0.98–5.88 MiB of table and index storage. An existing shared server already
pays some of the server baseline. This trial did not reproduce concurrent
queries from production services. [Docker resource constraints](https://docs.docker.com/engine/containers/resource_constraints/)

## Catalog and constrained pilot

| Catalog action | Wall | Network received | Sampled CPU time | Peak total RAM / anonymous + kernel | Disk |
| --- | ---: | ---: | ---: | ---: | ---: |
| First download and install | 102.7 s | 220 MiB | 49.9 CPU s | 2,048 / 225 MiB | 3.59 GiB installed |
| Replace the previous day's catalog | 103.9 s | 219 MiB | 53.8 CPU s | 2,048 / 225 MiB | 7.17 GiB transient peak |
| Check already current catalog | 0.65–0.67 s | 10.5–11.6 KiB | 0.026 CPU s | 40 MiB anonymous + kernel, with the prior action's cache still charged | no replacement |

Catalog operations ran separately in their own one-CPU, 2 GiB cgroups with
egress to the official Grype update service. Network received is interface
traffic including protocol overhead. The scan trials used the catalog
read-only and kept the provider's age, integrity and executable pin checks.

| Five projects, SQLite at 0.5 vCPU and 768 MiB | Wall | Peak anonymous + kernel | HTTP p95 / max | OOM |
| --- | ---: | ---: | ---: | ---: |
| One worker, disk-backed scratch | 54.5 s | 195 MiB | 79.8 / 1,834 ms | 0 |
| Two workers, disk-backed scratch | 66.1 s | 295 MiB | 66.0 / 281 ms | 0 |
| One worker, 256 MiB scratch tmpfs | 49.3 s | 184 MiB | 84.7 / 291 ms | 0 |

Each trial reached the cache-inclusive RAM limit. The second worker used
about 100 MiB more anonymous plus kernel memory and took longer to clear the
same portfolio. The default recommendation is one worker. A separate
unchanged recheck retained exactly the same five scan and evaluation IDs.
It took 60.8 s after a 47.3 s first pass in that run. Keep capacity for
discovery and catalog checks even when matching results can be reused.

A separate full, vendor-heavy checkout tested the small-portfolio assumption.
At 1 CPU and 2 GiB it took 56.6 s, recorded 5,767 components and 832 findings,
and peaked at 887 MiB anonymous plus kernel. Syft's sampled peak RSS was
916 MiB. At 0.5 CPU and 768 MiB, Linux killed Syft. The scheduled job failed
and A.S.E. published no inventory, scan, or evaluation from that attempt.
An untuned control on the identical checkout copy and tuning-capable binary
also recorded one cgroup OOM kill and scheduled a retry with no evaluation.

### Syft memory tuning

The release candidate accepts a soft Go runtime memory target for the pinned
Syft subprocess during configured local discovery. The worker still enforces
its normal provider validation, time limits, and coverage. An unset target
preserves the existing behavior. Go can exceed a soft target when the live
heap requires it, so the cgroup remains the hard limit. [Go garbage collection guidance](https://go.dev/doc/gc-guide#Memory_limit)

```toml
[providers]
syft_memory_limit_mib = 512
```

| Frozen checkout | Total wall | Syft RSS peak | Cgroup anonymous + kernel peak | Findings |
| --- | ---: | ---: | ---: | ---: |
| 1 CPU, 2 GiB, default target | 56.6 s | 916 MiB | 887 MiB | 832 |
| 0.5 CPU, 768 MiB, 384 MiB target | 103.7 s | 444 MiB | 490 MiB | 832 |
| 0.5 CPU, 768 MiB, 512 MiB target | 95.8 s | 555 MiB | 528 MiB | 832 |
| 0.5 CPU, 768 MiB, 512 MiB target, 256 MiB scratch tmpfs | 100.9 s | 565 MiB | 532 MiB | 832 |

All tuned runs preserved all 5,767 component identities and all 832 complete
Grype finding records, including package versions, locations, severity and
fix metadata. No tuned run had an OOM kill. The 512 MiB target finished sooner
under the same cap and is the recommended starting point for separately
qualified checkout sizes. With the proposed scratch tmpfs all 775 dashboard
and API probes succeeded, with a 421 ms p95 and a 790 ms maximum. The
half-CPU budget and catalog page reclaim both contribute to the longer
elapsed time.

## Conditional demonstration configuration

- Start with one small project and expand to a maximum of five after measuring
  the actual input. Register projects in staggered waves and run discovery
  and Grype daily. Use 12-hour intervals only when utilization on the
  intended host stays within the budget. Use a separate scan host for large,
  vendor-heavy inputs.
- Use SQLite and share an aggregate **0.5 CPU, 768 MiB hard limit with swap
  disabled** between the worker and dashboard. The tested release providers
  fit in 256 MiB of private executable scratch. Keep the dashboard on
  loopback with authentication.
- Build and fetch provider binaries off-host. Maintain a fresh, verified
  Grype cache. Prefer preparing the daily catalog off-host. On-host
  replacement requires separate scheduling away from scans and ordinary peak
  traffic. Reserve at least 12 GiB of free disk before initial provisioning
  for catalog staging, database, logs and growth.
- The suggested acceptance gates are 1,024 MiB of observed available memory
  before adding A.S.E., ordinary production peak CPU p95 below 40% of one
  vCPU, no sustained swap-in or memory pressure, and sufficient disk on the
  intended filesystem. These are guardrails chosen for the tested budget.
  Confirm them during representative production traffic before deploying.

Use the [small demonstration Compose overlay](../../bench/compose.small-demo.yml)
with a prebuilt release and a preseeded private state directory. It uses
leaf resource caps and a shared parent. Provision the following slice
through the host's ordinary deployment process after production approval.
Keep production services outside the slice. Validate the Docker cgroup
driver, shared limits, and generated Compose service definitions before use.
The overlay was checked with local Docker Compose config resolution.
[Docker Compose override behavior](https://docs.docker.com/reference/compose-file/merge/#replace-value) · [systemd resource limits](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)

```ini
# /etc/systemd/system/ase-demo.slice
[Slice]
CPUQuota=50%
MemoryMax=768M
MemorySwapMax=0
```

Run the [read-only headroom probe](../../bench/host-headroom.sh) on the
Droplet during normal traffic before configuring A.S.E. Use an offline,
prebuilt image and a private, preseeded A.S.E. state directory owned by its
service user. Use the existing [local provider setup](local-providers.md)
for verified provider pins and cache placement. Build the image from this
checkout on a separate machine and transfer it to the Droplet. Set
`ASE_DEMO_IMAGE` to that image tag, set the
[standard Compose environment variables](../getting-started.md#optional-linux-docker-compose-setup),
and install the slice. After seeding the state directory, initialize browser
authentication and start the worker and dashboard using the prebuilt image.

```sh
docker compose -f compose.yaml -f bench/compose.small-demo.yml \
  run --rm --no-deps --pull never --entrypoint ase dashboard auth init --username admin
docker compose -f compose.yaml -f bench/compose.small-demo.yml \
  up -d --no-build --no-deps --pull never dashboard worker
```

Open the loopback dashboard or use an SSH tunnel from an administrator
workstation. Confirm both services report the same parent slice and verify the actual
`cpu.max`, `memory.max`, and `memory.swap.max` in the parent cgroup.

Start one schedule with `ase schedule set --target ID --every-seconds 86400
--scan-grype --refresh-inventory` through the configured worker. Verify
that the first assessment completes and the existing services remain
responsive during the run. Space out first evaluations when adding
projects so each subsequent schedule begins at a different time.

The baseline release SHA-256 was
`e6a705aa269893c4bd015fa099bd69989fd902ba778d720d0d9b8fc04392560b`.
The tuned release SHA-256 was
`6f8dece5e490bb48a9bfc1603ae166526a8012cb5005ac0beb7929cadd6f4aef`.
Formatting, all-target Clippy, and 195 Rust tests passed on the tuned
revision.

## Reproduce the isolated runs

Use a Linux Docker host with cgroup v2, select an idle logical CPU, and
provide the exact verified Syft and Grype binaries and a fresh official
catalog directory. The runtime directory must contain the stripped release
binary from the pinned Docker build. The MariaDB image contains Python for
sampling and the same image is used by both database test modes.

```bash
docker build --tag ase-local:deployment-benchmark .
mkdir -p "$BENCH_RUNTIME"
docker run --rm --network none --entrypoint cat ase-local:deployment-benchmark \
  /usr/local/bin/ase > "$BENCH_RUNTIME/ase"
chmod 755 "$BENCH_RUNTIME/ase"

printf 'FROM mariadb:11.8.9\nRUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*\n' |
  docker build --tag ase-local:deployment-bench-mariadb -
export ASE_BENCH_RUNTIME="$BENCH_RUNTIME"
export ASE_BENCH_PROVIDERS="$PINNED_PROVIDER_DIRECTORY"
export ASE_BENCH_CACHE="$FRESH_GRYPE_CACHE_DIRECTORY"
export ASE_BENCH_TLS="$DISPOSABLE_TLS_DIRECTORY"

for database in sqlite mariadb; do
  for projects in 1 5 10; do
    bench/deployment.sh "$database" "$projects" "$OUT/$database-$projects" "$CPU"
  done
done

ASE_BENCH_CPUS=0.5 ASE_BENCH_MEMORY=768m ASE_BENCH_TMPFS=256m \
  bench/deployment.sh sqlite 5 "$OUT/demo" "$CPU"
ASE_BENCH_CPUS=0.5 ASE_BENCH_MEMORY=768m ASE_BENCH_WORKERS=2 \
  bench/deployment.sh sqlite 5 "$OUT/demo-two-workers" "$CPU"

bench/deployment.sh catalog 0 "$OUT/catalog-first" "$CPU"
ASE_BENCH_CATALOG_SEED="$OLDER_GRYPE_CACHE_DIRECTORY" \
  bench/deployment.sh catalog 0 "$OUT/catalog-replacement" "$CPU"

python3 bench/deployment_summary.py "$OUT"/sqlite-* "$OUT"/mariadb-* "$OUT"/catalog-* > "$OUT/summary.json"
```

For MariaDB, the TLS directory needs a disposable `ca.pem`, `server.pem` with
a 127.0.0.1 IP SAN, and `server.key` with mode 0600. The benchmark starts an
unprivileged local database and generates its own credentials. For a real
checkout comparison set `ASE_BENCH_PROJECT` to a private local snapshot and
run one project. The harness mounts the source read-only.
For the tuning comparison, use the release build that supports the profile
field and set `ASE_BENCH_SYFT_MEMORY_LIMIT_MIB=512` for the second trial.
Use the same project snapshot and catalog for both runs and compare stored
evidence without publishing the SQLite files.

```bash
python3 bench/deployment_summary.py --compare-checkouts "$OUT/checkout-baseline" "$OUT/checkout-tuned"
```

After obtaining a verified SSH destination, this captures a minute of
read-only production data. Repeat during normal busy traffic and consult
existing Droplet graphs for longer history if available.
[DigitalOcean Droplet graphs](https://docs.digitalocean.com/products/droplets/how-to/track-performance/)

```bash
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$CONFIRMED_SSH_DESTINATION" \
  'sh -s -- 12 5 /' < bench/host-headroom.sh
```
