# Local monitoring and operator dashboard

## Create a monitoring profile

Use a directory controlled by the operator. Setup writes a new profile,
initializes the selected database and reports health. Existing profile
files are protected from replacement. Plain `ase init` retains the
existing database-only initialization behavior.

```sh
ase init --setup ase.toml --guided --enable-local-worker
export ASE_CONFIG="$PWD/ase.toml"
ase add /absolute/path/to/trusted/project --owner platform --monitor-local
ase start --once
ase doctor
ase start
```

The registration creates an immediately due hourly local schedule in the same transaction as the target. The local worker permission in
this example applies to schedules explicitly configured for local tasks.
Scheduled local discovery runs Syft with the operator's permissions and
records unknown deployment context. The initial due batch captures and
assesses the inventory. The foreground worker then polls for due jobs.
Stop it with Ctrl+C. A process supervisor may restart the worker.
The scheduler persists leases and retries. See [scheduling](scheduling.md).

For unattended SQLite setup, replace `--guided` with `--allow-download`.
This installs the platform's pinned official Syft and Grype releases and
invokes the verified Grype executable's catalog updater in an isolated
working directory. Catalog initialization requires network and disk space
for the expanded Grype database. For offline installation, use
`--syft-archive PATH --grype-archive PATH --grype-cache ABSOLUTE_PATH`.
Both archives are checked against the embedded release pins. The supplied
cache must already contain the supported Grype database layout. Grype
validates catalog integrity and freshness when scanning. Setup with
neither download consent nor archives initializes the database alone.
Use an existing profile with `--config FILE` or `ASE_CONFIG`.

For server storage, choose `--driver postgresql`, `mysql`, or `mariadb`.
Set `ASE_DATABASE_URL` in the process environment. Supply `--tls-ca PATH`
for an internal trusted CA. The profile stores the environment variable
name. Server connections retain the CLI's existing verified TLS settings.

To configure a generic webhook during setup, add
`--notification-host alerts.example.org --notification-owner platform`.
Set `ASE_NOTIFICATION_URL` to the HTTPS endpoint on the selected hostname.
Run `ase start --deliver-to security` to enable delivery to that destination.
Other destination types and custom priority routes use the existing
[notification configuration](notifications.md). OSV lookups and inventory
uploads require separate permissions on the schedule and worker.
`ase doctor` reports unresolved coverage and delivery issues.

## Use the dashboard and API

Set `ASE_API_TOKEN` to a random secret of at least 32 visible ASCII
characters. Supply it through the process environment. For example,
`openssl rand -hex 32` generates a suitable value. Start `ase serve` in
a separate terminal using the same profile. Open the displayed loopback
address and enter the token. Disconnect clears it from the page.
The server accepts an operator bearer token on each API request. The
single operator can read health, targets, schedules and persisted evaluation
evidence and import inventory. The dashboard keeps the token in memory.

| Endpoint | Operation |
| --- | --- |
| GET /api/health | Read the same operational checks as the CLI |
| GET /api/targets | List registered targets |
| GET /api/targets/{id}/inventory | Read the selected normalized inventory and provenance |
| POST /api/targets/{id}/inventory | Import raw CycloneDX or SPDX JSON, up to 16 MiB, with unknown deployment context |
| GET /api/targets/{id}/lifecycle?after=0 | Read current evaluation, risk evidence and up to 100 occurrences. Use next_after for the next page |
| GET /api/targets/{id}/schedule | Read persisted schedule status |
| GET /api/targets/{id}/remediations/{occurrence}?after=0 | Inspect resolution and reopening history |
| POST /api/targets/{id}/schedule/pause | Pause the schedule and fence in-flight publication |
| POST /api/evaluations/{id}/deliveries | Queue delivery to named, configured destinations with JSON `{"destinations":["security"]}` |
| GET /api/evaluations/{id}/deliveries | Inspect persisted per-destination delivery outcomes |

Importing changes the selected inventory. It does not invoke external
providers. Registering a target, asserting deployment context, configuring
schedules or sending notifications requires the corresponding CLI command.
This interface serves the local operator. Multi-user authentication, roles
and tenant boundaries remain separate acceptance requirements.

## Reproduce the constrained SQLite deployment

Use the verified provider archives, December 8 cache and generated affected
Debian OCI archive described in [remediation](remediation.md). Set
`FIXTURE` to the directory containing the two provider archives and
`CACHE` and `ARCHIVE` to their absolute fixture paths. Run from the root
of the repository on a Linux machine using cgroup v2. Select one CPU
available to the Docker daemon.

```sh
cargo build --release --locked
docker run --rm --network none --cpuset-cpus 0 --cpus 1 \
  --memory 2g --memory-swap 2g --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/target/release/ase:/opt/ase:ro" \
  -v "$PWD/rust/bench/local-monitor.sh:/bench.sh:ro" \
  -v "$FIXTURE/syft.tgz:/fixture/syft.tgz:ro" \
  -v "$FIXTURE/grype.tgz:/fixture/grype.tgz:ro" \
  -v "$ARCHIVE:/fixture/fixture.oci.tar:ro" -v "$CACHE:/cache:ro" \
  ubuntu:24.04 /bin/sh /bench.sh
```

The measurement includes the CLI, worker, SQLite and external providers in
one cgroup. The preseeded catalog, host kernel and shared host page cache
affect interpretation. Database server, hosted notification and networked
provider profiles require separate measurements.

### Recorded Linux amd64 run

The December 8 run used the official Ubuntu 24.04 image at manifest
`sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391`,
one pinned CPU, 2 GiB RAM and zero swap. It used SQLite, pinned Syft
1.57.2, Grype 0.122.0 and the December 8 schema 6.1.10 catalog. The
runtime had no external network interface. The fixture was the small
public Debian OCI archive described in the remediation guide.

| Operation or resource | Measured result |
| --- | ---: |
| Install providers from verified local archives, initialize SQLite, generate profile | 1,068 ms |
| Register the OCI archive and configure recurring monitoring | 135 ms |
| Discover inventory, scan with Grype, persist and evaluate | 4,729 ms |
| Read lifecycle / delivery status / idle batch | 6 / 3 / 3 ms |
| Idle worker RSS | 11,100 KiB |
| Idle cgroup memory including charged filesystem cache | 1,929,256,960 bytes |
| Idle cgroup CPU over three seconds | 3,856 microseconds |
| Peak cgroup memory through first scan and idle measurement | 2,008,256,512 bytes |
| Reject invalid pin / recover after restoring profile and resetting due time | 151 / 3,078 ms |
| Peak including recovery | 2,147,483,648 bytes |
| OOM events / OOM kills | 0 / 0 |
| A.S.E. executable / installed provider directory | 23,611,992 / 187,691,328 bytes |
| Preseeded catalog / SQLite database | 3,762,118,754 / 192,512 bytes |

The kernel recorded 6,658 memory-limit hits through recovery. The run
completed at the configured ceiling. This sample covers a small,
offline workload on a shared host. It leaves cold online installation,
remote assessment, server databases, hosted delivery, large inventories
and equivalent competitor workloads for further qualification.
