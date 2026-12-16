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
Each pass handles up to four scheduled jobs and four notification attempts.
After a full successful batch the worker checks that queue again immediately.
Evaluations can trigger a delivery check in the same pass. When neither queue
needs another pass, the worker waits 30 seconds by default. Set
`--poll-seconds` (5–3600) to change this delay. Watched sources are checked
at most once per interval. Retries still respect their stored due times.
Use `--once` to stop after one pass, even with a backlog.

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
If the selected default profile is inaccessible, a directory, or a broken
link, A.S.E. stops before creating a working-directory database. Repair
`~/.ase/monitor.toml` or select the intended profile explicitly.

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
A provider's `report_issue: invalid` means the stored scan could not be
interpreted. Run a new authorized scan. The `evaluation_issue` field
distinguishes a missing evaluation (`missing`), a result that could not
be decoded (`unreadable`), and a provider or scan ID that does not match
(`scan_mismatch`). Confirm the selected inventory and evaluate the current
scan again. Investigate recurring mismatches before relying on the result.

## Use the dashboard and API

Start `ase serve` with the same database profile as the worker. Open the
printed loopback address or follow a Slack evidence link. The dashboard and
its `/view-api/` read endpoints open without credentials and show saved
data from that instance. Project links select a target. Evidence links
select a target and evaluation and can select a match, package group, or
critical-only result set.

Keep the default loopback listener for a local install. For a shared
dashboard, route the address through a private network, VPN, or firewall
allowlist. Anyone who can reach the address can read that instance's
findings. Publishing it on the internet makes those findings publicly
readable. Scope each audience to a separate instance and database where
needed. When forwarding through a reverse proxy, use the backend's loopback
host and port as the upstream Host.

Machine clients and operator changes use the authenticated `/api/` routes
or the CLI. Supply `ASE_API_TOKEN` for operator bearer requests when needed.
`openssl rand -hex 32` generates a suitable token. Docker Compose can load it
from `ASE_TOKEN_FILE`. A dashboard-only deployment can start without either
credential. The dashboard has no settings or mutation forms.

| Endpoint | Operation |
| --- | --- |
| GET /api/health | Read the same operational checks as the CLI |
| GET /api/targets | List registered targets |
| POST /api/targets | Register a source with optional name, owner and declared technology version |
| POST /api/targets/{id}/owner | Assign the target to the owner named in `{"owner":"operations"}`. Future evaluations use that owner's routing. CLI equivalent is `ase assign-owner --target ID --owner operations`. |
| POST /api/targets/{id}/schedule | Enable or replace the recurring schedule. Supply `every_seconds` and the chosen CLI schedule booleans using underscores. Worker permissions and current-observation upload consent still apply. |
| GET /api/destinations | List configured notification destination names |
| GET /api/profile | Read the active revision, named destinations, provider permissions and owner routes |
| POST /api/profile | Update one owner route or worker provider permission using the current revision |
| GET /api/targets/{id}/correlation | Compare current saved provider evidence and report gaps |
| GET /api/targets/{id}/exceptions/{occurrence}?after=0 | Read one occurrence’s exception history |
| POST /api/targets/{id}/exceptions/{occurrence} | Grant a time-limited notification exception with for_seconds, actor and reason |
| POST /api/targets/{id}/exception-records/{exception}/revoke | Revoke the active exception with actor and reason |
| POST /api/targets/{id}/schedule/offline | Set offline Grype assessment of the saved inventory with JSON `{"every_seconds":3600}` |
| GET /api/targets/{id}/inventory | Read the selected normalized inventory and provenance |
| POST /api/targets/{id}/inventory | Import raw CycloneDX or SPDX JSON, up to 16 MiB, with unknown deployment context |
| GET /api/targets/{id}/lifecycle?after=0 | Read current evaluation, risk evidence and up to 100 occurrences. Use next_after for the next page |
| GET /api/targets/{id}/schedule | Read persisted schedule status |
| GET /api/targets/{id}/remediations/{occurrence}?after=0 | Inspect resolution and reopening history |
| POST /api/targets/{id}/schedule/pause | Pause the schedule and fence in-flight publication |
| POST /api/evaluations/{id}/deliveries | Queue delivery to named, configured destinations with JSON `{"destinations":["security"]}` |
| GET /api/evaluations/{id}/deliveries | Inspect persisted per-destination delivery outcomes |

Importing selects the inventory for future assessments. Use the CLI or
authenticated API to assert deployment context, bind local executables,
change schedules and routes, or queue notifications. Optional identity
gateways protect API access. [Organization deployment](organization-deployment.md) · [OIDC gateway](oidc-gateway.md)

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
  -v "$PWD/bench/local-monitor.sh:/bench.sh:ro" \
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

### Interactive setup

In a new working directory, run `ase init` in a terminal. Accept the user
profile at `~/.ase/monitor.toml`, select the database, approve the pinned
downloads and enable the local worker. Run `ase add /path/to/projects` and
confirm that the worker may read and scan that directory. Run `ase start`
to process due work. Use `ase start --once` for one batch. Online OSV
uploads and notification delivery require their own explicit permissions.
An explicit database, explicit profile or ASE_CONFIG takes precedence.
An existing working-directory ase.db retains its legacy behavior. For
noninteractive setup use the options in the installation section above.

### Recovery memory and equivalent provider runs

Two runs per arm used the existing reference container, restricted cgroup,
offline catalog, release executable from master 2b5455b and the same
affected and fixed Debian OCI archives. The second run reversed fixture
and arm order. Fresh containers shared the host page cache. The table
gives both wall times in milliseconds. CPU allocation was identical, but
host load and prior cache residency varied.

| Fixture | Standalone Syft + Grype | A.S.E. inventory, scan and persist | A.S.E. recovery |
| --- | --- | --- | --- |
| Affected | 4,004 / 2,544 | 3,959 / 5,689 | 2,387 / 2,033 |
| Fixed | 3,406 / 4,672 | 2,725 / 6,337 | 1,693 / 3,552 |

The affected first run reached the cgroup limit in both arms. In A.S.E.
recovery, the highest sampled sum of anonymous, file and kernel charges
comprised 16,420,864 bytes anonymous, 2,125,877,248 file and 5,185,536
kernel. Of the file charge, 2,121,277,440 bytes were inactive. The kernel
reported direct reclaim and cumulative full memory stalls of about 257 ms.
The preseeded catalog was 3,762,118,754 bytes. The data attributes this
ceiling primarily to charged file pages with real reclaim overhead. It
does not isolate the charge to a particular file. Every run completed
without an OOM kill. A separate cold-host or large multi-target trial is
still needed for sizing.

To reproduce, run the Docker command above with one extra writable
mount `-v "$RESULT:/evidence"` for an empty directory owned by the
container user. For the standalone arm, also mount the verified Syft and
Grype executables at /opt/syft and /opt/grype and pass `native` after
/bench.sh. Use separate result directories for each fixture and arm. The
script emits per-stage cgroup samples, PSI totals and the JSON report.
Compare the persisted and standalone results with:

```sh
python3 bench/compare.py affected "$ASE_AFFECTED/report.json" "$NATIVE_AFFECTED/report.json"
python3 bench/compare.py fixed "$ASE_FIXED/report.json" "$NATIVE_FIXED/report.json"
```

### Run the Linux worker under systemd

The Linux preview archive includes ase-monitor.service for a single
operator. Install the binary at ~/.local/bin/ase and use the user profile
created by interactive setup. Confirm `ase start --once` works before
enabling the service. The default invocation runs only the actions
authorized in that profile. To supply environment references for a server
database, create ~/.ase/worker.env with mode 0600. Keep it out of version
control. Read-only local provider operation needs no credentials.

```sh
install -d "$HOME/.config/systemd/user"
install -m 0644 ase-monitor.service "$HOME/.config/systemd/user/"
systemctl --user daemon-reload
systemctl --user enable --now ase-monitor.service
systemctl --user status ase-monitor.service
journalctl --user -u ase-monitor.service
```

The unit restarts a failed foreground worker after 15 seconds. Leases and
backoff remain in the application database. Use the distribution's
user-manager configuration if the worker must survive logout. Before an
upgrade or database cutover, stop the unit with
`systemctl --user stop ase-monitor.service` and verify its inactive state.
Use an explicit unit override for a custom profile or binary path.

### Run the macOS worker at login

Install the preview executable in an operator-owned directory and
initialize the profile. From the extracted archive, install the supplied
LaunchAgent in your account, using absolute executable and profile paths.
The example assumes the binary is at `~/.local/bin/ase` and the profile at `~/.ase/monitor.toml`. Substitute your installation paths and verify `ase start --once` before running these commands once:

```sh
(
set -eu
agent="$HOME/Library/LaunchAgents/org.infinri.ase.monitor.plist"
mkdir -p "$HOME/Library/LaunchAgents"
test ! -e "$agent"
install -m 0600 org.infinri.ase.monitor.plist "$agent"
plutil -replace ProgramArguments.0 -string "$HOME/.local/bin/ase" "$agent"
plutil -replace ProgramArguments.2 -string "$HOME/.ase/monitor.toml" "$agent"
plutil -lint "$agent"
launchctl bootstrap "gui/$(id -u)" "$agent"
launchctl print "gui/$(id -u)/org.infinri.ase.monitor"
)
```

Use `launchctl bootout "gui/$(id -u)" "$agent"` before changing the
profile or moving the database. This agent runs in the logged-in user
domain. Each restart retains the explicit permissions in its profile.

### Run the Windows worker at login

Use PowerShell in the extracted directory, under the monitoring user's
account. Set `$profileFile` to the absolute path of the same profile used for onboarding. The example uses the default interactive profile.

```powershell
$exe = (Resolve-Path .\ase.exe).Path
$profileFile = Join-Path $env:USERPROFILE '.ase\monitor.toml'
.\register-worker.ps1 -Executable $exe -Profile $profileFile -DefinitionOnly
.\register-worker.ps1 -Executable $exe -Profile $profileFile
Start-ScheduledTask -TaskName 'A.S.E. local monitor'
Get-ScheduledTaskInfo -TaskName 'A.S.E. local monitor'
```

The task uses an interactive logon, limited privileges and one worker
instance. It can retry three failures at one-minute intervals. Stop and
disable it before cutover. Use a separately managed service identity
for unattended operation when no user is logged in.

### Remove a background worker

Use the same account and registration name used during installation. Stop the dashboard separately. Keep the profile and database until you have verified recovery.

- Linux: Run `systemctl --user disable --now ase-monitor.service`, remove the installed unit from `~/.config/systemd/user/`, and run `systemctl --user daemon-reload`.
- macOS: Run `launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/org.infinri.ase.monitor.plist"` for the loaded agent, then remove that installed plist.
- Windows: Run `Stop-ScheduledTask -TaskName 'A.S.E. local monitor'` if it is running, then `Unregister-ScheduledTask -TaskName 'A.S.E. local monitor'`. Confirm the displayed task name.

### Manage provider permissions and notification routes

Use the authenticated profile API or the `ase profile` commands to change
provider permissions and notification routes. The worker permission applies to previously configured local
executables. Enabling it verifies their SHA-256 pins and the configured
Grype cache. The worker rechecks pins before launching a provider.
Run `ase provider install` and bind its verified output from the local CLI
to change an executable. Configure credential references and approved
destination hosts in the operator-owned profile.

```sh
ase --config monitor.toml profile show
ase --config monitor.toml profile bind syft --executable "$SYFT_EXE" --sha256 "$SYFT_SHA256"
ase --config monitor.toml profile bind grype --executable "$GRYPE_EXE" --sha256 "$GRYPE_SHA256" --db-cache "$GRYPE_CACHE"
ase --config monitor.toml profile worker true
ase --config monitor.toml profile route platform --p1 security --p0 oncall
ase --config monitor.toml profile route platform
```

The first route command sends P0 and P1 findings to `security` and P0
findings to `oncall`. The second removes the owner's route. Each destination
must already exist in the selected profile. Changes apply to future
evaluations. Queued delivery still requires explicit worker authorization.

Authenticated `GET /api/profile` returns the revision, configured provider
names, worker permission, routes and destination names. Submit the revision
with a single `POST /api/profile` change. For example:

```json
{"revision":"<current revision>","change":{"action":"route","owner":"platform","p0":["oncall"],"p1":["security"]}}
```

Use `{"action":"worker","trusted":false}` to revoke profile-granted
permission. Workers reload the profile at each batch boundary. A worker
started with the explicit `--trusted-local-providers` option retains that
command-line permission until restarted. Restart services when changing
the database connection. An HTTP 409 requires reloading the profile before
retrying an edit. Profile management requires an existing regular file
in an operator-controlled directory. CLI and API writers lock the same
profile and publish a validated replacement in that directory. Stop
concurrent manual file edits while using managed writes.


On Linux, the browser acceptance run reassigned a declared target to a new owner, enabled a 600-second offline scan, paused it, and re-enabled it from the saved settings. The same session verified remediation history, exception evidence, queue deduplication, 390-pixel layout and disconnect using a private fixture database.

### API server errors

For authenticated requests reaching the audit and handler stages, check
standard error for the HTTP method, registered route template and 5xx
status. Use the intent ID when available to correlate a write with its
audit history. An audit intent failure returns 503 before the write runs.
These diagnostics omit request URLs, credentials, bodies and database errors.
