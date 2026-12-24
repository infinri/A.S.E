# Getting started with A.S.E. V2

A.S.E. helps you monitor known security problems in software. You do not need to write code to use its dashboard, but the initial installation requires a terminal and access to a computer or server that you administer.

For Ubuntu 24.04, follow the [server installation runbook](rebuild/ubuntu-24-04.md).

## Before you start

V2 uses Syft to inventory software, Grype to check the local advisory catalog,
and a built-in worker to run scheduled jobs. SQLite stores the results in a
local file. The standalone setup requires no Dependency-Track service, OSV
mirror, or cron jobs.

By default, the worker checks for due jobs every 30 seconds. It processes
their results and attempts queued delivery to selected alert destinations in
the same pass. Failed deliveries can be retried. This interval controls when
the worker checks for work. There is no fixed wait for a separate backend
to process the inventory. See [notification setup](rebuild/notifications.md).

**V2.0.0 is currently source-only.** Download or clone the reviewed [release source](https://github.com/infinri/A.S.E/releases/tag/v2.0.0), verify the full commit (`f979acf2cc826e99330e951aafc0aaafdc99d488`), and follow the [locked source build](rebuild/development-testing.md#build-and-initialize). Linux Docker users can follow the [Compose setup](#optional-linux-docker-compose-setup). Signed native bundles are pending; macOS native qualification is also pending. Do not interpret the supported build targets as published binaries.

Use the executable from your source build (normally `target/release`); keep its directory separate from the private data directory.

- **Ubuntu and macOS:** from the checkout root, run `export PATH="$PWD/target/release:$PATH"`.
- **Windows:** from the checkout root in PowerShell, run `$env:Path = "$((Get-Location).Path)\target\release;$env:Path"`.
- Run `ase --version`. Expect `ase 2.0.0`. Set the executable path again in each new terminal.

When an owner-signed native archive becomes available, obtain the trusted public key and expected commit independently and follow [release verification](rebuild/release.md) before extracting or executing it. For an existing deployment, follow [upgrade and rollback](rebuild/release.md#upgrade-and-rollback). Use the historical V1 installation separately.

This guide uses SQLite, a database kept in a local file. A database administrator can instead provision PostgreSQL, MySQL or MariaDB and configure its connection and TLS certificate using [monitoring profiles](rebuild/monitoring.md).

For the measured project mix, allocate 16 GiB of usable A.S.E. data space, or 24 GiB if the same volume routinely holds raw catalog refresh inputs or local backups. [Volume requirements](rebuild/storage-management.md#volume-requirements)

## 1. Set up your first installation

Create a new directory for A.S.E. data under your personal account and change into it. On Ubuntu or macOS, run `mkdir -m 700 "$HOME/ase-data" && cd "$HOME/ase-data"`. On Windows, create a new folder named `ase-data` under your private user profile, then run `Set-Location (Join-Path $env:USERPROFILE ase-data)`. Keep the executable directory separate from the data directory. Run:

```sh
ase init --setup ase.toml --driver sqlite --allow-download --enable-local-worker
```

This initializes a local database and downloads pinned Syft and Grype providers and their required catalog. Allow outbound network access for these downloads and several gigabytes for the catalog. Keep the configuration and database private. SQLite needs no separate database server.

On Linux or macOS, select that configuration:

```sh
export ASE_CONFIG="$PWD/ase.toml"
ase provider verify syft
ase provider verify grype
ase doctor
```

On Windows PowerShell:

```powershell
$env:ASE_CONFIG = Join-Path (Get-Location) 'ase.toml'
ase.exe provider verify syft
ase.exe provider verify grype
ase.exe doctor
```

If setup fails, see [provider setup](rebuild/local-providers.md) and [health checks](rebuild/operational-health.md). For an offline assessment, ask an administrator to supply the pinned archives and a current Grype catalog as described in [monitoring profiles](rebuild/monitoring.md).

## 2. Add software you want to monitor

Replace the example path with a real directory containing a trusted application that you are authorized to inspect.

```sh
ase add /absolute/path/to/project --owner platform --monitor-local
ase start --once
ase doctor
```

Windows users can use a quoted path such as `"C:\Projects\MyApp"`. The command registers the application and creates a local monitoring schedule. The first scan discovers software and checks for known vulnerabilities using the configured providers. It does not prove the discovered inventory is what is deployed in production.

Check that the first attempt reports `succeeded` and includes a Grype evaluation ID. `ase doctor` can still report a failed check after a successful scan. Read the provider and coverage fields to see what needs attention. For example, Grype can report matches that A.S.E. cannot track through remediation, and an optional online provider can have no observation.

## 3. Open the dashboard

Open another terminal, make the executable available there, and select the same configuration file using its absolute path. Set the browser authentication database to a separate file in the private A.S.E. data directory. Create the first administrator at the local password prompt.

On Ubuntu or macOS:

```sh
export ASE_CONFIG="$HOME/ase-data/ase.toml"
export ASE_BROWSER_AUTH_DB="$HOME/ase-data/browser-auth.db"
ase auth init --username admin
ase serve
```

On Windows:

```powershell
$data = Join-Path $env:USERPROFILE 'ase-data'
$env:ASE_CONFIG = Join-Path $data 'ase.toml'
$env:ASE_BROWSER_AUTH_DB = Join-Path $data 'browser-auth.db'
ase.exe auth init --username admin
ase.exe serve
```

Open the address printed by A.S.E. in a browser on the same computer. Enter `admin` and the password you chose. Select **Remember me on this device** on a trusted personal device to resume the session after closing the browser. Use **Account security** to change your password and **Sign out** to end the session. To recover access, an administrator with access to the host can run `ase auth reset-password --username admin` with the same browser authentication database configured.

Look for your registered target and its operational health. Ctrl+C in the terminal stops the dashboard. Keep the dashboard on the local interface. To issue scoped read-only tokens for external API clients, [enable project API management in the private profile](rebuild/monitoring.md#manage-provider-permissions-and-notification-routes), then open **System → Configuration → API tokens**. See [dashboard operations](rebuild/monitoring.md) for instance-level automation credentials and hosted sign-in.

The inventory below came from scanning a demonstration application’s package lockfile with the pinned local providers. The file entry has no package identifier, so its coverage stays unknown.

![Actual demonstration inventory showing identified packages and a lockfile with unknown coverage](assets/ase-v2-inventory.webp)

## 4. Keep monitoring

In the original terminal with your configuration selected:

```sh
ase start
```

The worker continues scheduled monitoring until stopped with Ctrl+C. The dashboard is a separate process. For persistent operation, follow [platform service management](rebuild/monitoring.md).

## 5. Understand your results

- **Finding:** a known vulnerability associated with a software component.
- **Priority:** a risk assessment informed by available vulnerability and business evidence.
- **Unknown:** A.S.E. lacks sufficient evidence; this does not mean safe.
- **Remediated:** a fix has been verified within the supported evidence workflow, rather than simply disappearing from a scan.

Review the inventory, coverage and health before acting. A.S.E. does not automatically deploy or merge fixes without the required approvals. Configure [notifications](rebuild/notifications.md) and [reviewed remediation](rebuild/remediation.md) when ready.

## Back up, recover and uninstall

Stop the foreground worker and dashboard with Ctrl+C in their respective terminals. If you enabled a background worker, stop it too. For SQLite, close every process using the database before copying the complete private data directory, including the profile, database and any SQLite sidecar files, to protected backup storage. Keep the verified executable or archive, provider binaries, catalog and any externally stored credentials available separately. For a server database, ask its administrator to follow the [native backup and restore procedure](rebuild/server-backup.md).

Keep the browser authentication database and its SQLite sidecar files in protected backups, including when monitoring data uses a server database. Backups can contain active sessions and password verifiers.

To check a SQLite backup, copy the entire backup to a **new** private directory. In the restored profile, check that the database path points to the restored database and update any absolute provider and cache paths that moved. Run `ase --config /absolute/path/to/restored/ase.toml doctor` and `ase --config /absolute/path/to/restored/ase.toml targets`. Compare your target list with the original before starting a worker. If you use browser accounts, point `ASE_BROWSER_AUTH_DB` to the restored `browser-auth.db`, start `ase serve` with the restored profile, and sign in to confirm access. The saved inventory, settings and any findings are sensitive. Retain the original until recovery has been checked.

For a foreground-only installation, close both processes and remove the extracted installation directory after verifying the backup. If you installed a background worker, [remove its registration first](rebuild/monitoring.md#remove-a-background-worker). Remove the A.S.E. data directory only if you intend to discard its local state. Keep monitored applications, shared provider caches, server databases and the verified backup.

## Where to go next

[Operator manual](operator-manual.md) · [Dashboard and API](rebuild/monitoring.md) · [Private repositories and images](rebuild/discovery-sources.md) · [Backup and recovery](rebuild/server-backup.md) · [Development acceptance](rebuild/development-testing.md) · [All documentation](README.md)

## Optional Linux Docker Compose setup

The source checkout includes a Linux Docker Compose stack for the standalone
worker and loopback dashboard. On a local Docker host with Python 3, the
`ase-compose` launcher accepts host paths and mounts each added project
read-only. The dashboard shares the Linux host's
network namespace so A.S.E. can keep its existing IPv4 loopback binding.

From a reviewed checkout, as a non-root operator:

```sh
export ASE_UID="$(id -u)" ASE_GID="$(id -g)"
export ASE_STATE_DIR="$PWD/ase-compose-state"
export ASE_TARGET_DIR="/absolute/path/to/trusted/project"
export ASE_COMPOSE_MOUNTS="$HOME/.config/ase/compose-targets.json"
install -d -m 700 "$(dirname "$ASE_COMPOSE_MOUNTS")"
test -f "$ASE_COMPOSE_MOUNTS" || (umask 077; set -C; printf '{}\n' > "$ASE_COMPOSE_MOUNTS")
export COMPOSE_FILE="$PWD/compose.yaml:$ASE_COMPOSE_MOUNTS"
install -d -m 700 "$ASE_STATE_DIR"
docker compose up -d --build
docker compose run --rm --no-deps --entrypoint ase dashboard auth init --username admin
bin/ase-compose add /absolute/path/to/trusted/project --owner platform --monitor-local
bin/ase-compose add /absolute/path/to/another/project --owner platform --monitor-local
bin/ase-compose doctor
```

Keep `ASE_COMPOSE_MOUNTS` outside the state directory and the projects you
mount. Use a separate mounts file per deployment. Keep it in `COMPOSE_FILE`
when managing or restarting the stack. When a project needs a new mount,
the launcher recreates the worker before registering the target.

The first startup downloads verified providers and the vulnerability catalog.
Use `docker compose logs setup worker` to check startup. The `auth init`
command prompts for your new administrator password. Open
`http://127.0.0.1:8787` and sign in as `admin`. To enable a separate
instance-level bearer for API consumers, set `ASE_TOKEN_FILE` to a private
file containing the credential before starting the stack. Use `ASE_PORT` if port 8787 is already in
use. On later starts, Compose reuses the profile and both databases. Stop
the stack before taking and verifying a SQLite backup.
