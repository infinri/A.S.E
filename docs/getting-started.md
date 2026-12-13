# Getting started with A.S.E. V2

A.S.E. helps you monitor known security problems in software. You do not need to write code to use its dashboard, but the initial installation requires a terminal and access to a computer or server that you administer.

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

Use a disposable development environment for the current release candidate. Signed public V2 packages are not yet published. Obtain a reviewed native candidate from the maintainer and follow the [release verification instructions](rebuild/release.md), or ask a technical administrator to [build from source](rebuild/development-testing.md). Do not install the historical V1 release expecting V2 functionality.

Choose the archive for your computer: Ubuntu x64 or ARM64, macOS Intel or Apple silicon, or Windows x64. For a local source build, check the full revision against the reviewed commit before building with the lockfile. For a supplied archive, have your administrator verify the signed manifest and expected commit before extracting it into a new directory only your account can change. A locally built candidate is for evaluation.

- **Ubuntu and macOS:** Open a terminal in the extracted directory. Run `export PATH="$PWD:$PATH"` to let this terminal find the executable.
- **Windows:** Use **Extract All** on the verified ZIP. Open PowerShell in the folder containing `ase.exe` and run `$env:Path = "$((Get-Location).Path);$env:Path"`.
- Run `ase --version`. For this candidate, expect `ase 2.0.0-rc.1`. Repeat the path setup in each new terminal, starting in the executable directory.

This guide uses SQLite, a database kept in a local file. A database administrator can instead provision PostgreSQL, MySQL or MariaDB and configure its connection and TLS certificate using [monitoring profiles](rebuild/monitoring.md).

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

Open another terminal, make the executable available there, and select the same configuration file using its absolute path. Generate a random secret of at least 32 letters and digits with a password manager. Save it there and enter it at the hidden prompt below. Anyone with this token can act as the local operator.

For Bash on Ubuntu or macOS (if you use another shell, type `bash` first):

```bash
export ASE_CONFIG="/absolute/path/to/ase.toml"
read -rs -p "A.S.E. operator token: " ASE_API_TOKEN
printf '\n'
export ASE_API_TOKEN
ase serve
unset ASE_API_TOKEN
```

For Windows PowerShell:

```powershell
$env:ASE_CONFIG = 'C:\path\to\ase.toml'
$secret = Read-Host 'A.S.E. operator token' -AsSecureString
$env:ASE_API_TOKEN = [System.Net.NetworkCredential]::new('', $secret).Password
ase.exe serve
Remove-Item Env:ASE_API_TOKEN
```

Open the local address printed by A.S.E. in a browser on the same computer. Paste the token into the password field and select **Connect**. Look for your registered target and its operational health. **Disconnect** clears the browser session. Ctrl+C in this terminal stops the dashboard. Keep the dashboard on the local interface.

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

To check a SQLite backup, copy the entire backup to a **new** private directory. In the restored profile, check that the database path points to the restored database and update any absolute provider and cache paths that moved. Run `ase --config /absolute/path/to/restored/ase.toml doctor` and `ase --config /absolute/path/to/restored/ase.toml targets`. Compare your target list with the original before starting a worker. The saved inventory, settings and any findings are sensitive. Retain the original until recovery has been checked.

For a foreground-only installation, close both processes and remove the extracted installation directory after verifying the backup. If you installed a background worker, [remove its registration first](rebuild/monitoring.md#remove-a-background-worker). Remove the A.S.E. data directory only if you intend to discard its local state. Keep monitored applications, shared provider caches, server databases and the verified backup.

## Where to go next

[Operator manual](operator-manual.md) · [Dashboard and API](rebuild/monitoring.md) · [Private repositories and images](rebuild/discovery-sources.md) · [Backup and recovery](rebuild/server-backup.md) · [Development acceptance](rebuild/development-testing.md) · [All documentation](README.md)

## Optional Linux Docker Compose setup

The source checkout includes a Linux Docker Compose stack for the standalone
worker and loopback dashboard. Use a dedicated local directory for state and
mount only a trusted project directory. The dashboard shares the Linux host's
network namespace so A.S.E. can keep its existing IPv4 loopback binding.

From a reviewed checkout, as a non-root operator:

```sh
export ASE_UID="$(id -u)" ASE_GID="$(id -g)"
export ASE_STATE_DIR="$PWD/ase-compose-state"
export ASE_TARGET_DIR="/absolute/path/to/trusted/project"
export ASE_TOKEN_FILE="$PWD/ase-compose-token.env"
install -d -m 700 "$ASE_STATE_DIR"
(umask 077; set -C; openssl rand -hex 32 > "$ASE_TOKEN_FILE")
docker compose up -d --build
docker compose exec worker ase add /targets --owner platform --monitor-local
docker compose exec worker ase doctor
```

The first startup downloads verified providers and the vulnerability catalog.
Use `docker compose logs setup worker` to check startup. Open
`http://127.0.0.1:8787` and enter the operator token from the file. Keep the
token private. Use `ASE_PORT` if port 8787 is already in use. On later starts,
Compose reuses the profile and database. Stop the stack before taking and
verifying a SQLite backup.
