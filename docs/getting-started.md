# Getting started with A.S.E. V2

A.S.E. helps you monitor known security problems in software. You do not need to write code to use its dashboard, but the initial installation requires a terminal and access to a computer or server that you administer.

## Before you start

Use a disposable development environment for the current release candidate. Signed public V2 packages are not yet published. Obtain a reviewed native candidate from the maintainer and follow the [release verification instructions](rebuild/release.md), or ask a technical administrator to [build from source](rebuild/development-testing.md). Do not install the historical V1 release expecting V2 functionality.

The native candidate has been qualified on Ubuntu x64/ARM64, macOS Intel/Apple silicon and Windows x64. Install the verified executable using the platform instructions in [monitoring](rebuild/monitoring.md). The following commands assume the executable is available as `ase` on your PATH. On Windows use PowerShell and `ase.exe` as appropriate.

## 1. Set up your first installation

Open a terminal in a new private directory that you own. Run:

```sh
ase init --setup ase.toml --driver sqlite --allow-download --enable-local-worker
```

This initializes a local database and downloads pinned Syft and Grype providers and their required catalog. Allow network access and disk space. Keep the configuration and database private. SQLite needs no separate database server.

On Linux or macOS, select that configuration:

```sh
export ASE_CONFIG="$PWD/ase.toml"
ase doctor
```

On Windows PowerShell:

```powershell
$env:ASE_CONFIG = Join-Path (Get-Location) 'ase.toml'
ase.exe doctor
```

If setup fails, see [provider setup](rebuild/local-providers.md) and [health checks](rebuild/operational-health.md). For PostgreSQL, MySQL, MariaDB or offline operation, see [monitoring profiles](rebuild/monitoring.md).

## 2. Add software you want to monitor

Replace the example path with a real directory containing a trusted application that you are authorized to inspect.

```sh
ase add /absolute/path/to/project --owner platform --monitor-local
ase start --once
ase doctor
```

Windows users can use a quoted path such as `"C:\Projects\MyApp"`. The command registers the application and creates a local monitoring schedule. The first scan discovers software and checks for known vulnerabilities using the configured providers. It does not prove the discovered inventory is what is deployed in production.

## 3. Open the dashboard

Open another terminal, select the same configuration file using its absolute path, and set a secret API token. For a shell with OpenSSL installed:

```sh
export ASE_CONFIG="/absolute/path/to/ase.toml"
export ASE_API_TOKEN="$(openssl rand -hex 32)"
printf '%s\n' "$ASE_API_TOKEN"
ase serve
```

For Windows PowerShell:

```powershell
$env:ASE_CONFIG = 'C:\path\to\ase.toml'
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$env:ASE_API_TOKEN = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
$env:ASE_API_TOKEN
ase.exe serve
```

Open the local address printed by A.S.E. in your browser and enter the token privately. Do not share the token or expose the dashboard directly to the public internet. The token is shown here only to let you sign in; clear or close the terminal when appropriate.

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

## Where to go next

[Dashboard and API](rebuild/monitoring.md) · [Private repositories and images](rebuild/discovery-sources.md) · [Backup and recovery](rebuild/server-backup.md) · [Development acceptance](rebuild/development-testing.md) · [All documentation](README.md)
