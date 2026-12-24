![The Veilbreaker: an ancient Gothic instrument casts champagne light onto an interlocking obsidian relic, revealing a hidden crimson fracture beneath its surface. Infinri-inspired heraldry frames the scene.](docs/assets/ase-v2-veilbreaker.webp)

[![Release v2.0.0](https://img.shields.io/badge/release-v2.0.0-780908)](https://github.com/infinri/A.S.E/releases/tag/v2.0.0)
[![MIT license](https://img.shields.io/badge/license-MIT-401717)](LICENSE)
[![Native platform checks](https://github.com/infinri/A.S.E/actions/workflows/rust-rebuild.yml/badge.svg?branch=master)](https://github.com/infinri/A.S.E/actions/workflows/rust-rebuild.yml)

# A.S.E. | Automated Security Evaluator

**Finding a vulnerability is only the beginning.**

A scanner can tell you that a dependency matches an advisory. That alone doesn't tell you whether your application is exposed, which findings require action first, or whether an approved fix actually reached the application you run.

A.S.E. is an open-source, self-hosted **software supply chain security and vulnerability management platform** written in Rust. It discovers software, coordinates vulnerability assessments, preserves the evidence behind risk decisions and tracks findings from discovery through verified remediation and recurrence.

[Get V2.0.0 (source)](https://github.com/infinri/A.S.E/releases/tag/v2.0.0) · [Quick start](#quick-start) · [Documentation](docs/README.md) · [Report a security issue privately](SECURITY.md)

> **Release availability:** V2.0.0 is published as source only. Signed native bundles and macOS native qualification are pending. See [release status](#release-status-and-deployment).

## See A.S.E. in action

![Actual A.S.E. security overview with synthetic projects, current findings by severity, assessment health, risk priorities and lifecycle changes](docs/audit/v2-branding/dashboard/after-desktop-overview.png)

*Desktop dashboard captured during V2 branding qualification using a disposable synthetic SQLite fixture. Unknown risk or exposure is displayed as unknown, not zero.*

## Why A.S.E.?

- **Turn scan output into persistent security history.** Keep inventories, advisory matches, findings and assessment evidence together instead of treating each scan as an isolated event.
- **Prioritize using more than severity.** Evaluate saved policy, exploit intelligence, dependency use and deployment evidence when available.
- **Know what changed.** Distinguish newly detected advisories from previously observed findings, newly available fixes, verified resolutions and reopened findings.
- **Verify remediation.** A merged pull request or updated lockfile is not proof of a deployed fix. Qualifying follow-up evidence is required before A.S.E. records a verified resolution.
- **Keep control of your deployment.** Run the dashboard, CLI, authenticated API and scheduled worker on infrastructure you administer; choose the database and authorize external integrations.

A.S.E. builds on **Syft** for software discovery, **Grype** for vulnerability matching and optional **OSV** lookups. It coordinates these tools rather than replacing their catalogs. Its built-in worker schedules assessments and queued deliveries. No separate Dependency-Track service, manually maintained OSV mirror or cron setup is required.

## How it works

```mermaid
flowchart TD
    S["Authorized sources: directories, Git, OCI, SBOM"] --> I["Software inventory / Syft or import"]
    I --> A["Advisory assessment / Grype and optional OSV"]
    A --> E["Saved evidence and tracked findings"]
    E --> P["Policy, severity, exploit and deployment context"]
    P --> D["Dashboard, CLI, API and notifications"]
    D --> R["Review and approve remediation"]
    R --> V["Assess the changed deployment and verify"]
    V --> E
    W["Scheduled worker"] --> I
    E --> DB["SQLite / PostgreSQL / MySQL / MariaDB"]
```

The worker inventories authorized sources, assesses components with configured providers, saves evidence and evaluates applicable risk policy. Operators investigate via the dashboard, CLI or API, and approved changes are verified with subsequent evidence. The database retains inventory and lifecycle records. [Technical handbook](HANDBOOK.md) · [Discovery sources](docs/rebuild/discovery-sources.md) · [Monitoring architecture](docs/rebuild/monitoring.md)

### The vulnerability lifecycle

```mermaid
flowchart TD
    N["Discover and assess"] --> P["Prioritize and investigate"]
    P --> R["Review or approve a fix"]
    R --> V{"Qualifying follow-up evidence?"}
    V -->|Yes| F["Verified resolution"]
    V -->|No or incomplete| U["Keep unresolved / review evidence"]
    F --> M["Continue monitoring"]
    U --> M
    M -->|Vulnerable release returns| P
    M -->|Inventory changes| N
```

The diagram summarizes the investigation workflow; it is not a claim that every provider match can be tracked or verified. [Remediation and reopening rules](docs/rebuild/remediation.md)

## Investigate, notify and verify

| Workflow | What you can do |
| --- | --- |
| Discover | Register local applications, repositories, OCI images or imported inventories; inspect components, dependency relationships and available license/provenance evidence. |
| Assess | Run scheduled or manual checks, review provider matches, correlate saved advisory evidence and investigate coverage gaps. |
| Prioritize | Evaluate policy using available CVSS, EPSS, KEV, business context and deployment evidence. |
| Remediate | Review affected package releases and publisher-reported updates; use approved remediation workflows. |
| Verify | Inspect follow-up inventory and assessment evidence, record qualifying resolutions and detect recurrence. |
| Monitor | Review project health, security changes, evidence, operational issues and notification delivery history. |

![Actual remediation detail from V2 qualification showing a synthetic advisory, affected and verified fixed Debian releases, provider and verification scan](docs/audit/v2-notification-correction/verification-record.png)

### Actionable notifications

A.S.E. routes supported events to Slack, Microsoft Teams, SMTP email and HTTPS webhooks. Security messages can identify the project, affected software, qualifying risk signals, scope limitations, changes and recommended actions. Authorized finding detail and dashboard links depend on destination configuration. Retries and deduplication use the existing delivery workflow.

![Before and after local Slack rendering of captured synthetic P0 advisory payloads, including affected software, risk evidence and investigation action](docs/audit/v2-notification-correction/p0-desktop.png)

*Before-and-after local rendering of real payloads accepted by isolated fixture receivers; not a screenshot of hosted Slack. Advisory identifiers and packages are synthetic. [Captured notification examples and acceptance evidence](docs/audit/v2-notification-correction/README.md).*

### Example: a vulnerable package returns after a fix

1. A scheduled assessment observes a known advisory in a dependency. The provider reports severity; A.S.E. evaluates priority separately.
2. The responsible engineer reviews the evidence, deployment context and reported fix. A.S.E. does not assume that a package in an inventory is running in production.
3. An approved update is deployed. Follow-up evidence qualifies the resolution; A.S.E. records the verified fix.
4. If a rollback restores the vulnerable release, a later qualifying assessment can reopen the finding.

See [remediation workflows](docs/rebuild/remediation.md) and [notification setup](docs/rebuild/notifications.md) for exact requirements.

## What the evidence means

| Signal | Meaning |
| --- | --- |
| CVSS severity | Reported vulnerability severity; not the same as business priority. |
| EPSS / KEV | Available exploit probability or known exploitation intelligence; neither establishes exploitation of your system. |
| Action priority | A saved A.S.E. policy decision informed by qualifying evidence; may be undetermined. |
| Deployment exposure | Whether the available evidence establishes presence in the assessed deployment; unknown is not safe. |
| Function reachability | Evidence of affected calls for qualified builds and analysis modes; absence or incomplete results do not prove safety. |
| Verified resolution | A fix established within the supported verification scope, not merely absence from a partial scan. |

[Risk policy and signals](docs/rebuild/v3-risk-evidence.md) · [Reachability coverage](docs/rebuild/function-reachability.md) · [Technology coverage and limitations](docs/rebuild/technology-coverage.md)

## Quick start

Start with an isolated Linux evaluation and a trusted project you are authorized to assess. You need Git, Rustup, Rust 1.100.1, a C toolchain and sufficient local disk space. Setup downloads pinned providers and a vulnerability catalog; allow those downloads only if approved.

From a shell, clone the released source and check the full revision against the reviewed release commit:

```sh
git clone --branch v2.0.0 --depth 1 https://github.com/infinri/A.S.E.git
cd A.S.E
git rev-parse HEAD
# Expected: f979acf2cc826e99330e951aafc0aaafdc99d488
rustup toolchain install 1.100.1 --profile minimal
cargo +1.100.1 build --release --locked
export PATH="$PWD/target/release:$PATH"
ase --version
```

Stop if the revision or version differs from the reviewed release. Create a private data directory, then initialize and run the first assessment (replace the example path):

```sh
umask 077
mkdir -m 700 "$HOME/ase-data"
cd "$HOME/ase-data"
ase init --setup ase.toml --driver sqlite --allow-download --enable-local-worker
export ASE_CONFIG="$PWD/ase.toml"
ase provider verify syft
ase provider verify grype
ase doctor
ase add /absolute/path/to/trusted/project --owner platform --monitor-local
ase start --once
ase doctor
```

In a second terminal, select the same executable and configuration, then create a local administrator at the password prompt:

```sh
export PATH="/absolute/path/to/A.S.E/target/release:$PATH"
export ASE_CONFIG="$HOME/ase-data/ase.toml"
export ASE_BROWSER_AUTH_DB="$HOME/ase-data/browser-auth.db"
ase auth init --username admin
ase serve
```

Open the printed loopback address in your browser and sign in. In the first terminal, run `ase start` to continue scheduled monitoring. Do not expose the local dashboard or provider credentials publicly.

These commands follow the existing qualified [source-build workflow](docs/rebuild/development-testing.md#build-and-initialize) and [first-scan guide](docs/getting-started.md). For Docker Compose, use the [Linux Compose setup](docs/getting-started.md#optional-linux-docker-compose-setup), including read-only project mounts and private state. For existing data, follow the [backup, upgrade and rollback guide](docs/rebuild/release.md#upgrade-and-rollback).

## Technology and integration coverage

| Area | Supported paths and scope |
| --- | --- |
| Software sources | Local directories, Git repositories, OCI images and imported software inventories; private sources require authorized credentials. |
| Providers | Syft, Grype, optional OSV and supported risk/behavior evidence inputs; coverage varies. |
| Function evidence | Qualified analysis modes for Go, Java, Rust, JS/TS, Python, PHP, .NET and Ruby; dependent on exact build and evidence. |
| Databases | SQLite, PostgreSQL, MySQL, MariaDB. Server databases require scoped credentials and TLS. |
| Interfaces | Browser dashboard, CLI and authenticated API. |
| CI and remediation | GitHub Actions, GitLab CI and reviewed remediation workflows; protected CI and deployment identity remain separate. |
| Notifications | Slack, Teams, SMTP and HTTPS; hosted delivery requires environment-specific acceptance. |
| Ticketing | Optional GitHub Issues, Jira Cloud and Linear helpers; verify the chosen integration. |
| Access | Browser accounts, organization-scoped access, OIDC gateway integration and audit records. |

[Provider installation](docs/rebuild/local-providers.md) · [Technology coverage](docs/rebuild/technology-coverage.md) · [CI](docs/rebuild/ci.md) · [Organization deployment](docs/rebuild/organization-deployment.md)

## Release status and deployment

**V2.0.0 is a source-only release.** The stable tag points to `f979acf2cc826e99330e951aafc0aaafdc99d488`. Native installation, upgrade and restore rehearsals were reported for Ubuntu x86-64, Ubuntu ARM64 and Windows x86-64 using disposable signing keys; this is not owner-signed artifact availability. macOS Intel and Apple silicon qualification remain pending. Linux Docker Compose is documented. Production deployment, hosted service qualification and independent specialist review remain separate.

Start small. The measured constrained SQLite pilot used one worker, 1 vCPU and 2 GiB RAM. Allocate **16 GiB** usable application data space, or **24 GiB** when raw catalog refresh inputs or local backups share that volume. On the packed 100-project SQLite fixture with four paced clients at 1 vCPU and 2 GiB, active Overview p95 was **359–414 ms**, exceeding the 250 ms sizing target. These are specific fixture measurements, not capacity guarantees.

[Release notes](docs/release-notes-v2.md) · [Recorded candidate workload](docs/rebuild/v2-candidate.md) · [Storage budget](docs/rebuild/storage-management.md#volume-requirements) · [Owner acceptance](docs/rebuild/v2-owner-acceptance.md)

## Security, limitations and contributing

Self-hosting gives operators control of the database, provider configuration and delivery destinations. Protect the local operator credentials, profiles, database and backups. Authorize outbound lookups and delivery separately. Use scoped accounts and review audit records. A.S.E. does not guarantee a vulnerability-free application or automatically deploy fixes without required approvals.

Results depend on catalog freshness, inventory completeness, provider coverage and qualifying evidence. Raw matches and tracked findings are different measurements; a disappearance from a partial scan is not a verified fix. See [security operations](docs/security-operations.md), [coverage](docs/rebuild/technology-coverage.md) and [backup/recovery](docs/rebuild/server-backup.md).

We welcome reproducible bug reports, integration feedback, independent security reviews and contributions. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md). Use [GitHub Issues](https://github.com/infinri/A.S.E/issues) for public issues; report vulnerabilities through [SECURITY.md](SECURITY.md), not public issues.

[Operator manual](docs/operator-manual.md) · [All documentation](docs/README.md) · [MIT license](LICENSE) · [Infinri](https://infinri.com)

For historical V1 PHP installations, use the [V1 guide](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/legacy-readme.md); V2 is a separate standalone Rust application.
