![A.S.E. V2, Automated Security Evaluator. Discover. Prioritize. Remediate. Verify. Engineered by Infinri.](docs/assets/ase-v2-banner.webp)

[![MIT license](https://img.shields.io/badge/license-MIT-483666)](LICENSE)
[![Native platform checks](https://github.com/infinri/A.S.E/actions/workflows/rust-rebuild.yml/badge.svg?branch=master)](https://github.com/infinri/A.S.E/actions/workflows/rust-rebuild.yml)

# A.S.E. V2 (Automated Security Evaluator)

A.S.E. helps you answer three questions about the software you run. What is installed? Which known vulnerabilities need attention first? Did the fix reach the deployed application? It keeps inventory, risk evidence and fix history on your own computer or server.

![Authenticated A.S.E. monitoring dashboard showing operational health and a demonstration target](docs/assets/ase-v2-dashboard.webp)

*The running application in an isolated demonstration environment.*

## What you can do

- Register an application directory, repository, container image or existing software inventory. Schedule checks as the software changes.
- Prioritize findings using business context and available evidence. For qualified builds, inspect whether the deployed application reaches an affected function. [Coverage and limits](docs/rebuild/function-reachability.md)
- Route alerts to the responsible team, review a proposed update and verify the deployed fix. A.S.E. can reopen a finding after a rollback.

## Get started

**Current evaluation build: `2.0.0-rc.1`.** Request a reviewed native package from the maintainer for an isolated evaluation. Public signed V2 packages and production acceptance are pending.

**V2 runs standalone.** Its built-in worker schedules scans with Syft and Grype and stores results in SQLite or a supported server database. Setup requires no Dependency-Track instance, manual OSV mirroring, or cron. The worker handles completed scan results and queued alerts without a fixed processing delay when delivery is configured. [How the worker runs](docs/getting-started.md#before-you-start)

Choose SQLite for a local installation. The guide takes you through package verification, initial setup, your first scan with Syft and Grype, and signing in to the dashboard. [Installation and first scan](docs/getting-started.md)

| Runs on | Stores data in |
| --- | --- |
| Ubuntu x86-64 or ARM64, macOS Intel or Apple silicon, Windows x86-64 | SQLite, PostgreSQL, MySQL or MariaDB |

[Operator manual](docs/operator-manual.md) · [Documentation](docs/README.md) · [Support](https://github.com/infinri/A.S.E/issues) · [Private security reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE) · [Infinri](https://infinri.com)

The [historical V1 PHP integration guide](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/legacy-readme.md) covers the retired Dependency-Track and cron setup.
