![A.S.E. V2, Automated Security Evaluator. Discover. Prioritize. Remediate. Verify. Engineered by Infinri.](docs/assets/ase-v2-banner.webp)

[![MIT license](https://img.shields.io/badge/license-MIT-483666)](LICENSE)
[![Native platform checks](https://github.com/infinri/A.S.E/actions/workflows/rust-rebuild.yml/badge.svg?branch=master)](https://github.com/infinri/A.S.E/actions/workflows/rust-rebuild.yml)

# A.S.E. V2 (Automated Security Evaluator)

A.S.E. is an open-source, self-hosted vulnerability management platform that continuously monitors software inventories, prioritizes vulnerabilities using application-specific evidence, and helps verify that fixes reach deployed applications.

**Discover what is vulnerable. Determine what matters. Confirm that fixes reach production.**

## Manage the vulnerability lifecycle

```mermaid
flowchart LR
    D["Discover"] --> P["Prioritize"] --> R["Remediate"] --> V["Verify"] --> M["Monitor"]
    M -->|"New findings or regressions"| P
    M -->|"Inventory changes"| D
```

| Stage | What A.S.E. helps you do |
| --- | --- |
| Discover | Inventory applications, repositories, containers and imported software inventories; match known vulnerabilities. |
| Prioritize | Evaluate severity, business context and available deployment or function-level evidence. |
| Remediate | Route relevant findings to responsible teams and review available updates. |
| Verify | Evaluate whether a fix reached a deployed application using independent deployment inventory and advisory evidence. |
| Monitor | Track findings over time and reopen verified remediations when supported evidence shows a vulnerable version has returned. |

## Evidence, not just alerts

- **Application-specific risk:** Review the evidence behind a finding instead of treating severity alone as a measure of exposure.
- **Function-level reachability:** For qualified builds and analysis modes, inspect evidence of affected function calls. Missing or inconclusive evidence is not proof of safety. [Coverage and limits](docs/rebuild/function-reachability.md)
- **Deployment verification:** A merged pull request or changed lockfile is not proof of a deployed fix. A.S.E. requires qualifying deployment and advisory evidence before recording verified remediation. [Verification and reopening](docs/rebuild/remediation.md)
- **Continuous monitoring:** Use scheduled assessments, lifecycle history and notification routing to keep track of changes.
- **Self-hosted operation:** Inventory, risk evidence and remediation history stay in your own database. Optional provider lookups and external integrations follow configured permissions.

A.S.E. uses Syft for software discovery and Grype for vulnerability matching, with a built-in worker for scheduled assessments and delivery. The standalone application is written in Rust and requires no Dependency-Track service, manual OSV mirror or cron setup.

## Get started

**A.S.E. V2.0.0** supports native installation and standalone Linux Docker Compose. Follow the [installation guide](docs/getting-started.md) or the [Ubuntu 24.04 runbook](docs/rebuild/ubuntu-24-04.md). For an existing standalone deployment, follow the [upgrade and rollback procedure](docs/rebuild/release.md#upgrade-and-rollback). The [release notes](docs/release-notes-v2.md) describe supported capabilities, deployment requirements and known limitations.

For a small isolated SQLite pilot, start with one worker, 1 vCPU and 2 GiB RAM. Allocate 16 GiB of usable A.S.E. data space, or 24 GiB if raw catalog refresh inputs or local backups share the volume. The packed 100-project fixture with four active readers exceeded the 250 ms Overview p95 target at 1 vCPU and 2 GiB. [Benchmark and scope](docs/rebuild/v2-candidate.md) · [Storage budget](docs/rebuild/storage-management.md#volume-requirements)

Operators can pause assessments to keep a project's history or permanently purge the project and its stored evidence. [Project administration](docs/operator-manual.md#change-ownership-pause-or-purge-a-project)

For a small demo, [build from source and use the resource-limited Docker Compose configuration](docs/rebuild/deployment-feasibility-2026-12.md#conditional-demonstration-configuration).

| Target platforms | Database options |
| --- | --- |
| Ubuntu x86-64 or ARM64, macOS Intel or Apple silicon, Windows x86-64 | SQLite, PostgreSQL, MySQL or MariaDB |

Coverage varies by ecosystem, inventory and evidence availability. A finding that disappears from a partial scan is not evidence of remediation. See [technology coverage](docs/rebuild/technology-coverage.md) and the [owner acceptance checklist](docs/rebuild/v2-owner-acceptance.md) for qualification status and remaining release gates.

[Operator manual](docs/operator-manual.md) · [Documentation](docs/README.md) · [Support](https://github.com/infinri/A.S.E/issues) · [Private security reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE) · [Infinri](https://infinri.com)

The [historical V1 PHP integration guide](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/legacy-readme.md) covers the retired Dependency-Track and cron setup.
