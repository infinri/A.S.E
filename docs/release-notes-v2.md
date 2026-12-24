# A.S.E. V2 (Automated Security Evaluator)

**Version 2.0.0**

A.S.E. discovers software, monitors known vulnerabilities and helps teams verify that a fix reached the application they run. Infinri developed V2 as a standalone Rust application with a browser dashboard, command line and authenticated API. The historical PHP integration remains available in the repository history.

## What changed since V1

- Register directories, repositories, images or inventories across application languages. See the components, dependency paths and available license and provenance evidence together.
- Schedule inventory and vulnerability checks. Syft produces inventories, Grype matches components against its catalog, and optional online providers can supply additional advisories. A.S.E. coordinates the checks, preserves evidence and routes alerts.
- Operators can pause monitoring or permanently purge project-owned records from the active database. The mutation journal and purge receipt are retained. [Project administration](operator-manual.md#change-ownership-pause-or-purge-a-project)
- Use business context to prioritize a finding. Inspect deployment-bound function evidence for qualified builds across Go, Java, Rust, JavaScript/TypeScript, Python, PHP, .NET and Ruby. Results depend on the exact build, advisory, provider and deployment. Missing evidence leaves the result unknown.
- Review proposed updates, verify the deployed change and track a recurrence after rollback. Organization-scoped access, OIDC gateway integration, policies and audit records support shared installations.

- Check proposed dependency changes in GitHub Actions or GitLab CI. GitHub can also upload a protected-push SBOM. Deployment identity is evaluated separately.
- Route notifications to Slack, Teams, SMTP and generic HTTPS. Finding context is opt-in where supported. Messages use persisted assessment and verification IDs, distinguish coverage gaps from an assessed no-match result, and report Grype changes separately from verified remediation. The optional ticket helper supports GitHub Issues, Jira Cloud and Linear.
- Preserve exact inventory exports while storing compressible new inventories in a smaller lossless format. Existing rows remain readable. [Storage management](rebuild/storage-management.md)
- Use native installation or run the standalone worker and dashboard with Linux Docker Compose.

## Install or upgrade

The official [V2.0.0 release](https://github.com/infinri/A.S.E/releases/tag/v2.0.0) is source-only, at commit `f979acf2cc826e99330e951aafc0aaafdc99d488`. Signed native bundles are not yet published. Ubuntu x86-64, Ubuntu ARM64 and Windows x86-64 native rehearsals were reported using disposable test signing keys; macOS Intel and Apple silicon qualification remain pending. Follow the current [installation guide](getting-started.md) for a locked source build or Linux Docker Compose. SQLite runs locally; PostgreSQL, MySQL and MariaDB require a provisioned server and credentials.

For an existing standalone deployment, stop writers, verify a restorable database backup, install the verified binary in a new directory, run `ase --config /path/to/existing/ase.toml init` to apply pending migrations, then run `doctor` with the same profile before resuming monitoring. Retain the previous binary, profile and recovery point for rollback. For an installation using the historical PHP tools, set up V2 separately and register the intended sources. [Package verification, upgrade and rollback](https://github.com/infinri/A.S.E/blob/v2.0.0/docs/rebuild/release.md)

## Sizing and acceptance

Start a small isolated SQLite pilot with one worker, 1 vCPU and 2 GiB. Budget 16 GiB of usable data space, or 24 GiB when catalog refresh inputs or local backups share the volume. On the packed 100-project SQLite fixture with four paced clients at 1 vCPU and 2 GiB, active Overview p95 was 359–414 ms, above the 250 ms sizing target. [Ubuntu 24.04 runbook](rebuild/ubuntu-24-04.md) · [Measured workload](rebuild/v2-candidate.md)

Private Git and OCI access, hosted notification rendering and delivery, production identity and organization setup, ticketing and licensed comparisons depend on the selected services and credentials. Verify each integration in the intended environment and record its receipt. Qualification of local fixtures does not establish a specific customer's hosted integration or production capacity. Independent specialist reviews, extended monitoring and larger-scale optimization continue separately. [Owner acceptance checklist](rebuild/v2-owner-acceptance.md)

## Security and support

Keep the local operator token, database and profile private. Provider installation and catalog refresh need approved downloads. Review outbound permissions before enabling online lookups, inventory uploads or external notifications. Findings depend on inventory completeness, provider coverage and catalog freshness. [Security operations](https://github.com/infinri/A.S.E/blob/v2.0.0/docs/security-operations.md)

[Documentation](https://github.com/infinri/A.S.E/blob/v2.0.0/docs/README.md) · [Support](https://github.com/infinri/A.S.E/issues) · [Report a vulnerability privately](https://github.com/infinri/A.S.E/security/policy)
