# A.S.E. V2 (Automated Security Evaluator)

**Proposed v2.0.0 release notes.** The current evaluation build is 2.0.0-rc.1. Production acceptance and signed distribution are pending.

A.S.E. discovers software, monitors known vulnerabilities and helps teams verify that a fix reached the application they run. Infinri developed V2 as a standalone Rust application with a browser dashboard, command line and authenticated API. The historical PHP integration remains available in the repository history.

## What changed since V1

- Register directories, repositories, images or inventories across application languages. See the components, dependency paths and available license and provenance evidence together.
- Schedule inventory and vulnerability checks. Syft produces inventories, Grype matches components against its catalog, and optional online providers can supply additional advisories. A.S.E. coordinates the checks, preserves evidence and routes alerts.
- Operators can pause monitoring or permanently purge project-owned records from the active database. The mutation journal and purge receipt are retained. [Project administration](operator-manual.md#change-ownership-pause-or-purge-a-project)
- Use business context to prioritize a finding. Inspect deployment-bound function evidence for qualified builds across Go, Java, Rust, JavaScript/TypeScript, Python, PHP, .NET and Ruby. Results depend on the exact build, advisory, provider and deployment. Missing evidence leaves the result unknown.
- Review proposed updates, verify the deployed change and track a recurrence after rollback. Organization-scoped access, OIDC gateway integration, policies and audit records support shared installations.

- Check proposed dependency changes in GitHub Actions or GitLab CI. GitHub can also upload a protected-push SBOM. Deployment identity is evaluated separately.
- Enable finding context in Slack, Teams and generic HTTPS notifications. The optional ticket helper supports GitHub Issues, Jira Cloud and Linear.
- Use native installation or run the standalone worker and dashboard with Linux Docker Compose.

## Install or upgrade

Choose Ubuntu x86-64 or ARM64, macOS Intel or Apple silicon, or Windows x86-64. SQLite runs locally. PostgreSQL, MySQL and MariaDB require a provisioned server and credentials. Follow the [installation guide](https://github.com/infinri/A.S.E/blob/master/docs/getting-started.md) to verify your native bundle, initialize storage, configure providers and register the first application.

For an existing standalone deployment, stop writers, verify a restorable database backup, install the verified binary in a new directory, run `ase --config /path/to/existing/ase.toml init` to apply pending migrations, then run `doctor` with the same profile before resuming monitoring. Retain the previous binary, profile and recovery point for rollback. For an installation using the historical PHP tools, set up V2 separately and register the intended sources. [Package verification, upgrade and rollback](https://github.com/infinri/A.S.E/blob/master/docs/rebuild/release.md)

## Security and support

Keep the local operator token, database and profile private. Provider installation and catalog refresh need approved downloads. Review outbound permissions before enabling online lookups, inventory uploads or external notifications. Findings depend on inventory completeness, provider coverage and catalog freshness. [Security operations](https://github.com/infinri/A.S.E/blob/master/docs/security-operations.md)

[Documentation](https://github.com/infinri/A.S.E/blob/master/docs/README.md) · [Support](https://github.com/infinri/A.S.E/issues) · [Report a vulnerability privately](https://github.com/infinri/A.S.E/security/policy)
