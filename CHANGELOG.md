# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0]

### Added

- Standalone Rust CLI, embedded dashboard and authenticated API, with guided setup and native packages.
- SQLite, PostgreSQL, MySQL and MariaDB support, portable database transfer and recovery.
- Operator-controlled project purge with explicit ID confirmation, retained audit records and fresh IDs on re-enrollment.
- Multi-ecosystem inventory, OSV and Grype intelligence, scheduling, notifications and verified remediation.
- Dependency graphs, package behavior and provenance evidence, function-level evidence across eight qualified application ecosystems, policy and risk evaluation, approval-gated remediation and enterprise access controls.
- Native packaging and upgrade rehearsal tooling for five platform configurations, with reported native rehearsals on Ubuntu x86-64, Ubuntu ARM64 and Windows x86-64.

### Adoption and operations

- Standalone Linux Compose setup with a built-in scanning worker and loopback dashboard.
- A reusable GitHub workflow for dependency checks and optional protected-push SBOM upload, plus a GitLab merge-request scan template.
- Opt-in finding and fix context for Slack, Teams and HTTPS webhooks. A scheduled helper can reconcile GitHub, Jira Cloud and Linear tickets from verified remediation evidence.
- Retired the V1 PHP runtime from the active tree. PHP application inventory through Composer remains supported.

### Release status

The stable V2.0.0 release is source-only at commit `f979acf2cc826e99330e951aafc0aaafdc99d488`. Owner-signed native bundles and macOS native qualification remain pending. The [release procedure](docs/rebuild/release.md) describes the required receipts. Independent specialist review, extended production monitoring and larger-scale performance work continue separately.

[Historical PHP changelog](https://github.com/infinri/A.S.E/blob/bb426e96777e474a983be5d4a00e3b7065a6e2f7/CHANGELOG.md#historical-unreleased-php-changes)
