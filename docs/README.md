# A.S.E. V2 documentation

Start with the [beginner's guide](getting-started.md). The standalone V2 product incorporates the engineering capabilities developed under the internal V2 and V3 milestones; those milestone labels are retained in historical evidence, not separate customer products.

| Topic | Guide |
| --- | --- |
| Install, monitor and use the dashboard | [Monitoring](rebuild/monitoring.md) |
| Install and verify providers | [Provider setup](rebuild/local-providers.md) |
| Register repositories, registries and applications | [Discovery](rebuild/discovery-sources.md) |
| Supported technologies and limitations | [Coverage](rebuild/technology-coverage.md) |
| Alerts and delivery | [Notifications](rebuild/notifications.md) |
| Understand and fix findings | [Remediation](rebuild/remediation.md), [risk evidence](rebuild/v3-risk-evidence.md) |
| Function-level analysis | [Reachability](rebuild/function-reachability.md) |
| Dependency graphs, licenses and package behavior | [Graphs](rebuild/dependency-graph.md), [policies](rebuild/inventory-policy.md), [package behavior](rebuild/package-behavior.md) |
| Credentials and audit records | [Security operations](security-operations.md) |
| Enterprise access | [Organization deployment](rebuild/organization-deployment.md), [OIDC](rebuild/oidc-gateway.md) |
| CI integration | [Security gates](rebuild/ci.md) |
| Database setup | [PostgreSQL](rebuild/postgresql-inventory.md), [MySQL/MariaDB](rebuild/mysql-inventory.md) |
| Backup, transfer and recovery | [Backup](rebuild/server-backup.md), [database transfer](rebuild/database-transfer.md) |
| Troubleshooting | [Health checks](rebuild/quick-start.md), [operational qualification](rebuild/operational-health.md) |
| Release notes and publication | [V2 notes](release-notes-v2.md), [owner checklist](rebuild/v2-owner-acceptance.md) |
| Verify packages and upgrades | [Release verification](rebuild/release.md) |
| Development installation and live acceptance | [Development guide](rebuild/development-testing.md) |

SQLite is bundled with the executable. Database transfer and recovery tests covered PostgreSQL 17.12, 18.1 and 18.4, MySQL 8.0.44 and 8.4.10, and MariaDB 11.4.14 and 11.8.9. Server deployments require a dedicated database, scoped credentials and verified TLS. [Tested database configurations](rebuild/database-transfer.md#reproducing-the-populated-contract)

## Engineering and historical records

Engineering guides refer to source code, CI definitions and test fixtures in the reviewed source checkout. The native archive contains the customer guides and runtime files.

[Technical handbook](../HANDBOOK.md) · [Engineering completion](rebuild/engineering-completion.md) · [Implementation ledger](rebuild/implementation.md) · [Validation](rebuild/validation.md) · [Competitive comparisons](rebuild/competitors.md)

The historical PHP/Dependency-Track [README](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/legacy-readme.md), [handbook](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/legacy-handbook.md), [installation](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/dependency-track-install.md), [runbook](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/runbook.md), and [parity report](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/parity-report.md) are retained for historical users. They are not standalone V2 installation instructions.
