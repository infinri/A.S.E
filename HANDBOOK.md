# A.S.E. V2 — Technical handbook

A.S.E. is a standalone Rust-first security monitoring and remediation orchestration platform. The CLI, API and embedded dashboard use the same application and storage services. Optional provider executables and remote intelligence services supply specialized evidence.

## Architecture

| Layer | Responsibility |
| --- | --- |
| Discovery | Trusted local files, Git sources, OCI artifacts, declared technologies and imported CycloneDX/SPDX inventories |
| Intelligence | OSV, Grype and configured enrichment; exact package matching and explicit coverage |
| Lifecycle | Persistent findings, evidence-backed remediation, reopening, exceptions and risk decisions |
| Operations | Durable scheduling, notification routing and retry, health reporting and recovery |
| Storage | SQLite, PostgreSQL, MySQL and MariaDB; portable transfer and backup |
| Governance | Scoped access, per-organization database and OS isolation, optional OIDC gateway, reviewed remediation and audit evidence |

Providers operate within their documented trust and coverage boundaries. Remote lookups can disclose package identifiers; approval and scope must be configured. Runtime reachability collectors execute on a separate analysis host using trusted inputs. The API does not execute submitted applications.

## Operator and developer references

- [Documentation index](docs/README.md)
- [Development and acceptance](docs/rebuild/development-testing.md)
- [Security policy](SECURITY.md)
- [Implementation and validation](docs/rebuild/implementation.md)
- [Engineering matrix](docs/rebuild/engineering-completion.md)
- [Contributing](CONTRIBUTING.md)

The internal V2/V3 milestone names identify engineering work, not separate released products. The current product is V2, with public release acceptance pending. For the older PHP/Dependency-Track architecture see the [historical handbook](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/legacy-handbook.md).
