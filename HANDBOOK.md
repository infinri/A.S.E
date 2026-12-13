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

The worker runs inventory and advisory checks on registered targets. The CLI
and dashboard read the resulting evidence. The delivery outbox tracks alert
attempts independently of later scans.

```mermaid
flowchart TD
    Sources["Directories, Git, images, SBOMs"] --> Inventory["Inventory and provenance"]
    Inventory --> Evaluate["Scheduled advisory evaluation"]
    Catalog["Grype catalog and approved online providers"] --> Evaluate
    Evaluate --> Store["Findings and evidence database"]
    Store --> Operator["CLI and dashboard"]
    Store --> Outbox["Notification outbox"]
    Outbox --> Delivery["Slack, Teams, email, HTTPS"]
    Store --> Tickets["Scheduled tracker reconciliation"]
```

Providers operate within their documented trust and coverage boundaries. Remote lookups can disclose package identifiers; approval and scope must be configured. Runtime reachability collectors execute on a separate analysis host using trusted inputs. The API does not execute submitted applications.

## Source layout

The repository is a single Cargo package. Build and test from the root with
`cargo build --locked` and `cargo test --locked`.

| Directory | Contents |
| --- | --- |
| `src/`, `tests/` | Application, library modules, integration tests and test fixtures |
| `dashboard/` | HTML, CSS and JavaScript embedded in the executable |
| `migrations/`, `data/` | Database migrations and built-in policy data |
| `providers/`, `integrations/` | Provider helpers and deployment integrations |
| `packaging/`, `qualification/`, `bench/` | Native package assets, qualification scripts and benchmark harnesses |
| `bin/` | Optional operator helpers |

## Operator and developer references

- [Documentation index](docs/README.md)
- [Development and acceptance](docs/rebuild/development-testing.md)
- [Security policy](SECURITY.md)
- [Implementation and validation](docs/rebuild/implementation.md)
- [Engineering matrix](docs/rebuild/engineering-completion.md)
- [Contributing](CONTRIBUTING.md)
