# Production architecture

## Entry points and responsibilities

```mermaid
flowchart LR
  Shell --> Main[main / Clap parser]
  Main --> CLI[cli / dispatch]
  Browser[Dashboard] --> Access[api/access: identity, scope and audit]
  Access --> API[api: request validation and handlers]
  CLI --> Domain[Inventory, scan, evaluation and lifecycle services]
  API --> Domain
  CLI --> Worker[onboarding / schedule / notify]
  Worker --> Domain
  Domain --> Store[Typed SQLx adapters]
  Domain --> Providers[Configured providers and local tools]
```

## Database dispatch

```mermaid
flowchart TD
  Config[Selected profile] --> SQLite[Store: SQLite pool]
  Config --> PG[PostgresInventory]
  Config --> MySQL[MysqlInventory: MySQL and MariaDB]
  Domain[Application operation] --> Advisory[AdvisoryStore dispatch]
  Advisory --> SQLite
  Advisory --> PG
  Advisory --> MySQL
  SQLite --> M1[SQLite migrations]
  PG --> M2[PostgreSQL migrations]
  MySQL --> M3[MySQL migrations]
```

The adapters share projections and operations through concrete SQLx types. Each backend owns its locking, parameter binding, timestamps and generated IDs. MariaDB uses the MySQL driver and migration family.

## Inventory and vulnerability processing

```mermaid
flowchart TD
  Import[CLI or authenticated import] --> Parse[Parse CycloneDX or SPDX]
  Capture[Authorized discovery] --> Parse
  Parse --> Snapshot[Persist snapshot and provenance in a transaction]
  Snapshot --> Head[Select target observation]
  Head --> OSV[Authorized OSV package matching]
  Head --> Grype[Verified local Grype and catalog]
  OSV --> Report[Stored provider report bound to observation]
  Grype --> Report
  Report --> Review[Provider-specific assessment]
  Review --> Lifecycle[Persist evaluation and occurrence transitions]
  Lifecycle --> Route[Schedule-authorized notification routing]
```

## Worker and notification lifecycles

```mermaid
flowchart TD
  Poll[Worker pass] --> Claim[Claim eligible due schedule with lease]
  Claim --> Refresh[Run authorized refresh / scan / assessment]
  Refresh --> Guard[Validate current lease and inventory selection on publication]
  Guard --> Done[Finalize or schedule retry]
  Done --> Poll
  Route[Evaluation routing or explicit enqueue] --> Outbox[Persist delivery intent]
  Outbox --> ClaimDelivery[Claim eligible delivery]
  ClaimDelivery --> Send[Configured destination transport]
  Send --> Record[Finalize using lease ownership]
  Record --> Delivered[Delivered]
  Record --> Retry[Retry or terminal status]
  Retry -->|When eligible| ClaimDelivery
```

These diagrams describe responsibilities. Concrete command and request flows also include profile checks, input limits and per-provider consent checks. See `src/cli/dispatch.rs`, `src/api.rs`, `src/store/advisory.rs`, `src/scan.rs`, `src/evaluation.rs`, `src/schedule.rs` and `src/notify.rs`.
