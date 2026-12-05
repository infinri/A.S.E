# PostgreSQL inventory and advisory operations

A.S.E. can register targets and import, inspect and export SBOMs in a dedicated
PostgreSQL database. It also stores OSV and Grype scan reports, manual
OSV evaluations, occurrence history, and time-limited exceptions. PostgreSQL also supports scheduled evaluations, notification routing and
delivery state, and verified OSV remediation.

Create a dedicated database and own it with the A.S.E. account. Give that
account access to create and migrate objects in the dedicated public schema.
Provide a PostgreSQL URL through a worker environment variable and enable TLS
with a server certificate matching the URL host. The optional CA file is
relative to the configuration file. Omit it when the system trust store
already trusts the server certificate.

```toml
[database]
driver = "postgresql"

[database.postgresql]
url_env = "ASE_POSTGRES_URL"
tls_ca = "postgres-ca.pem"
```

The URL takes the form `postgresql://user:password@db.example.org:5432/ase`.
Percent-encode special characters in credentials and keep the URL out of
files and command arguments. A.S.E. requires certificate and hostname
verification, and accepts URLs with an explicit TCP host, credentials and
database name. URL query and fragment settings are rejected.

```sh
ase --config ase.toml init
ase --config ase.toml add repo:storefront --owner commerce
ase --config ase.toml targets
ase --config ase.toml import deployment.cdx.json --target 1 --context deployed
ase --config ase.toml inventory --target 1
ase --config ase.toml inventory --target 1 --raw > stored.cdx.json
```

Use the target ID from `add`. Initialization applies the embedded SQLx
PostgreSQL migration under a database advisory lock. Imports hold a
transaction-scoped lock on the target row. Content hash deduplication retains
distinct observations for different provenance contexts. The inventory head,
snapshot and observation are published together.

## Reproduce the shared inventory contract

Use a fresh disposable database and an account with migration privileges.
Load `ASE_TEST_POSTGRES_URL` and, if needed, set
`ASE_TEST_POSTGRES_CA_FILE` to the server CA PEM file.

```sh
cargo test --locked --test cli sqlite_inventory_database_contract
cargo test --locked --test cli postgres_inventory_database_contract -- --ignored
cargo test --locked --test cli postgres_discovery_requires_trust_and_tls_urls_cannot_override_verification
```

The shared test starts concurrent initializers, races two imports that use
the same content with different contexts, retries both imports, and verifies
exact bytes and persisted provenance from later invocations. It also checks
that invalid inventory leaves the current head intact. The PostgreSQL
advisory contract is documented below. Scheduling, notifications, remediation
and four-database parity remain part of the database acceptance gate.

The contract passed on PostgreSQL 17.12 with a dedicated loopback TLS endpoint
and SCRAM authentication. An additional fixture test constrained
`inventory_heads.target_id` to reject one newly registered target. A rejected
import left zero snapshots and observations for the target. Dropping that
fixture constraint let the next import commit, and its byte-for-byte export
matched the input. A connection using the loopback IP address against a
certificate issued only for `localhost` failed hostname verification.

To reproduce the write rollback using a fresh fixture target and its numeric
ID, add the following temporary constraint in the disposable test database.

```sql
ALTER TABLE inventory_heads ADD CONSTRAINT reject_fixture_inventory_head
    CHECK (target_id <> 1);
```

Use the actual fixture target ID in the constraint and in the next import.
The import should fail. Check that `inventory_snapshots` has no rows for that
target, then drop the constraint and retry the same import.

```sql
ALTER TABLE inventory_heads DROP CONSTRAINT reject_fixture_inventory_head;
```

## Advisory evidence and exception contract

Use the same provider-upload and advisory-lookup options as SQLite.
For offline Grype reports, configure a verified provider and cache and use
the explicit trusted-provider-data option.

```sh
ase --config ase.toml scan --target 1 --allow-provider-upload
ase --config ase.toml findings --target 1
ase --config ase.toml evaluate --target 1 --allow-advisory-lookup
ase --config ase.toml lifecycle --target 1 --report
ase --config ase.toml exception list --target 1 --occurrence 1
```

PostgreSQL migrations 0002 and 0003 add scan evidence, evaluations,
occurrences, and expiring exceptions. They preserve existing inventory
rows and provenance. Same-target writers take the inventory target lock
before comparing the selected observation, scan generation or active
exception. These writes explicitly use read-committed isolation so a worker
waiting for the lock observes the preceding commit even if the database
default is repeatable read. The lifecycle view reads evaluations and occurrences from a
single database snapshot. SQLite and PostgreSQL share CLI orchestration,
risk calculations, exception validation and report rendering.

```sh
cargo test --locked sqlite_advisory_persistence_contract
cargo test --locked postgres_advisory_persistence_contract -- --ignored
```

The shared contract races OSV result writes and evaluation commits, rejects
an evaluation superseded by a new scan, checks exact-selector absence,
and tests concurrent exception grants and scoped revocation. Hosted
notification delivery and scheduled PostgreSQL evaluation need their
remaining persistence and parity work.

## Scheduling, outbox and verified remediation

Migrations 0004–0006 add scheduled evaluations, notification persistence,
and verified OSV remediation. PostgreSQL workers use row locks to claim
due work and check lease generations before publishing. The evaluation
transaction applies occurrence updates, reopening and notification routing
together. Notification priorities, exception suppression, retry decisions,
and OSV remediation proof reuse the application rules used on SQLite.

Use the shared commands in [notifications.md](notifications.md) and
[remediation.md](remediation.md) with the configured PostgreSQL database.
Run each opt-in contract against a fresh disposable PostgreSQL database
using the TLS environment described above.

```sh
cargo test --locked postgres_scheduled_rematch_contract -- --ignored
cargo test --locked postgres_outbox_routing_and_retry_contract -- --ignored
cargo test --locked postgres_remediation_fences_stale_scans_and_reopens_on_deployed_matches -- --ignored
```

Use platform-approved hosted destinations to qualify actual delivery.
Database contract tests use inert provider evidence and exercise the outbox
without sending messages.

The three live contracts passed on PostgreSQL 17.12 over verified TLS
with SCRAM authentication. They exercised lease contention and recovery,
rematch consent, routing from the evaluation transaction, restart-safe
delivery retry, stale remediation rejection, and reopening on deployed
regression. The local default suite passed 80 tests with Rust 1.100.1.

To reproduce the logical recovery check, run the three contracts against
one disposable PostgreSQL database. Use `pg_dump --format=custom` and
`pg_restore --exit-on-error` over verified TLS to restore into an empty
database. Compare ordered row data from `_sqlx_migrations`,
`inventory_heads`, `provider_scans`, `advisory_evaluations`,
`advisory_occurrences`, `evaluation_schedules`, `notification_deliveries`,
`notification_watermarks`, and `advisory_remediations`. Every table had
fixture rows and matched after restore.
