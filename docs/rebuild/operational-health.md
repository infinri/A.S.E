# Operational health qualification

## Monitoring and database upgrades

The December 8, 2026 upgrade replay started with the release-profile binary
from commit `b9393f9`. Its database migration files are identical to those
in the combined PR #30 master commit `4fb983b`. Each fixture started with
one deployed CycloneDX inventory and an enabled OSV rematch schedule
authorized for that observation.

| Database | Transport | Verified after upgrade |
| --- | --- | --- |
| SQLite | Local file | Original SBOM bytes, provenance and consent, schedule transition, repeat import and doctor |
| PostgreSQL 18.1 | Verified TLS | Same contract passed |
| MySQL 8.0.44 | Verified TLS | Same contract passed |
| MariaDB 11.4.14 | Verified TLS | Same contract passed |

Before migration, the new read-only doctor reported a ledger mismatch.
After `init`, the stored snapshot and observation IDs, original SBOM, and
every persisted legacy schedule field survived. The new schedule flags
defaulted to OSV enabled, Grype disabled, and inventory refresh disabled.
Doctor reported unknown historical inventory refresh time. Pausing the
schedule and reconfiguring it for local Grype removed the old OSV upload
consent. Reimporting identical inventory advanced freshness to current
and retained snapshot identity. Doctor also identified the missing local
Grype configuration on that new schedule.

Build both revisions in separate checkouts, using Rust 1.100.1 and their
own lockfiles. Set `previous_ase` and `current_ase` to the resulting
absolute executable paths. Use independent empty databases and test profiles
for each server run. A profile names a DSN environment variable and the
fixture's TLS CA file, as described in the [PostgreSQL](postgresql-inventory.md)
and [MySQL and MariaDB](mysql-inventory.md) guides.

```sh
cargo build --release --locked
python3 rust/tests/fixtures/operational_upgrade.py "$previous_ase" "$current_ase"
python3 rust/tests/fixtures/operational_upgrade.py "$previous_ase" "$current_ase" --config "$postgres_fixture"
python3 rust/tests/fixtures/operational_upgrade.py "$previous_ase" "$current_ase" --config "$mysql_fixture"
python3 rust/tests/fixtures/operational_upgrade.py "$previous_ase" "$current_ase" --config "$mariadb_fixture"
```

## CLI and API evidence

The shared inventory CLI contract exercises missing assessment evidence
and refresh timestamps on all four databases. The SQLite CLI regression
also exercises aged evidence, overdue scheduling, terminal delivery
failure, and immutable snapshot reuse. Each server passed six binary
contracts and the shared CLI contract, including the leased local provider
publication, advisory, lifecycle, outbox and remediation checks.

```sh
cargo test --locked --test cli doctor_
cargo test --locked --test cli sqlite_inventory_database_contract
for engine in postgres mysql mariadb; do
    cargo test --locked --bin ase "${engine}_" -- --ignored --test-threads=1
    cargo test --locked --test cli "${engine}_inventory_database_contract" -- --ignored --test-threads=1
done
```

Each server contract suite requires a fresh dedicated database. Reusing an
outbox already populated by a prior run can let a worker claim old test
deliveries.

The authenticated loopback health endpoint returned HTTP 200 with the same
target summaries, notification counts, migration ledger, readiness and
check result as CLI doctor on all four profiles. Requests without credentials
returned HTTP 401. The server fixtures contained 23 PostgreSQL targets,
12 MySQL targets and 12 MariaDB targets. The SQLite API fixture was empty.
Use `ase --config PROFILE serve` with a random `ASE_API_TOKEN` and compare
the JSON from `/api/health` to `ase --config PROFILE doctor`.

These local runs cover stored-status inspection and upgrades. Hosted delivery,
worker service supervision, interrupted upgrade recovery, binary rollback,
and the constrained reference benchmark remain separate acceptance items.
