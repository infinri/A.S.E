# MySQL and MariaDB persistence

Both profiles share SQLx's MySQL driver and the same InnoDB schema. They
support inventory and provenance, OSV and Grype report storage, OSV advisory
enrichment and lifecycle, expiring exceptions, evaluation scheduling, routed
notification delivery, and verified OSV remediation and reopening.

Create a dedicated database with a user permitted to migrate and write it.
Use a certificate matching the server hostname. Set the connection URL in
the environment, for example `mysql://user:password@db.example.org:3306/ase`.
Percent-encode special characters in credentials. The optional `tls_ca`
path is relative to the config. If omitted, the system trust store is used.
Query and fragment parameters are rejected so the connection URL cannot
override hostname verification or select a local socket.

```toml
[database]
driver = "mariadb" # use "mysql" for MySQL

[database.mysql]
url_env = "ASE_MYSQL_URL"
tls_ca = "database-ca.pem"
```

```sh
ase --config ase.toml init
ase --config ase.toml add repo:storefront --owner commerce
ase --config ase.toml import deployment.cdx.json --target 1 --context deployed
ase --config ase.toml inventory --target 1 --raw > stored.cdx.json
```

A bounded, database-scoped lock serializes SQLx migrations across MySQL and
MariaDB. InnoDB transactions
serialize writes by target and commit the snapshot, observation and selected
head together. MySQL-protocol DDL can commit separately from bookkeeping.
SQLx records an interrupted migration as dirty and later invocations fail
closed. Restore the dedicated database from a known-good backup, or rebuild
a disposable testing database before retrying. Provision `max_allowed_packet`
above the maximum accepted SBOM payload and protocol overhead.

## Reproduce the shared contract

Set `ASE_TEST_MYSQL_URL` and `ASE_TEST_MARIADB_URL` to dedicated TLS test
databases. Set `ASE_TEST_MYSQL_CA_FILE` and `ASE_TEST_MARIADB_CA_FILE` when
the fixture certificates use a private CA.

```sh
cargo test --locked --test cli sqlite_inventory_database_contract
cargo test --locked --test cli postgres_inventory_database_contract -- --ignored
cargo test --locked --test cli mysql_inventory_database_contract -- --ignored
cargo test --locked --test cli mariadb_inventory_database_contract -- --ignored
```

The contract runs concurrent first initialization, races imports of the same
SBOM with different observation contexts, retries imports, and checks that
subsequent invocations preserve the selected provenance and exact raw bytes.
It verifies that malformed input leaves the current head intact.

Both contracts passed on loopback MySQL 8.4.10 and MariaDB 11.8.9 with required
TLS. A fixture on each engine rejected the inventory head insert after the
snapshot and observation had been written. The transaction left no snapshot,
observation or head behind, and retry after removing the constraint produced
the original bytes. Both engines rejected a hostname mismatch.

To reproduce transactional rollback, create a fixture target and add this
constraint to the disposable database. Replace `1` with the actual target ID.

```sql
ALTER TABLE inventory_heads ADD CONSTRAINT reject_fixture_inventory_head
    CHECK (target_id <> 1);
```

Import a valid new SBOM for that target, then verify that neither
`inventory_snapshots` nor `inventory_heads` contains a row for it. On MySQL
drop the constraint with `ALTER TABLE inventory_heads DROP CHECK
reject_fixture_inventory_head`. On MariaDB use `DROP CONSTRAINT` in place of
`DROP CHECK`. Retry the import, then compare the raw export to the input.

## MariaDB 11.4 LTS qualification

The shared inventory contract passed on MariaDB 11.4.14 alongside the
previously tested MariaDB 11.8.9 and MySQL 8.4.10. The Linux fixture used
the [official MariaDB 11.4.14 archive](https://archive.mariadb.org/mariadb-11.4.14/bintar-linux-systemd-x86_64/)
over loopback TCP with a private CA, hostname verification, and an account
requiring TLS. The SHA-256 of the Linux x86-64 systemd archive matched
`6fa13ea11d07a53ae4795c8c3736dc5aa99c2ef22ece754cff07363dc1faba0d`
from its published manifest.

In a disposable database, a temporary check constraint on
`inventory_heads.target_id` rejected an import after its snapshot and
observation writes. All three writes rolled back. Removing the fixture
constraint and retrying produced a byte-for-byte export. The adapter
rejected the loopback IP when the fixture certificate named only
`localhost`.

To reproduce the logical recovery test, run
`mariadb-dump --single-transaction --skip-lock-tables` against the
disposable inventory database using verified TLS. Restore the dump into
a separate, empty database with the MariaDB client. Configure A.S.E. to use
the restored database and compare regular and raw inventory output for the
same target against the source. Both comparisons matched in the 11.4.14
fixture. This qualifies inventory backup and restore on that version.


## Advisory lifecycle and automation

Use the shared [advisory](postgresql-inventory.md#advisory-evidence-and-exception-contract),
[notification](notifications.md) and [remediation](remediation.md) commands
with `driver = "mysql"` or `driver = "mariadb"`. Migrations 0002–0006
preserve the original inventory schema and add advisory reports and
evaluations, exceptions, schedule leases, delivery records and watermarks,
and verified remediation history.

The adapter uses read-committed isolation and serializes same-target changes
with a target lock. Updates to occurrences, reopening and routing commit in
the same evaluation transaction. Scheduling and delivery claims use
`FOR UPDATE SKIP LOCKED`. The outbox retires expired final leases separately and claims candidates by
primary key so competing workers can progress on different destinations.
Lease fields fence completion by older workers.

Run the application and real database contracts against a fresh disposable
database per server version. Each filter runs four Rust tests for advisory
persistence, scheduled rematching, routed delivery, and remediation.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

cargo test --locked --bin ase postgres_ -- --ignored --test-threads=1
cargo test --locked --test cli postgres_inventory_database_contract -- --ignored --test-threads=1
cargo test --locked --bin ase mysql_ -- --ignored --test-threads=1
cargo test --locked --test cli mysql_inventory_database_contract -- --ignored --test-threads=1
cargo test --locked --bin ase mariadb_ -- --ignored --test-threads=1
cargo test --locked --test cli mariadb_inventory_database_contract -- --ignored --test-threads=1
```

Use `ASE_TEST_POSTGRES_URL` and `ASE_TEST_POSTGRES_CA_FILE` for PostgreSQL.
Use the MySQL and MariaDB environment variables above for their respective
fixtures. Retain the populated fixture databases for the recovery check.

### Restore the populated fixture

Use a private client option file containing the disposable fixture's
credentials, TCP host, port, and CA path. Use MySQL's `--ssl-mode=VERIFY_IDENTITY`
or MariaDB's `--ssl-verify-server-cert` with its configured CA. Create a
separate empty restore database on the same engine and version.

```sh
# MySQL 8.4
mysqldump --defaults-file="$MYSQL_FIXTURE_CNF" --ssl-mode=VERIFY_IDENTITY \
    --no-tablespaces --set-gtid-purged=OFF --single-transaction --skip-lock-tables \
    --hex-blob --order-by-primary --skip-dump-date --skip-comments ase_fixture > source.sql
mysql --defaults-file="$MYSQL_FIXTURE_CNF" --ssl-mode=VERIFY_IDENTITY ase_restored < source.sql

# MariaDB 11.4 or 11.8
mariadb-dump --defaults-file="$MYSQL_FIXTURE_CNF" --ssl-verify-server-cert \
    --single-transaction --skip-lock-tables --hex-blob --order-by-primary \
    --skip-dump-date --skip-comments ase_fixture > source.sql
mariadb --defaults-file="$MYSQL_FIXTURE_CNF" --ssl-verify-server-cert ase_restored < source.sql
```

Repeat the corresponding dump against `ase_restored` and compare with
`cmp source.sql restored.sql`. Confirm that the fixture populated
`_sqlx_migrations`, inventory, scan reports, evaluations, occurrences,
exception history, schedules, delivery rows, routing watermarks, and
remediation history. The contracts use inert provider responses and
delivery outcomes. They require no hosted provider accounts.
