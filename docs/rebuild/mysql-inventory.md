# MySQL and MariaDB inventory profiles

Both profiles use one SQLx MySQL-protocol adapter and InnoDB migration. The
inventory contract is shared with SQLite and PostgreSQL. It covers target
registration, SBOM import, provenance inspection and exact raw export.
Use SQLite for other workflows while server persistence parity is in progress.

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
