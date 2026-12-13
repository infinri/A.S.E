# Native server backup and recovery

Use the source engine's dump utility to back up a populated A.S.E. database.
Restore into a fresh database on a compatible server. Keep the source
available through verification. Pause A.S.E. schedulers, delivery workers
and other writers for the final backup and comparison. This keeps the
source at the same point as the restored copy. Keep schema changes paused
during the dump.

Use a fresh protected backup directory for each run and credential files
readable only by the operator. The shell examples require the database vendor’s client tools and a POSIX shell with `sha256sum`. Pre-create the server roles and grants. On macOS, `shasum -a 256` creates an equivalent checksum file and `shasum -a 256 -c FILE` verifies it.
Save server configuration, access grants, TLS keys, A.S.E. configuration,
notification secrets, provider executables and caches separately. Store
the backup and its trusted checksum in your backup system.

## PostgreSQL

Create an empty destination database owned by the A.S.E. role. The role
names and privileges referenced by the source dump must exist on the
destination server. Set the host, port, role, trusted CA, source database,
destination database and backup directory for the environment. Supply
credentials through a mode-0600 PostgreSQL password file.

```sh
set -eu
umask 077
cd "$BACKUP_DIR"
export PGUSER=ase PGSSLMODE=verify-full PGSSLROOTCERT="$CA_FILE"
export PGPASSFILE="$PG_PASSWORD_FILE"
PGHOST="$SOURCE_HOST" PGPORT="$SOURCE_PORT" \
  pg_dump --format=custom --dbname="$SOURCE_DB" --file=ase.pgdump
sha256sum ase.pgdump > ase.pgdump.sha256

sha256sum -c ase.pgdump.sha256
PGHOST="$RESTORE_HOST" PGPORT="$RESTORE_PORT" \
  pg_restore --exit-on-error --single-transaction \
    --dbname="$RESTORE_DB" ase.pgdump
```

## MySQL and MariaDB

Create an empty destination database and authorize the A.S.E. database
role on it. Supply the source and restore users and passwords in separate
mode-0600 client option files via their `[client]` sections. Set the
hostnames to names or addresses covered by the server certificates.
The commands take one InnoDB snapshot and preserve binary payloads in
hexadecimal. Run each backup and its restore using the matching vendor's
tools.

For MySQL, the scoped application restore excludes instance-wide GTID
state. Replication recovery requires its own server procedure.

```sh
set -eu
umask 077
cd "$BACKUP_DIR"
mysqldump --defaults-extra-file="$SOURCE_CLIENT_FILE" \
  --protocol=TCP --host="$SOURCE_HOST" --port="$SOURCE_PORT" \
  --ssl-mode=VERIFY_IDENTITY --ssl-ca="$CA_FILE" \
  --single-transaction --quick --hex-blob --no-tablespaces \
  --skip-add-drop-table --set-gtid-purged=OFF --routines --events --triggers \
  "$SOURCE_DB" > ase-mysql.sql
sha256sum ase-mysql.sql > ase-mysql.sql.sha256

sha256sum -c ase-mysql.sql.sha256
mysql --defaults-extra-file="$RESTORE_CLIENT_FILE" \
  --protocol=TCP --host="$RESTORE_HOST" --port="$RESTORE_PORT" \
  --ssl-mode=VERIFY_IDENTITY --ssl-ca="$CA_FILE" \
  --database="$RESTORE_DB" < ase-mysql.sql
```

```sh
set -eu
umask 077
cd "$BACKUP_DIR"
mariadb-dump --defaults-extra-file="$SOURCE_CLIENT_FILE" \
  --protocol=TCP --host="$SOURCE_HOST" --port="$SOURCE_PORT" \
  --ssl --ssl-verify-server-cert --ssl-ca="$CA_FILE" \
  --single-transaction --quick --hex-blob --no-tablespaces \
  --skip-add-drop-table --routines --events --triggers \
  "$SOURCE_DB" > ase-mariadb.sql
sha256sum ase-mariadb.sql > ase-mariadb.sql.sha256

sha256sum -c ase-mariadb.sql.sha256
mariadb --defaults-extra-file="$RESTORE_CLIENT_FILE" \
  --protocol=TCP --host="$RESTORE_HOST" --port="$RESTORE_PORT" \
  --ssl --ssl-verify-server-cert --ssl-ca="$CA_FILE" \
  --database="$RESTORE_DB" < ase-mariadb.sql
```

## Verify before cutover

Use the same A.S.E. version for both profiles. First compare the SQLx
migration rows in the native clients, before opening the restored database
with A.S.E. This detects an omitted or incomplete migration ledger.
Export this query against each database with identical client output
settings and session time zones and compare the ordered results. PostgreSQL represents its
checksum as bytea. MySQL and MariaDB clients can select `HEX(checksum)`
in place of `checksum` for binary-safe text output.

```sql
SELECT version, description, installed_on, success, checksum, execution_time
FROM _sqlx_migrations
ORDER BY version;
```

Configure A.S.E.'s source and restored database profiles with verified TLS
and their respective connection URL environment variables.

```sh
ase --config source.toml migrate-database --to-config restored.toml \
  --verify-only > restored-manifest.json
```

Require a successful exit and retain the manifest. It contains a row count
and a content digest for each of the 17 business tables. An archive
checksum verifies the saved bytes, while this comparison checks the
application records after restore. Restart workers on the selected database
only after the migration comparison and content verification succeed.
Repeat a failed import into a fresh empty database. A MySQL or MariaDB
client may have applied part of the dump before reporting an error.

## Reproduce the populated recovery check

Start with separate empty application databases and verified-TLS A.S.E.
profiles. This fixture populates all business tables on the source, including
binary inventory and advisory evidence, mixed-case notification watermarks,
an exception, a delivery failure, an active schedule and a reopened
remediation. Run it only against a disposable recovery-test source.

```sh
cargo build --locked
python3 rust/tests/fixtures/database_transfer.py target/debug/ase source.toml
```

Run the vendor backup and restore commands above. Compare the entire
migration ledger before starting A.S.E., then run the verification command.
On the disposable restored copy, add a target and verify that the generated
ID advances beyond the saved targets. A second comparison should now
report a mismatch in `targets`.

```sh
ase --config restored.toml add demo:post-native-restore
ase --config source.toml migrate-database --to-config restored.toml --verify-only
```

## Recovery qualification

The Linux drill ran on December 8, 2026, using matching vendor tools,
server certificate verification and fresh databases for each restore.
Each restored archive matched all 16 business records across 12 tables
and all nine SQLx migration records, including checksums and execution
times. Each restored database allocated target ID 403 after restoring
target IDs 401 and 402. The subsequent comparison detected the inserted
target. Archive sizes below are measurements of this small fixture.

| Database | Vendor tools | Archive bytes |
| --- | --- | ---: |
| PostgreSQL 18.4 | pg_dump / pg_restore | 44,551 |
| PostgreSQL 17.12 | pg_dump / pg_restore | 44,602 |
| MySQL 8.0.44 | mysqldump / mysql | 23,520 |
| MySQL 8.4.10 | mysqldump / mysql | 23,520 |
| MariaDB 11.4.14 LTS | mariadb-dump / mariadb | 22,779 |
| MariaDB 11.8.9 | mariadb-dump / mariadb | 23,947 |
