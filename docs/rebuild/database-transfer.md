# Moving an A.S.E. database

Use the same A.S.E. executable and the usual database profiles on both sides. The destination must be a dedicated empty application database. SQLx applies the executable's embedded migrations when it opens each profile. A SQLite source file must already exist. Server profiles use environment-provided credentials and verified TLS.

Stop monitoring workers, delivery workers and other writers before the final transfer. Keep the source database and a native backup through cutover. A live source can provide a consistent snapshot, but later writes need a new transfer. Keep the destination offline until verification is complete.

```sh
ase --config source.toml migrate-database --to-config destination.toml > transfer.json
ase --config source.toml migrate-database --to-config destination.toml --verify-only
ase --config destination.toml doctor
```

The command streams the 13 business tables in dependency order. It preserves record IDs, binary reports and inventories, selected observations and their provenance, advisory occurrences, exception and remediation history, API audit intents and outcomes, schedule leases, notification attempts, routing watermarks and idempotency keys. For each table it checks a deterministic SHA-256 digest and row count against the destination inside the write transaction. The command emits the verified per-table manifest after commit.

Use the destination profile for the worker after cutover. Copy and validate operator configuration separately, including notification routes, credential references, provider pins, executables and caches. Leases retain their original expiration times. Before starting delivery, confirm the previous worker has stopped.

## Recovery

If the command loses its connection during commit, keep writers stopped and run the same command with `--verify-only`. A successful comparison confirms the complete transfer. A rolled-back destination can be reused by rerunning the original command. A destination with existing application records refuses another copy. Investigate mismatches against the source and the saved manifest before selecting a fresh empty destination.

The destination transaction covers all business rows. Its schema and migration ledger can already exist after interruption. The PostgreSQL destination role needs ownership of the A.S.E. tables to restart identity generators above the maximum copied ID. SQLite and InnoDB allocate their next IDs using their native rules. Gaps from deleted or rolled-back allocations can differ across engines. The command transfers the application schema represented by this A.S.E. version. Operator-created tables, triggers, grants, logical replication state and engine metadata require database-native tooling. Custom triggers that change business data can cause verification to fail. Destination size and type limits still apply.

## Reproducing the populated contract

```sh
cargo build --locked
python3 rust/tests/fixtures/database_transfer.py target/debug/ase
python3 rust/tests/fixtures/database_transfer.py target/debug/ase pg.toml mysql.toml mariadb.toml
```

Each server profile must point to a fresh, disposable, empty database. The contract adds a target on each server after comparing the round trip. Run all six permutations of those three profiles with fresh databases to exercise all twelve directed cross-engine combinations. The fixture seeds every application table, includes mixed-case keys and non-UTF-8 binary evidence, checks a concurrent source update, a killed process and a late constraint failure, retries, compares every SQLite field after the round trip, verifies refusal to overwrite, detects drift and checks generated IDs.

The local matrix covered SQLite, PostgreSQL 18.4, MySQL 8.0.44 and MariaDB 11.4.14. A separate populated chain covered PostgreSQL 17.12, MySQL 8.4.10 and MariaDB 11.8.9. PostgreSQL 18.1 also completed the populated round trip with SQLite. All server connections used verified TLS. Each of the six containerized server versions also passed six existing ignored storage tests and one inventory CLI contract. To reproduce those tests with the established disposable server environment variables, run the following for each engine name.

```sh
engine=mariadb  # postgres, mysql, or mariadb
cargo test --locked --bin ase "${engine}_" -- --ignored --test-threads=1
cargo test --locked --test cli "${engine}_inventory_database_contract" -- --ignored --test-threads=1
```

## API audit and risk history

SQLite migration 0014 and server migration 0010 add the API audit journal. The populated transfer fixture includes a completed denial and an intent with no recorded outcome. The portable manifest covers both. The following fixture exercises actual authenticated and denied HTTP requests, secret redaction, audit cursors and target-scoped policy history. Supply an empty disposable database for each server profile.

```sh
python3 rust/qualification/api_audit.py target/debug/ase pg.toml mysql.toml mariadb.toml
```

To check a live worker applying an approved deployment policy, point `ASE_RISK_TEST_PROFILE` at a separate empty disposable server profile. The fixture uses a deterministic advisory provider, runs scheduled evaluations, checks the notification outbox and reads two historical policy versions:

```sh
ASE_RISK_TEST_PROFILE=pg.toml cargo test --locked --bin ase live_approved_deployment_policy -- --ignored
```
