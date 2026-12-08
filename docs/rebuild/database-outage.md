# Database interruption during active notification delivery

A controlled HTTPS receiver recorded a request body and idempotency key
and held its response while the fixture killed the database container.
The receiver then returned HTTP 200 while the database remained down.
The sender exited unsuccessfully because it could not commit the
acknowledgement. After server restart, the persisted row still held its
original lease and attempt count. An immediate delivery attempt sent
nothing. After the actual 120-second lease expired, the sender reclaimed
the row, sent the identical key and body, and committed `delivered`.
Its attempt count was two. A further invocation sent nothing.

The receiver therefore saw two requests. Destinations that need one
downstream action must honor the stable key. This qualification uses a
synthetic receiver on loopback in an isolated Docker network. Hosted
destination acceptance has separate [receipt requirements](notifications.md).

The December 8, 2026 Linux test passed on PostgreSQL 17.12, 18.1
and 18.4, MySQL 8.0.44 and 8.4.10, and MariaDB 11.4.14 and 11.8.9. Reassigning the target to `operations`
twice on each database succeeded and returned the same stored owner.
SQLite sender-process interruption and recovery are covered by the
[local transport fixture](notifications.md#reproduce-local-four-destination-delivery).

Run from Linux with Docker, Python 3, OpenSSL, a compatible built A.S.E.
binary and the database and client images available locally. The
fixture creates its own server, credentials, TLS identity, private
network and disposable database. The database receives no host port.
Each invocation needs about three minutes.

```sh
cargo build --locked
python3 rust/qualification/database_outage.py postgresql --binary target/debug/ase
python3 rust/qualification/database_outage.py mysql --binary target/debug/ase
python3 rust/qualification/database_outage.py mariadb --binary target/debug/ase
```

Use `--image` for another version of the same database family. MySQL and
MariaDB require their standard database initialization environment and
command-line client. The sender runs in
`mcr.microsoft.com/playwright/python:v1.51.0-noble`.
