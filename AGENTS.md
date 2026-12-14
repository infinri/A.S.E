# A.S.E. engineering standards

- Apply SOLID, DRY, KISS, and YAGNI in idiomatic Rust. Give each business rule one authoritative implementation, keep responsibilities cohesive, and minimize coupling between modules.
- Search for existing functionality and callers before adding a helper or dependency. Prefer composition, concrete types, and ordinary functions. Justify significant abstractions with an existing requirement, explicit ownership, and a clear benefit. Remove superseded implementations after migrating their callers.
- Keep public CLI, API, configuration, and operational contracts compatible. Preserve support for SQLite, PostgreSQL, MySQL, MariaDB, and the project's supported operating systems and CPU architectures. Preserve released migrations and their checksums.
- Preserve authentication, authorization, isolation, audit, and least-privilege boundaries. Keep backend-specific SQL, locking, isolation, and collation behavior where the engines differ.
- Verify production changes with formatting, compilation, Clippy, and relevant existing regression tests. For changes affecting persistence or release behavior, run the applicable database or native qualification checks on the changed revision. Record checks that could not run.
