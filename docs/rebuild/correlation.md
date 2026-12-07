# Correlate stored OSV and Grype findings

Run `ase correlate --target 1` after saving OSV and Grype scans for the same
inventory observation. The command uses the configured database, reads the
saved reports and requires no network access. An OSV evaluation of that
specific scan makes its explicit published aliases available to correlation.

A correlation requires the same complete versioned package URL and either a
shared CVE or GHSA or an explicit OSV alias that matches Grype's CVE or GHSA.
The package comparison retains qualifiers and subpaths. Withdrawn OSV advisory
metadata supplies no aliases. Records with an inconsistent Grype artifact
version, an unavailable package URL or missing OSV selector evidence remain
unmatched.

A result with `status: compared` includes both providers' original findings,
coverage, scan IDs and the OSV evaluation ID if alias evidence was available.
Each correlation contains zero-based indexes into the corresponding
`findings.osv` and `findings.grype` arrays. Unmatched indexes retain findings
only one provider reported, along with findings for which an exact link could
not be established. OSV skips distro package selectors today, so Grype's
distribution advisory evidence generally has no OSV counterpart.

A result with `status: insufficient_current_reports` identifies the saved
scans and whether each describes the current inventory observation. The
`comparison` field is null. Identical bytes captured with different provenance
require separate scans. Missing matches and coverage gaps remain unknown for
risk and remediation purposes. Correlation leaves saved provider findings,
occurrences, exceptions and remediation history intact.

## Validation

The shared database contract checks explicit aliases and direct ID matching,
rejects unsupported selectors, keeps partial coverage and original reports,
and detects stale observations and aliases from a previous scan. Run the
opt-in checks with dedicated verified-TLS databases configured as described
in the [PostgreSQL](postgresql-inventory.md) and
[MySQL and MariaDB](mysql-inventory.md) guides.

```sh
cargo test --locked sqlite_provider_correlation_contract
cargo test --locked postgres_provider_correlation_contract -- --ignored --test-threads=1
cargo test --locked mysql_provider_correlation_contract -- --ignored --test-threads=1
cargo test --locked mariadb_provider_correlation_contract -- --ignored --test-threads=1
```

The contract passed on SQLite and on fresh verified-TLS fixtures for
PostgreSQL 17.12, MySQL 8.4.10, MariaDB 11.4.14 LTS and MariaDB 11.8.9.
The server fixtures used local loopback endpoints and inert persisted provider
reports. The Linux Rust 1.100.1 default suite passed 67 unit tests and 15 CLI
tests. Format and Clippy checks passed.
