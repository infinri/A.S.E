# Verified remediation

## OSV advisory evidence

A.S.E. can resolve an occurrence when a later selected deployed inventory
contains an explicit fixed version published in the same OSV advisory and
a complete scan confirms that the advisory and its published aliases do
not match the fixed package. A.S.E. records the affected evaluation, fixed
scan, package URLs and advisory revision. A declared inventory, removal,
partial scan, withdrawn advisory or a version without an explicit fixed
event leaves the occurrence unresolved.

Import the affected deployed SBOM, run an authorized OSV scan, and evaluate
it to obtain the occurrence ID. After rollout, capture another SBOM from
the deployed artifact or environment. The deployment context is an
operator assertion about that independent capture.

```sh
ase import updated-deployment.cdx.json --target 1 --context deployed
ase scan --target 1 --allow-provider-upload
ase remediate --target 1 --occurrence 42 --allow-advisory-lookup
ase lifecycle --target 1
ase remediation-history --target 1 --occurrence 42
```

The latest remediation status is shown independently of historical match
evidence. A later positive OSV evaluation of the same advisory and package
on a deployed observation reopens the episode, including when the affected
version comes from a rollback to an earlier inventory. Reopening and
automatic notification routing commit together. Urgent occurrences may
notify again while their existing exceptions and delivery history retain
their ordinary behavior.

This path verifies exact OSV `fixed` events from SEMVER and ECOSYSTEM
ranges using the published package URL. Later OSV versions without an exact
event and records without a usable affected package URL remain unverified.
Use the same deployment scope in the affected and updated captures.
[OSV schema](https://ossf.github.io/osv-schema/)

```sh
cargo test --locked remediation
cargo test --locked --test cli live_osv_verifies_deployed_fix_and_reopens_after_rollback -- --ignored --test-threads=1
```

### Check a selected OSV fix against Grype

Run Grype on the same selected deployed observation as the fixed OSV scan.
The optional cross-check requires current saved reports and an explicit
CVE or GHSA ID from the OSV record or its aliases. A Grype match for the
package blocks resolution. Ignored findings, a matching advisory with
an incomplete selector, and a stale catalog make the check inconclusive.

```sh
ase --config ase.toml scan --target 1 --provider grype --trusted-provider-data
ase --config ase.toml remediate --target 1 --occurrence 42 \
  --allow-advisory-lookup --require-grype-check
```

OSV's published fix and complete queried selectors remain the positive
remediation proof. A successful cross-check reports
`no_relevant_positive_match` with coverage recorded as `unknown`. The
remediation transaction records `grype_check_scan_id` in history and rejects a decision
when that report was superseded. After a rollback, scan the deployed inventory
with Grype and run `evaluate --provider grype`. A guarded OSV episode reopens
when a newer Grype scan reports an exact direct npm match from the GitHub
JavaScript namespace for the original versioned package URL and the same
CVE/GHSA or an alias recorded in its affected OSV evaluation. The history
links the Grype evaluation to that episode. Verifying another guarded fix
after a reopening requires fresh OSV and Grype scans. Reopening for other
ecosystems and automatic scheduling of Grype scans remain open.

Use the [pinned provider fixture setup](validation.md#offline-distro-advisory-provider)
for the live check on a public npm package. The provider-specific evidence
and transactional parity contracts are reproducible with the following
commands.

```sh
cargo test --locked remediation
cargo test --locked --test cli live_osv_remediation_records_current_grype_cross_check -- --ignored
```

This live fixture used the published OSV advisory for lodash and a
verified Grype 0.122.0 cache. It passed stale-report rejection, verified
resolution on the patched deployment, and audit history after an OSV
evaluation reopened the rollback. The shared persistence contract passed
on SQLite, verified-TLS PostgreSQL 17.12, MySQL 8.4.10, MariaDB 11.4.14
LTS, and MariaDB 11.8.9. It rejects cross-check IDs from another provider,
a prior deployed observation, or a superseded report, and retains the
accepted scan ID through reopening.

## PostgreSQL evidence

PostgreSQL migration 0006 persists the same verified OSV evidence. The
resolution write takes the target lock before verifying that the selected
scan and affected evaluation are still current. Reopening is part of
the evaluation transaction and clears the notification watermark for
the regressed occurrence while preserving previous deliveries.

Run the opt-in contract against a dedicated verified-TLS PostgreSQL fixture
with `ASE_TEST_POSTGRES_URL` and `ASE_TEST_POSTGRES_CA_FILE` as documented
in [the PostgreSQL setup](postgresql-inventory.md).

```sh
cargo test --locked postgres_remediation_fences_stale_scans_and_reopens_on_deployed_matches -- --ignored
```


## Grype with Debian Security Tracker evidence

Run `evaluate --provider grype` on a saved Grype report to track exact
Debian advisory matches. The evaluation reports tracked, untracked, and
ignored counts. A.S.E. uses direct CVE matches sourced from the Debian
Security Tracker with an exact versioned Debian package URL, distribution
release, and architecture that agree with the captured inventory. Other
Grype findings remain available through `findings --provider grype`.

Import the deployed CycloneDX SBOM from the affected deployment and scan
and evaluate it to obtain the occurrence ID. Repeat the deployed capture
and scan after rollout with the same Grype executable version and a
validated, current database build shared by both scans.

```sh
ase --config ase.toml import affected.cdx.json --target 1 --context deployed
ase --config ase.toml scan --target 1 --provider grype --trusted-provider-data
ase --config ase.toml evaluate --target 1 --provider grype
ase --config ase.toml lifecycle --target 1

ase --config ase.toml import updated.cdx.json --target 1 --context deployed
ase --config ase.toml scan --target 1 --provider grype --trusted-provider-data
ase --config ase.toml remediate --target 1 --occurrence 42 --provider grype
ase --config ase.toml remediation-history --target 1 --occurrence 42
```

Resolution requires the same qualified package in the newer deployed
inventory, a verified version for every instance of that selector, zero
ignored matches, and a fresh scan with no
remaining match for the advisory and package. Unknown provenance, missing
selectors, a stale catalog, package removal, and ambiguous identity leave
the finding open. The Grype history records the provider and catalog build
in the existing `advisory_modified` field alongside the affected evaluation,
fixed scan and fixed package URLs.

Each deployed version must match a published fix or satisfy a supported
Debian version bound. For the latter, Grype must record a single direct match
detail for the CVE with a Debian `< version` constraint and a single
published fix at that boundary. A.S.E. compares the affected and deployed
versions with the Rust `deb-version` library, including epochs, Debian
revisions and tildes. Every matching advisory record must support the
decision. Historic reports without the constraint still support exact fixes.
[Debian version ordering](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version)

A later direct Grype match for the same CVE and qualified package in a
deployed system reopens the episode in the evaluation transaction. Grype
evaluation and remediation use saved local evidence. Scheduled Grype
reevaluation, risk enrichment, broader cross-provider lifecycle decisions, and
verification for other distributions remain open.

### Run the Debian deployment contract

Use the [pinned provider fixture setup](validation.md#offline-distro-advisory-provider).
The contract imports the captured affected and fixed inventories with
deployed provenance, then verifies the original deployment rollback and
a declared rollback. It also checks that a corrupt cache preserves
the last valid scan and that stale or repeated resolution fails.

```sh
cargo test --locked grype_proof_
cargo test --locked --test cli grype_matches_affected -- --ignored --test-threads=1
```

To replay the later-version case, generate a second OCI archive with
`rust/tests/fixtures/local_oci.py` and its `--openssl-version` option.
Point `ASE_TEST_GRYPE_FIXED_OCI_ARCHIVE` at that archive and set
`ASE_TEST_GRYPE_FIXED_OPENSSL_VERSION` to the version used to generate it.
Run the same CLI contract against a fresh fixture database.

For each dedicated verified-TLS server fixture, set
`ASE_TEST_GRYPE_DB_DRIVER` to `postgresql`, `mysql`, or `mariadb` and
export the corresponding existing `ASE_TEST_*_URL` and
`ASE_TEST_*_CA_FILE` settings. Run the same test command with a disposable
database dedicated to the fixture. See the [PostgreSQL](postgresql-inventory.md)
and [MySQL and MariaDB](mysql-inventory.md) setup guides.

### Validation results

The real CLI contract passed on SQLite with networking disabled and with
dedicated verified-TLS PostgreSQL 17.12, MySQL 8.4.10, MariaDB 11.4.14 LTS,
and MariaDB 11.8.9 on Linux. It ran Syft 1.57.2 and Grype 0.122.0 from
official archives checked against their published SHA-256 manifests.

| Input | Reproduced value |
| --- | --- |
| Syft archive SHA-256 | `ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b` |
| Grype archive SHA-256 | `e697e6f7224637df87e267e4318cc027feae99a8e1b80280241d32b9ee5d4920` |
| Grype catalog build | schema v6.1.10, built 2026-12-07T06:29:24Z |
| Catalog archive SHA-256 | `78c2acbe4df16b06bb03f7803e072cd852fcbfc24024b961954e92a123455205` |
| Debian 12 OpenSSL | affected `3.0.11-1~deb12u2`, exact published fix `3.0.14-1~deb12u1` |

The test verified a resolved CVE-2024-2511 occurrence, rejected repeated
resolution and stale scans, preserved it through a declared rollback and
reopened it after a deployed rollback. The existing OSV stale-write and
reopening contracts passed on all server versions. The default Linux suite
passed 81 tests with formatting and Clippy. The fixture commands above reproduce the Linux run.
