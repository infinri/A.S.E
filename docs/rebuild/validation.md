# Validation evidence for the first Rust checkpoint

## Legacy baseline

PHP 8.4.27 on Debian 13 installed the existing Composer lockfile (36 packages).
PHPUnit 13.1.0 passed 131 tests and 320 assertions. PHPStan 2.1.46 passed at a
512 MiB memory ceiling. The live Composer advisory audit was skipped after
automatic approval review rejected the external Packagist query. The historical
[baseline GitHub Actions run](https://github.com/infinri/A.S.E/actions/runs/27564732310)
passed its audit gate at the time.

The PHP Composer SBOM builder processed the checked-in 96,368-byte lockfile
with nine runtime packages. With one pinned CPU, three runs of 1,000 calls
after 30 warm-ups each measured median 0.251–0.255 ms, p95 0.338–0.395 ms
and peak process RSS 17,424–17,676 KiB. This in-process test included file
reading, parsing and BOM assembly. The measurements excluded process startup,
JSON serialization, I/O to Dependency-Track and its server/database resources.

## Rust checks

- Rust 1.100.1, Debian 13 x86-64. Release build, formatting and Clippy with warnings denied passed.
- 23 offline tests passed, including CLI import/export, rejects and eight concurrent processes initializing the same fresh SQLite database. Cold-open stress reproduced a schema race before the lock was added.
- The live Syft 1.57.2 npm-lockfile test passed. A local CLI discovery of the checked-in Composer manifest/lockfile detected all nine runtime packages and one lockfile evidence component. Syft omits the 27 Composer development packages from this fixture. [Syft Composer cataloger](https://github.com/anchore/syft/blob/v1.57.2/syft/pkg/cataloger/php/parse_composer_lock.go)
- Two opt-in live OSV tests passed when rerun serially after one connection timeout in a combined run. Advisory-specific affected/fixed contrasts covered npm lodash 4.17.20 / 4.17.21, PyPI Flask 0.12.2 / 3.1.0, Maven Log4j 2.14.1 / 2.17.1, and Cargo regex 1.5.4 / 1.5.6. The end-to-end test verified persisted report provenance across an inventory change. The test checks the selected advisory rather than the absence of every vulnerability in the patched version.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked live_osv -- --ignored --test-threads=1
ASE_TEST_SYFT_EXE=/absolute/path/to/syft ASE_TEST_SYFT_SHA256="$ASE_SYFT_SHA256" \
  cargo test --locked discovers_a_local_lockfile_with_real_syft -- --ignored
```

## Standalone Rust resource sample

Reproduce on Linux with Python 3.11+ and select a CPU allowed by the host.
The process-per-operation sample includes CLI startup, JSON parsing, validation
and SQLite I/O. It excludes Syft, OSV and all background services.

```sh
cargo build --release --locked
taskset -c 0 python3 rust/bench/inventory.py target/release/ase
```

| Measure | Observed |
| --- | --- |
| Binary, optimized and stripped | 13,838,144 bytes |
| Input, 1,000 synthetic CycloneDX components | 128,748 bytes |
| Initialization, one run | 5.195 ms, 13,568 KiB max RSS |
| First import, ten runs | 6.819 ms median, 14,432 KiB max RSS |
| Identical reimport, ten runs | 6.595 ms median, 14,448 KiB max RSS |
| SQLite file, ten target snapshots | 1,327,104 bytes |

Artifact SHA-256 was
`9e29b1a0bc8c92a88908dcac210fd551ffdcde5d6ea1fffb4e7d289e906287ae`.
The host is Debian 13 with one CPU allowed by affinity and unrestricted host
memory. This is a local smoke benchmark. The PHP and Rust measurements cover
different workloads. The comparable full deployment baseline, Ubuntu 24.04
1 vCPU / 2 GB run, multi-backend suites and enterprise workloads remain open.

## Inventory provenance checkpoint

- Formatting, Clippy and 30 offline Rust tests passed on Linux. An on-disk database created with the first two migrations upgraded with snapshot IDs, original bytes, report bytes and timestamps preserved.
- The Syft discovery smoke test passed. A Syft 1.57.2 SPDX 2.3 export of A.S.E.'s Composer lockfile round-tripped byte for byte and yielded nine versioned Composer package identities.
- The opt-in live OSV suite passed one affected/fixed advisory pair for each of Cargo, Composer, Go, Maven, npm, NuGet, PyPI and RubyGems. A separate CLI test queried a described SPDX package, retained the scanned context after reclassification, and checked the corresponding fixed CycloneDX inventory. The connection timeout was raised from 5 to 10 seconds after two live connection timeouts. The 30-second request limit and five-minute scan limit remain in place.
- The legacy PHPUnit suite passed 131 tests and 320 assertions with Symfony YAML 8.1.13. Composer strict validation, the locked install, runtime platform checks and PHPStan also passed. The hosted Composer audit gate checks this dependency update against current advisories. [Symfony YAML advisory](https://github.com/symfony/symfony/security/advisories/GHSA-hwfg-qwvh-2wfx)

## Local containers and persisted advisory evaluation

- Baseline verified on `master` at `b72339f`, with PR #4 commit `b18d07d`
  reachable and the checkout identical to remote master.
- Linux with Rust 1.100.1 passed formatting, Clippy with warnings denied,
  45 offline tests, seven opt-in tests and the locked release build.
- SHA-verified Syft 1.57.2 produced the expected Debian 12-qualified package
  coordinate from a local OCI archive and an equivalent unpacked root
  filesystem. Local archive staging tests enforce source type, SHA, size and
  deadline.
- The live OSV tests matched public affected/fixed pairs across eight
  application ecosystems and fetched a public advisory's CVE alias and CVSS.
  Live KEV and EPSS lookups succeeded. CISA returned HTTP 403 on its primary
  feed from this environment and its official mirror supplied the catalog.
- The end-to-end CLI test used one saved npm scan for two live evaluations.
  It retained occurrence identity and advanced the evaluation ID. Local SQLite
  tests cover stale evaluation rejection, another target's evidence, a late
  superseded scan, withdrawal, reopening and persistence across reopen.
- Qualification of the optional Grype provider used a pinned Syft-generated
  CycloneDX SBOM and a preseeded Grype database in a disconnected Linux network
  namespace. The provider implementation and its compatibility boundaries are
  tracked separately.

Recreate the local inventory fixtures with Python 3.

```sh
ase_fixture_dir="$(mktemp -d)/fixture"
python3 rust/tests/fixtures/local_oci.py "$ase_fixture_dir"
export ASE_TEST_OCI_ARCHIVE="$ase_fixture_dir/fixture.oci.tar"
export ASE_TEST_ROOTFS="$ase_fixture_dir/rootfs"
export ASE_TEST_SYFT_EXE=/absolute/path/to/syft
export ASE_TEST_SYFT_SHA256="$ASE_SYFT_SHA256"
cargo test --locked -- --include-ignored --test-threads=1 --skip grype
```

The opt-in tests contact public advisory services with public test data. Verify
the provider release checksum before setting the executable digest. The
test image contains package metadata only.

## Offline distro advisory provider

- Linux release build, formatting, Clippy, and 48 offline tests passed.
- Grype 0.122.0 was verified against its published release checksum. Its
  preseeded schema 6.1.10 database built at 2026-12-03T06:27:31Z was
  imported from the official archive
  `vulnerability-db_v6.1.10_2026-12-03T00:28:24Z_1796279251.tar.zst`
  with SHA-256
  `3030378cd7719f1e50ff2117e9a339e033f9c0a656785843df45ab3d99c65811`. The archive occupied 204 MiB and the
  expanded database occupied 3.46 GiB. A disconnected provider-only spike
  took 1.57–1.65 seconds on the Debian fixtures with roughly 86 MiB maximum
  child RSS. A.S.E. staging overhead and database provisioning are outside
  that spike measurement.
- The CLI reproduced the Debian CVE-2024-2511 affected/fixed distinction
  with OpenSSL 3.0.11-1~deb12u2 and 3.0.14-1~deb12u1. It stored the exact
  snapshot and selected provider, and a subsequent corrupted-cache attempt
  left the previous report available. Another test verified a valid empty
  inventory report. These tests ran inside a disconnected Linux network
  namespace. [Debian fixed-version evidence](https://security-tracker.debian.org/tracker/CVE-2024-2511)

Generate the second OCI fixture and export the verified local provider paths
and digests before the opt-in run.

```sh
python3 rust/tests/fixtures/local_oci.py "$ase_fixture_dir-fixed" \
  --openssl-version '3.0.14-1~deb12u1'
export ASE_TEST_GRYPE_FIXED_OCI_ARCHIVE="$ase_fixture_dir-fixed/fixture.oci.tar"
export ASE_TEST_GRYPE_EXE=/absolute/path/to/grype
export ASE_TEST_GRYPE_SHA256="$ASE_GRYPE_SHA256"
export ASE_TEST_GRYPE_CACHE=/absolute/path/to/preseeded/cache
cargo build --locked --tests
unshare -Urn cargo test --locked --test cli grype_matches_affected -- --ignored
```

Use the fixture and Syft exports in the previous section. The preseeded
database must still meet Grype's age check for a live replay.

### Registered local sources and coverage

The shared inventory CLI contract exercises path registration with spaces,
stored-source discovery and the explicit-path workflow, local provider consent
and SHA-256 rejection, opaque target IDs, changed symlink targets, and exact
inventory export. An inert Syft executable fixture makes the contract
independent of downloads. The CLI coverage regression checks that an
unsupported package is listed as skipped and the OSV provider is never
contacted for eligibility inspection.

The contract passed on Linux with SQLite and verified TLS connections to
PostgreSQL 17.12, MySQL 8.4.10, MariaDB 11.4.14 LTS, and MariaDB 11.8.9. Set
the fixture URL and CA variables described in the server
[database profiles](mysql-inventory.md) and
[PostgreSQL profile](postgresql-inventory.md) before running opt-in tests.

```sh
cargo test --locked --test cli sqlite_inventory_database_contract
cargo test --locked --test cli reports_missing_coverage_and_requires_explicit_network_consent
cargo test --locked --test cli postgres_inventory_database_contract -- --ignored
cargo test --locked --test cli mysql_inventory_database_contract -- --ignored
cargo test --locked --test cli mariadb_inventory_database_contract -- --ignored
```

Run the MariaDB contract once per supported series. The server contracts
qualify registration and persistence.

A separate Linux amd64 CLI smoke test used the verified Syft 1.57.2 release
and SQLite. Register both the generated Debian root filesystem and its OCI
archive using the commands under [containers and root filesystems](quick-start.md#containers-and-root-filesystems).
Run `discover --target ID --trusted-source` with no explicit path and inspect
the saved inventory and `coverage` for each target. Both discovered
`pkg:deb/debian/ca-certificates@20230311?arch=all&distro=debian-12` with Syft
provenance and unknown deployment context. The coverage output listed Debian
packages as ineligible for OSV. Hosted cross-platform provider execution
has a separate acceptance check.

### Local provider management

```sh
cargo test --locked --test cli provider_configuration_checks_pins_without_running_or_opening_storage
cargo test --locked --test cli local_provider_requires_trust_before_opening_database
cargo test --locked discovery::tests
```

The provider configuration test uses inert bytes and a synthetic schema 6
cache layout. It verifies the executable pin, tampered bytes, a missing
cache file, and rejection of a single-sided CLI override. It verifies that
these checks and a rejected trust request leave the database absent. The
opt-in Grype regression above also runs configured Syft and Grype against
the covered Debian fixtures. Filesystem verification and cache data
integrity remain independently exercised.

Linux verification passed the default 74 tests, formatting, strict Clippy
and the locked release build with Rust 1.100.1. The opt-in Debian regression passed in a
disconnected network namespace using the published-checksum-verified Linux
archives for Syft 1.57.2 and Grype 0.122.0 and the schema 6.1.10 cache noted
above. It checked configured discovery and scanning, distinguished the
affected and fixed fixture, and retained the saved report after a corrupt
cache attempt.

## Leased scheduling

Linux formatting, Clippy, 53 offline tests and the locked release build
passed. Scheduler acceptance tests use separate SQLite connections,
simulated lease expiry, pause and reschedule, repeated failures and
database reopen. The lifecycle test verifies that a paused worker cannot
commit after losing its lease. The command-line test runs a complete
scheduled evaluation for an inert empty report, then changes the selected
inventory context to exercise retry and pause. The complete Linux suite
passed all 62 tests with the nine opt-in cases enabled. The live npm CLI
case exercised manual and scheduled reevaluations against the same saved
scan.

### Database inventory contract

The [PostgreSQL inventory profile](postgresql-inventory.md) describes the
fixture configuration and shared SQLite and PostgreSQL CLI contract. The
merge baseline passed the [Ubuntu, macOS and Windows Rust matrix](https://github.com/infinri/A.S.E/actions/runs/47407806989/attempts/2).
This does not qualify server-backed scheduling or notification behavior.

### Standalone import smoke on the combined branch

With CPU affinity set to one Debian host CPU, the stripped CLI binary was
14,857,272 bytes. Ten runs importing 1,000 synthetic CycloneDX components
had a 6.934 ms median and 15,176 KiB peak process RSS. Ten identical
reimports had a 7.077 ms median and the same peak. The benchmark uses the
process-per-operation recipe above. It excludes the operating-system
provider processes and their database and is separate from the constrained
Ubuntu deployment acceptance test.

## Consolidated master and scheduled rematching

PR #9 merged at `9277740`. Its Rust sources, migrations, tests and Cargo
files match `9e57c80` byte for byte. The hosted
[integration PR matrix](https://github.com/infinri/A.S.E/actions/runs/47319143001)
and [master push matrix](https://github.com/infinri/A.S.E/actions/runs/47319291455)
passed on Ubuntu, macOS and Windows.

The rematch checkpoint passed 58 offline Linux tests. A scripted provider
reported a new advisory on a second query over the same saved SBOM.
SQLite tests cover upload admission, migration compatibility, missed lease,
selection changes, concurrent reports and exact partial coverage. The public
OSV CLI smoke passed on retry after a connection timeout. It verifies a
scheduled rematch writes a fresh scan and evaluates that same scan.

```sh
cargo test --locked schedule::
cargo test --locked store::lifecycle::
cargo test --locked --test cli reevaluates_a_saved_match -- --ignored --test-threads=1
```

### Integrated master and notification routing

The combined [Rust master run for `368c9a7`](https://github.com/infinri/A.S.E/actions/runs/47323315195)
completed successfully on Ubuntu 24.04, macOS and Windows. That baseline
includes migrations 0005 through 0007, scheduled evaluation and rematching,
the notification outbox, and corresponding tests and documentation.

On Linux with Rust 1.100.1, the local default suite passed 69 tests with nine
opt-in tests skipped. Reproduce the routing and outbox checks with the
following commands.

```sh
cargo test --locked scheduled_evaluations_route_and_escalate_after_exception_expiry
cargo test --locked store::notifications::tests
cargo test --locked notify::tests
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

The routing test uses leased SQLite evaluations with synthetic priority
signals. It verifies exact owner routing, repeated evaluation deduplication,
an intervening unknown assessment, priority escalation, atomic rollback when
a destination cannot be queued, and queue persistence after reopening the
database. The migration test preserves an existing retry's due time and
idempotency key across an upgrade from migration 0007. No hosted notifications are sent in these tests.

### Combined routing and SMTP dispatch

The combined default suite on Debian 13 with Rust 1.100.1 passed 72 tests
(63 unit and 9 CLI), with nine opt-in tests skipped. Formatting and Clippy
with warnings denied passed. The SMTP receiver fixture covers 250 acceptance,
451 retry, 550 terminal failure, urgent priority in the subject and body,
and a stable Message-ID. The STARTTLS fixture verifies that the transport
does not send authentication or message commands to a relay that omits
STARTTLS. The CLI keeps missing-credential email routes pending without
consuming an attempt. Hosted channel and SMTP inbox delivery remain open.

```sh
cargo test --locked notify::email::tests
cargo test --locked --test cli notification
```

### Exception and routing overlap

The regression runs leased evaluations with an inert priority fixture. It
races two independent SQLite connections to grant an exception, verifies
target-scoped revocation, suppresses P0 while active, advances a synthetic
test exception to its expiry boundary, and verifies that routing resumes
without losing the existing outbox row. The same test verifies that an
additional grant and revocation persist across reopening the database.

```sh
cargo test --locked scheduled_evaluations_route_and_escalate_after_exception_expiry
cargo test --locked --test cli exception_cli_records_auditable_grants_and_revocations
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

The CLI test verifies the command contract and persisted audit attribution.
The [PR #12 Rust matrix](https://github.com/infinri/A.S.E/actions/runs/47325552090)
passed on Ubuntu 24.04, macOS and Windows at `df3458d`, the baseline for
this exception change.

### MySQL and MariaDB inventory contract

The [MySQL/MariaDB inventory guide](mysql-inventory.md) lists the opt-in test
commands for the same contract used by SQLite and PostgreSQL. The default
offline suite additionally checks both configuration labels, unsupported
operations and rejection of connection URLs that try to override TLS. TLS
fixture runs passed on MySQL 8.4.10 and MariaDB 11.8.9, including forced write
rollback, retry, exact export and hostname mismatch rejection.

### Verified OSV resolution and reopening

Use the commands in [remediation.md](remediation.md) to reproduce the
verification. The offline SQLite fixture covers stale-scan fencing,
duplicate rejection, target scope, persisted evidence, declared regression
and exactly one new routed notification on deployed reopening. The opt-in
live test uses the public npm lodash 4.17.20 and 4.17.21 fixtures and sends
no notifications.

On Linux with Rust 1.100.1, formatting, strict Clippy, 75 default tests
and the opt-in live rollback scenario passed.

### Shared advisory and exception contract

Run the SQLite and opt-in PostgreSQL advisory contracts listed in
[postgresql-inventory.md](postgresql-inventory.md). These tests use inert
provider evidence and a disposable database. They cover competing scan
publications, concurrent evaluations, stale evaluation fencing, exact
selector absence, active exception visibility and target-scoped revocation.

Rust 1.100.1 on Linux passed strict Clippy and 79 default tests.
The advisory and inventory contracts also passed against PostgreSQL 17.12
using a local TLS certificate chain and SCRAM authentication.

The inventory and advisory contracts also passed with the PostgreSQL
fixture's database default set to repeatable read. The writer pins read
committed before taking the target lock. A separate CLI smoke persisted
a public OSV scan and evaluation and verified exception grant and revocation.

### MariaDB 11.4 LTS inventory compatibility

MariaDB 11.4.14 passed the shared inventory contract with verified TLS.
A forced database constraint failure rolled back all three inventory
writes, a retry reproduced the exact raw SBOM, and hostname mismatch
was rejected. Logical dump and restore matched both the source CLI
inventory JSON and raw SBOM. See the
[qualification procedure](mysql-inventory.md#mariadb-114-lts-qualification).

### PR #19 Windows runner investigation

The [first failed Windows PR job](https://github.com/infinri/A.S.E/actions/runs/47515987258/job/145661528364)
completed formatting and strict Clippy. During compilation for
`cargo test --locked`, Windows reported OS error 433 while multiple
dependencies tried to write outputs under `D:\a\A.S.E\A.S.E\target`.
The failed job never reached a test assertion or the release build step.
The [concurrent Windows push job](https://github.com/infinri/A.S.E/actions/runs/47515967695/job/145661466259)
passed the tests and release build for the same head
`3257ced5359334c01bdf58d539b1492774a4133f`. Its execution was a separate
push run rather than a retry of the failed PR job. The compiler errors identify
a runner storage failure before test execution. This incident did not require
changes to A.S.E. code or test tolerances.

For a recurrence, retain the failed job logs. Check for compiler output
and runner I/O errors before classifying the failure as a test flake.
Use the commit SHA and the failing job's steps when comparing runs.

### CI failure investigation, December 8, 2026

PR #28 merged at `4e882119`. The two earlier master PHP workflow runs
failed before creating a job. GitHub reported a service error in the run
summaries and supplied support references `81D4:32F384:6619D:7B5BD:6B17079B`
and `E602:BC1FA:5D1CF:70647:6B17076A`.
[First startup failure](https://github.com/infinri/A.S.E/actions/runs/47900531901)
and [second startup failure](https://github.com/infinri/A.S.E/actions/runs/47900595633).

Of ten failed Rust workflow runs examined through this checkpoint, eight
reported that the macOS job could not acquire a hosted runner. One Windows
job lost access to the build volume during dependency compilation (OS error
433). One run failed strict Clippy on item placement, corrected in
`b136ce1`. None of those ten showed a failed test assertion.
[macOS runner annotation](https://github.com/infinri/A.S.E/actions/runs/48085573723/job/147545015163),
[Windows build failure](https://github.com/infinri/A.S.E/actions/runs/47515987258/job/145661528364),
[Clippy failure](https://github.com/infinri/A.S.E/actions/runs/47438845609/job/145410939316).

### Debian version comparison regression

For the Debian later-version proof, keep the
`grype_proof_accepts_later_debian_revisions_only_with_a_matching_upper_bound`
regression when upgrading the comparator. For example, a Debian advisory
with boundary `1a` still covers `1a0~1`, while `1a0` sorts equal to `1a`.
The production comparison uses `deb-version` 0.1.1 after a candidate
library disagreed with dpkg on this input. Reproduce the reference result
on Debian or Ubuntu with the following commands.

```sh
dpkg --compare-versions '1a0~1' lt '1a'
dpkg --compare-versions '1a0' eq '1a'
cargo test --locked grype_proof_
```

### Combined master after PRs #28 through #30

Master `4fb983b5b2b222724155a93f54d6109393f65982` passed formatting,
strict Clippy, default tests and release builds on Ubuntu 24.04, macOS
and Windows. [Combined Rust matrix](https://github.com/infinri/A.S.E/actions/runs/48118442954).

At the earlier master `4e882119`, Ubuntu and Windows passed all steps.
The macOS check had no runner name and zero steps. GitHub annotated the
job with hosted runner acquisition failure and macOS ARM64 capacity
constraints. No compiler or test ran on that macOS attempt.
[Cancelled macOS job](https://github.com/infinri/A.S.E/actions/runs/48110343717/job/147633328036).

The next branch exercises application upgrades from the published schema
and checks Linux, server databases, providers, the API and a constrained
worker. See [operational upgrades](operational-health.md),
[scheduler contracts](scheduling.md), [public discovery](discovery-sources.md)
and [onboarding and resource evidence](monitoring.md).

### Acceptance checkpoint following PR 31

The combined master commit is 2b5455b4bd0b7afb3c2867c1a556003394c11628.
The earlier 203b65b6 run passed Ubuntu and Windows. GitHub reported
hosted macOS ARM64 runner acquisition failure after multiple attempts.
No macOS Rust step failed on that attempt.
[Earlier runner annotation](https://github.com/infinri/A.S.E/actions/runs/48118395589/job/147661966587).

| Profile | Evidence |
| --- | --- |
| SQLite | Fresh interactive Linux setup, populated transfer with abrupt interruption, retry, concurrent source update, drift detection and browser operations |
| PostgreSQL 17.12, 18.1, 18.4 | Populated transfer contracts with verified TLS, including the full directed engine matrix on 18.4 |
| MySQL 8.0.44 and 8.4.10 | Populated transfer and existing live contracts with verified TLS |
| MariaDB 11.4.14 LTS and 11.8.9 | Populated transfer and existing live contracts with verified TLS |
| Linux amd64 | Packaged executable installed from scratch, offline provider installation, online pinned installation and catalog initialization |
| Other native hosts | The CI matrix qualifies the packaged executable and both providers on its actual runners. Cross-compilation alone supplies no installation evidence. |

The browser trial used a private SQLite copy containing the existing
Debian affected/fixed/rollback fixture, an inert notification destination
and a random in-memory session token. The operator viewed OpenSSL,
CVE-2024-2511, its remediation and exception history, and correlation
coverage. Requeuing produced one pending delivery. The browser fit a
390-pixel viewport and cleared the workspace on disconnect. No delivery
worker was started.

Use the [transfer fixture](database-transfer.md), [TLS source fixture](discovery-sources.md),
[native qualification](local-providers.md), and [constrained comparative trial](monitoring.md)
for reproduction.

The browser also registered a new owned technology, selected it, scheduled
hourly offline assessment and paused it. A dedicated transient Linux
systemd user unit recovered from a forced worker termination with one
restart and returned to active state. The unit was stopped after the
trial. The packaged unit and the previous-binary restore contract are
documented in the monitoring and provider guides.

PR 32 initially surfaced a Windows-specific strict-Clippy failure in the
interactive setup directory builder. Unix used the mutable binding to set
0700 permissions. Windows compiled the binding without that operation.
The corrected implementation creates the directory in each platform branch.

The browser also granted and revoked a time-limited exception on an
observed occurrence, retaining its operator label, reason and history.

Cargo Audit 0.23.0 against RustSec advisory database commit
35cac1c5054654c38bccc4e77818412dd03f1f3d reported three serde_json
advisories on 1.0.154. Updating the lockfile to 1.0.157 cleared all three.
SQLx 0.9.1 with libsqlite3-sys 0.40.0 updates bundled SQLite and
removes the RSA dependency from this TLS configuration. The combined
lockfile reports zero known vulnerabilities and one informational chrono
maintenance notice (RUSTSEC-2026-0543). Historical migration-ledger rows,
checksums and populated upgrade and transfer contracts passed with the new
driver on SQLite, PostgreSQL 17.12/18.1/18.4, MySQL 8.0.44/8.4.10 and
MariaDB 11.4.14/11.8.9. Invalid certificate authorities were rejected. This local
audit used an offline advisory database and disabled the separate
crates.io yanked-package check. Reproduce with
`cargo audit --db PATH_TO_ADVISORY_DB --no-fetch --no-yanked` at the
recorded commit.

Bulk registration passed atomic rollback, alias normalization, repeat
import and concurrent import on the supported database families. See
the [bulk contract](discovery-sources.md), [server backup drill](server-backup.md),
[PostgreSQL performance trial](server-benchmark.md), and [verification of
all 11 pinned upstream archives](provider-provenance.md).

On merged master 2b5455b4, the retried macOS job and the Ubuntu and
Windows jobs all passed formatting, strict Clippy, tests and the release
build. GitHub attributed the first macOS cancellation to hosted runner
acquisition. [Combined master matrix](https://github.com/infinri/A.S.E/actions/runs/48126834725/attempts/2).

Windows passed the populated transfer and recovery contract before the
new native installation test exposed a Grype catalog bootstrap failure.
The Windows provider subprocess now receives its OS system directory and
private per-run application data directories. Its search path stays empty,
and the operator's profile, credentials and proxy variables stay outside
the child environment.

The Windows rerun completed provider installation, catalog initialization,
provider verification and target registration. Its first scheduled
assessment then failed. The pinned Grype SQLite adapter interpolates its
database path into a file URI. A Windows verbatim drive path contains a
question mark, which the driver interprets as the query delimiter. A.S.E.
now gives Grype the equivalent ordinary drive path after validating the
canonical cache. The qualification checks both path forms against the
same catalog and includes the worker receipt on failure.
[Grype SQLite adapter](https://github.com/anchore/grype/blob/v0.122.0/grype/db/internal/gormadapter/open.go#L154)

### Merged master after PR 32

Both workflows completed successfully on `f4af2651f5f578f1ee07c80fc92c8e7294e07bad`. Rust formatting, strict Clippy, locked tests, release build, packaged installation and scheduled monitoring passed on Ubuntu amd64, Ubuntu ARM64, macOS ARM64, macOS Intel and Windows amd64. [Combined Rust matrix](https://github.com/infinri/A.S.E/actions/runs/48145421881) and [general CI](https://github.com/infinri/A.S.E/actions/runs/48145422125).
