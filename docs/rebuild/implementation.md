# A.S.E. Rust rebuild implementation ledger

This historical ledger records decisions at the time of each checkpoint. See the [engineering completion matrix](engineering-completion.md) for final qualification and the [customer guide](../getting-started.md) for current installation.

## V2 runtime architecture

The standalone Rust executable serves the CLI, authenticated API and embedded
dashboard. Inventory acquisition records source and deployment identity. Scheduled
workers lease jobs and use configured providers to persist observations, assessments
and tracked findings in SQLite, PostgreSQL, MySQL or MariaDB.

Dashboard queries and notification delivery draw from persisted records. The
outbox tracks delivery by destination and the configured disclosure policy
controls finding details. Verification episodes capture the affected deployment,
fixed version and follow-up evidence. Incomplete coverage keeps lifecycle
decisions open. A later affected observation can reopen a verified finding.
[Monitoring](monitoring.md) · [Notifications](notifications.md) · [Remediation](remediation.md)

## M0 baseline

The baseline is `210efb58d05f1451cbf885b453831ca999ac54b3` on `master`.
The checkout contains 66 tracked paths and 1,892 lines across the PHP source and
entry points. Historical tag `v1.0.0` contains 74 tracked paths. The old
documents reference `mvp-final`, which the remote did not advertise. The
published `v1.0.0` tag (`c6d241e`) is an available standalone baseline.
`c28ef7c` is the last commit with the old standalone entry point still present.
Do not edit tags.

The standalone release polled advisories and matched against a Composer
lockfile. At the baseline revision, the PHP application sent Composer and declared infrastructure
CycloneDX inventories to Dependency-Track, which owned matching and portfolio
state. A.S.E. scored resulting findings and sent urgent alerts to the owning
team. The existing [parity report](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/parity-report.md) observed eleven findings
from Dependency-Track against an 828-package Magento lockfile, with six P1
findings under that experiment's policy and no divergence within the older
scanner's shared detection window. These are historical observations from
different scan scopes. [Legacy CI on the baseline](https://github.com/infinri/A.S.E/actions/runs/27564732310)
passed dependency audit, static analysis and PHPUnit. A fresh deployment
benchmark needs PHP 8.4, Composer and Dependency-Track with its database and
advisory snapshots. Record wall time, process tree peak RSS, idle RSS, disk,
services and network bytes on equivalent inputs and a 1 vCPU / 2 GB Ubuntu
24.04 host. The historical report supplies functional evidence and no resource
measurements.

### Behavior to preserve and defects to address

| Existing behavior | Rust acceptance objective |
| --- | --- |
| Declared infrastructure and lockfile-derived inventories carry project/owner information | Preserve both inputs, the team association, provenance and the installed/declared distinction |
| KEV and EPSS/CVSS inform P0/P1 team routing | Retain documented policy defaults and test boundaries against the actual PHP scorer. Use real CVSS calculations and provide decision reasons |
| Development dependencies excluded from legacy production SBOMs | Preserve scope when the provider supplies it. Make production policy apply a scope filter |
| Timestamp cursor advances only after a clean run | Durable per-destination state and deduplication. Retries after a partial outage preserve successes, with external providers' delivery guarantees documented |
| Once an attribution is behind the cursor it is skipped | Reevaluation on intelligence and policy changes, even for an unchanged snapshot |
| Corrupt cursor falls back to zero, and cursor uses a shared temporary filename | Corruption is explicit. Transactional persistence and bounded claim leases protect overlapping runs |
| OSV mirror configuration required for meaningful Composer/npm coverage | Show explicit coverage and freshness per provider and ecosystem |
| CVSS vector fallback estimates score from a subset of metrics | Use a standards-compliant parser or record the score as unknown |
| The legacy mapper drops aliases and infers an installed impact; the original standalone engine marked proposed alerts as sent even after partial delivery | Distinguish declared and observed versions, evaluate authoritative advisory aliases, and persist observed delivery state |
| Legacy adoption can suppress historical notifications; legacy CI reuses ambiguous alert/error codes | Keep quiet adoption explicit and reserve distinct automation statuses for incomplete coverage and errors |
| Declared CPE and Package URL identities follow different provider paths | Keep separately sourced identifiers and ambiguity evidence. Restrict automatic identity mapping to verified matches |

## Candidate architecture

A single Rust crate initially, with internal modules sharing domain types across
CLI and future HTTP interfaces. Extract crates once a demonstrated boundary
requires independent builds or distribution. No dependency on any other
Infinri product. Preserve legacy code until replacements and adoption are
validated. Use internal V2/V3 milestone identifiers. Decide public semver after
reviewing already published Composer versions and old changelog claims.

| Layer | Candidate and evidence to collect |
| --- | --- |
| CLI and contracts | clap, serde, JSON and TOML. Limit features to the implemented surface. Measure release size and transitive graph at the start of M1 |
| Persistence | Evaluate SQLx for SQLite, PostgreSQL and MySQL protocol. SQLite is the first standalone profile. MariaDB receives its own migration/concurrency/recovery suite. Use explicit transaction and migration semantics, with shared business operations above the drivers. Evaluate SeaORM only if it simplifies evidenced SQL duplication |
| Discovery and inventory | Candidate Syft executable with CycloneDX or SPDX as input boundary. Evaluate packageurl and cyclonedx-bom for typed parsing and round-trip evidence. Evaluate SPDX library schema coverage against actual provider exports before adoption. Start with exact versions and preserve identifiers and evidence |
| Matching | Candidate OSV/OSV-Scanner for package matches and optional Grype/Trivy for broader OS and image applicability. Evaluate Dependency-Track interoperability as an optional adapter. Provider comparison is in [competitors.md](competitors.md) |
| Intelligence | CISA KEV and FIRST EPSS for prioritization, preserve contributors and timestamps. Evaluate an appropriate CVSS crate against official vectors. Evaluate RustSec for ecosystem-specific coverage |
| Transport and API | Evaluate reqwest/rustls and Tokio for bounded concurrent I/O, tracing for structured events, and axum for shared CLI/API application services. Establish trust-store and timeout behavior before expanding providers |
| Secrets and supply chain | Evaluate secrecy/zeroize for credentials crossing application memory, pin dependencies and CI actions and produce SBOM/provenance. Validate exact library versions and transitive licenses in the shipping profiles. Do not assume dependency support proves application coverage |

## Trust boundaries

Repository, archives, manifests, SBOMs and provider data are untrusted inputs.
Discovery reads declared or observed metadata passively. Provider subprocesses
need approved executable identity, explicit arguments, reduced environment,
bounded output and resources, and platform-verified restrictions. Credentials
belong only to the intended provider. Constrain HTTP destination, redirect and
DNS behavior and require explicit opt-in before disclosing private package names.
Scope all inventory, findings, views and operations by organization. Test
tenant isolation through each authorized entry point. Keep credentials and
advisory details out of logs where possible. Require approved and auditable
change scope for remediation, and independent deployed-inventory verification
before closing a deployed finding. Security validation uses inert fixtures,
malformed input, property checks and application-level defensive assertions.

## Acceptance and work order

| Milestone | Required evidence |
| --- | --- |
| M0 | Review current tree, historical release, prior plans, dependency reuse, competitor documents, and baseline. Measure legacy installation and resource performance on the declared reference host |
| V2-M1 | Compiled standalone CLI with typed configuration and versioned SQLite persistence. Verify registration across invocations, concurrency and errors. Record cross-platform and dependency evidence |
| V2-M2 | Reuse a passive inventory engine, preserve declared/deployed context and relationships, import/export standards and validate at least one intentionally covered and patched fixture per advertised ecosystem |
| V2-M3 | Compare advisory matching on pinned snapshots, preserve aliases/evidence, test reopening and confirm reprioritization without inventory changes |
| V2-M4 | Verify durable scheduling, destination-scoped retries, ownership and database behavior across SQLite, MariaDB, MySQL and PostgreSQL |
| V2-M5/M6 | Verify fresh install, upgrade, migration, CLI/API/dashboard workflows, security regression tests and full V2 qualification before V3 acceptance |
| V3-M1/M2 | Deliver risk, supply-chain and reachability evidence with explicit unknown status. Compare policy and detection results to documented competitor strengths |
| V3-M3/M4 | Verify opt-in remediation and approved PR creation against test repositories. Verify authorization, organization isolation, audit, SSO, exceptions and deployed resolution semantics |
| V3-M5/M6 | Verify CI, repository and restricted network operation. Run equivalent inputs through comparable tool installations with captured versions and parameters |
| V3-M7 | Verify recovery, security, performance, license, provenance and supported platforms. Prepare signed artifacts for separate publication authorization |

Repository-specific decisions, open acceptance gaps and test evidence live in
this directory. Infrastructure benchmarks and paid integration tests require
runners, credentials and comparable instances. No parity or production
acceptance follows from source documentation alone.

## Initial Rust slice

The standalone development binary registers inventory targets, imports local
CycloneDX JSON, preserves exact snapshots in SQLite, discovers packages in an
operator-trusted local directory through a SHA-256-verified Syft executable,
and runs an explicit,
read-only OSV query for eligible package URLs. It uses CycloneDX and Package
URL libraries for inventory parsing, SQLx for database access, and RustSec's
CVSS crate for vector scoring. The independent `prioritize` command applies
the legacy P0/P1 thresholds to supplied signals and discloses missing evidence.
It does not supply or fetch those signals automatically.

This slice starts V2 validation. It does not satisfy M0's full comparative
baseline, complete V2 acceptance, or unlock V3. See [the quick start](quick-start.md) for commands and known coverage limits
and [the evidence report](validation.md) for test and benchmark results.

## V2-M2 inventory checkpoint

SPDX 2.3 JSON and CycloneDX share the normalized inventory and scanning flow.
SQLite records source and operator-asserted context separately from immutable
bytes. The migration assigns legacy inventory and reports unknown context and
preserves their IDs, raw bytes and reports. New scans capture the selected
provenance before querying a provider. The findings view exposes content and
provenance equality independently.

The eight eligible OSV ecosystems have advisory-specific affected/fixed
coverage in a repeatable live test. Remaining M2 scope includes additional
discovery targets such as OCI artifacts and repository organizations, format
coverage beyond the implemented JSON import and exact export, and wider
ecosystem qualification. Advisory lifecycle, scheduled reevaluation and
notification delivery remain separate V2 work.

## V2-M2 and V2-M3 discovery and intelligence increment

Master was synchronized to `b72339f`, the merge of PR #4 containing
`b18d07d`. The Rust master push trigger is tracked in PR #5. The trigger
can be verified on the first push to master containing that workflow.

| Scope | Implemented evidence | Acceptance still open |
| --- | --- | --- |
| V2-M2 local discovery | Trusted directory and OCI archive inventory through SHA-verified Syft, preserving distro coordinates in CycloneDX. Linux npm, Debian rootfs and OCI fixtures passed | Registry, multi-platform image coverage, wider infrastructure identification and cross-platform provider smoke |
| V2-M3 provider boundary | Matching and metadata lookup use shared report types and a Rust advisory provider contract. OSV is the implemented online adapter | Independent qualification of more advisory providers and cross-provider correlation |
| V2-M3 intelligence | Explicit OSV CVE/GHSA aliases and CVSS vectors, CISA KEV catalog and FIRST EPSS with separate evidence and coverage. Direct CISA feed returned 403 in the executor. The official CISA mirror was available | Pinned snapshots and drift tests for supported providers, shared caches, aggregate coverage and alias graph qualification |
| V2-M3 lifecycle | SQLite migration 0004 stores immutable evaluations and paginated occurrence states. Selection and evaluation generations reject stale commits. A late scan for a superseded selection cannot block the current selection | Verified remediation and reopening acceptance across patch, exclusion and provider changes. Automated rematching and wider provider lifecycle acceptance remain open |
| V2-M4 operations | SQLite schedule leases and [notification outbox preview](notifications.md) with explicit queueing, per-destination retry state, and HTTPS, Slack and Teams payloads | Policy-triggered intents, hosted delivery validation, email, server database adapters and backend resilience |
| V2-M5–M6 and V3 | Standalone CLI development preview and test evidence | Guided installation, API/dashboard, cross-provider comparisons, full Ubuntu resource qualification and V3 enterprise acceptance |

Provider advisory IDs stay in persistent occurrence keys so changes to aliases
do not rewrite identity or erase history. Reports distinguish exact reported
pairs and distinct display IDs per exact PURL. Multiple CVEs remain explicit
when a single canonical display identifier is uncertain. Missing intelligence
signals remain unknown. An operator assertion about the input inventory stays
separate from package-specific installation evidence.

### Optional distro provider checkpoint

The discovery command uses the selected database profile for trusted local
directory and OCI archive inventory. The shared inventory CLI contract
checks SHA-256 pin rejection, provider provenance, content deduplication,
and exact raw export using an inert executable fixture. See the
[local provider guide](local-providers.md) for the operator commands.
Local registration classifies existing directories and explicitly tagged OCI
archives, retaining their canonical paths for `discover --target ID`. The
`coverage` command reports the registered source kind and selected inventory.
It lists saved components ineligible for OSV's exact selectors.
These commands share existing inventory storage on all database profiles.
Organization and registry discovery, broader infrastructure identification,
and scheduled source refresh remain open.

Grype can consume the exact CycloneDX JSON from a Syft OCI or root filesystem
snapshot. The `scan --provider grype` adapter verifies the executable, stages
the saved SBOM, and checks effective offline and database integrity settings
reported by Grype. The separately qualified Linux run used Grype 0.122.0 and
schema 6.1.10 in a disconnected network namespace. Affected and fixed Debian
package metadata produced the expected difference for CVE-2024-2511.
The corrupt local cache test left previously saved evidence intact.

OSV and Grype reports can be viewed separately per target. A Grype scan does
not supersede OSV's evaluation of the same selection. Items for qualification
include reproducible expired-cache and multiple distros tests, SBOM formats
beyond CycloneDX JSON, additional architecture and platform provider runs,
and cross-provider enrichment and attribution. Retain provider provenance and
explicit coverage in any future unified lifecycle.

### Stored cross-provider correlation

The read-only `correlate` command compares OSV and Grype findings for the
same current inventory observation. It groups exact versioned package URLs
by validated CVE or GHSA evidence, using aliases from the evaluation tied
to the selected OSV scan. Both provider findings and their coverage remain
visible. The service uses a shared indexed query shape across all database
adapters. The [correlation guide](correlation.md) describes the contract
and validation commands. Correlation performs no lifecycle transitions.

### V2 local provider configuration checkpoint

Syft and Grype settings support persistent local executable pins.
The provider management CLI checks configured executable digests without
running the binaries or opening the database. Grype also checks the approved
cache layout. Discovery and scanning still stage verified copies, require
the appropriate trust flags and validate provider output. Installation and
updates use the operator's independently verified release artifacts.
See [provider setup](local-providers.md) for provenance checks and commands.

This checkpoint covers local configuration and verification. Guided
installation and live qualification of provider executables and cache
versions across supported platforms remain in the V2 acceptance scope.

### V2 database and provider health checkpoint

`ase doctor` checks the configured database migration ledger and local
provider pins before running discovery. It reports the database driver,
actions for failed checks, and unconfigured optional providers in JSON.
The command exits unsuccessfully for an inaccessible database, interrupted
or mismatched migration, or failed configured provider check.

The SQLite CLI regression exercises missing storage, matching checksums,
a changed checksum, an interrupted migration and an invalid provider pin.
Live checks after initialization returned a current ledger on PostgreSQL
18.1, MySQL 8.0.44 and MariaDB 11.4.14 over verified TLS. Reproduce with
`cargo test --locked --test cli doctor_inspects` or run
`ase --config ase.toml doctor` against the desired profile. Target and
advisory freshness, scheduling, delivery and resource health remain open.

### Pinned provider installation

`provider install` installs the pinned Syft or Grype archive from a local
copy or its official GitHub release. The installer verifies SHA-256 before
using a bounded archive reader, publishes a versioned executable without
replacing a prior file, and reports its configuration path and executable
pin. The [provider guide](local-providers.md#install-a-pinned-release)
documents supported archive targets and the checksum trust boundary.
The Linux x86-64 installer passed both online and offline release validation
for each provider. Guided setup, cache provisioning, updates to new pins,
and native macOS, Windows and ARM64 qualification remain open.

### Leased evaluation schedule checkpoint

The SQLite schedule records one OSV evaluation interval per target. A
bounded `run-due` invocation atomically claims due work. Five-minute
leases allow a worker to resume after interruption. Pause, reschedule and
lease expiry fence stale writes inside the evaluation transaction. Failure
state and backoff survive a process restart. An evaluation committed before
a worker exits may be repeated after lease expiry if the worker did not
record its completion. The occurrence key and evidence history preserve
identity in that case.

Schedules intentionally refresh already matched advisories. They require
separate explicit admission at creation and on each runner invocation.
Package rematching, provider health SLAs and notification routing remain
separate operations. Verify automatic rematching only after explicit
target-scoped upload authorization and provider-specific coverage handling.

### Consolidation of the stacked PRs

Master at `3880bf3` contained PRs #5 and #6. PRs #7 and #8 landed on the
feature branch at `9e57c80`. PR #9 merged that tip into master at `9277740`. The integrated Rust code, migrations, tests and Cargo files match
the feature tip byte for byte. The workflow retains the master push trigger.

New work targets master directly. When a stack is necessary, document the
merge order and verify each feature commit and its contents on master.

### Scheduled OSV rematching

Migration 0006 adds an optional package-upload approval tied to the exact
inventory observation. Migrated schedules continue with advisory lookup only.
An explicitly opted-in runner can match approved packages again and evaluate
new advisory IDs. The user must approve a different inventory observation
before a runner can upload it. The OSV result write checks the selected
snapshot, latest OSV report and active lease. Scheduled evaluation also checks
that it follows the scan just written. A failed enrichment can leave a valid
new scan and records a retry. A rematch lease lasts ten minutes to cover both
operations.

New scans retain their exact queried selectors. Absence changes only
occurrences for packages known to have been queried. Earlier reports without
selector lists, skipped packages and different versions retain their historical
state. This still leaves deployed remediation proof and cross-provider
correlation to qualify. SQLite remains the implemented persistence adapter.

### V2-M4 owner routing checkpoint

Master at `368c9a7` contains integration PR #9, scheduled OSV rematching PR
#10 and the leased notification outbox from PR #11. The Rust push workflow
passed on Ubuntu 24.04, macOS and Windows at that commit.

Migration 0008 adds occurrence and destination priority watermarks, plus
priority metadata on automatic outbox rows. Scheduled rematching and risk
reevaluation use the same transaction for the assessment, occurrence changes,
watermarks and queued delivery. Owner routes are explicit and exact. P0
escalates after P1, and every destination keeps its own delivery status.
The high-water mark survives uncertain or incomplete intelligence; a future
verified reopening transition can explicitly rearm a notification episode.

The outbox dispatches through generic HTTPS webhooks, Slack, Teams and
authenticated SMTP. Lettre uses the existing rustls stack with the system
trust store. Email accepts certificate-verified implicit TLS or mandatory
STARTTLS and shares the same destination lease and retry policy. Each email
destination names one mailbox, and each delivery keeps a stable Message-ID.
The loopback SMTP checks exercise acceptance, retry, rejection and downgrade
protection. Hosted channels and inbox delivery still need qualification.

Continue with hosted channel acceptance and lifecycle controls. Tie
exception expiry and verified reopening to notification policy. Preserve
source and coverage before introducing remediation based on a current deployed
version. Qualify PostgreSQL and the SQLx MySQL protocol with each of MySQL and
MariaDB against the same migration, concurrency and recovery scenarios as
SQLite. The current store embeds SQLite-specific transactions and SQL, so
adding driver feature flags alone does not supply database support.

Complete remaining provider and ecosystem qualification, registry and
organization discovery, the guided installer and health checks, the API and
dashboard, and the Ubuntu 1 vCPU / 2 GiB comparison. Resume the V3 work order
only after the full V2 gate in this ledger passes.

### PostgreSQL inventory persistence

The [PostgreSQL inventory profile](postgresql-inventory.md) uses SQLx's
native PostgreSQL implementation with verified TLS and a separate migration
set. The SQLite and PostgreSQL profiles share the CLI inventory contract.
PostgreSQL uses target-row locks and declarative foreign keys for atomic
snapshot and observation publication. Advisory lifecycle, schedules and
notifications continue to use SQLite while their server transactions
await implementation and matrix validation.

### V2-M4 exception checkpoint

Migration 0009 stores bounded, target-scoped exceptions with grant and
revocation attribution. The SQLite clock determines whether an exception is
active, and the write lock prevents competing grants from overlapping. The
lifecycle view displays the exception independently of advisory evidence.
Automatic routing evaluates exception status in the same transaction as the
assessment and outbox, so a suppressed priority can route after the exception
expires. Explicit enqueue and previously recorded delivery history remain
available.

The exception PR uses PR #12 as its base because its acceptance test
exercises the routing transaction introduced there. Merge #12 into master
first, retarget the exception PR to master, verify the new combined CI
matrix, and then merge the exception PR. Keep the routing branch until the
dependent PR has been retargeted. Check both migrations on master after the
second merge.

Continue verified remediation and reopening from the exact occurrence and
provider evidence recorded by evaluations. Require a later deployed
inventory with positive fixed-version evidence for the same package and
advisory, and fence commits against changes to the selected observation or
latest provider report. A clean or partial scan alone cannot establish a fix.
Qualify parity and concurrency across SQLite, PostgreSQL, MySQL and MariaDB
before the wider V2 installation, provider management and API acceptance
work. Hosted notification and deployment verification need approved
endpoints, relay credentials and representative deployed artifacts.

### MySQL-protocol inventory checkpoint

MySQL and MariaDB share one SQLx adapter and InnoDB migration for target and
inventory persistence. Both also use the existing server inventory commands
and the same test contract as SQLite and PostgreSQL. The
[MySQL/MariaDB inventory guide](mysql-inventory.md) covers TLS, credentials,
migration recovery and contract reproduction. Scan, intelligence, scheduling,
exceptions, remediation, and notification parity remain open across the server
profiles.

### Verified OSV remediation checkpoint

Master at `29bd452` contains owner routing and TLS SMTP deliveries from
PR #12 and transactional exception suppression from PR #13. The push
workflow covers Ubuntu 24.04, macOS and Windows.

Migration 0010 adds remediation history. Resolution requires a current
complete OSV scan of a newer deployed observation and positive matching
package/version evidence from a published fixed event. The selected scan
and affected evaluation are fenced from concurrent changes. Later matched
deployed evidence reopens the episode and rearms routed notifications in
the same transaction. A clean scan or declaration alone cannot resolve a
finding. The procedure and coverage limits are in [remediation.md](remediation.md).

Continue with provider-qualified verification of later fixed releases,
Grype distro evidence and cross-provider reopening. Preserve scan provenance
and the exact advisory decision; add affected, fixed and rollback fixtures
per supported provider. Follow the hosted delivery procedure in
[notifications.md](notifications.md) with approved endpoints and credentials.
Server database parity, remaining discovery, guided installation, operations,
API/dashboard and V2 performance and security gates remain open.

### PostgreSQL advisory evidence

Master at `4497ee7` contains PRs #14, #15 and #16. Its [combined Rust
matrix](https://github.com/infinri/A.S.E/actions/runs/47422888270) passed on
Ubuntu 24.04, macOS and Windows.

The PostgreSQL evidence checkpoint uses the same scan, assessment and
exception command paths as SQLite. PostgreSQL-specific transactional
operations and migrations persist current and historical evidence.
[PostgreSQL validation](postgresql-inventory.md) gives the shared test
commands and operational scope. Next port the leased schedule and verify
rematch fencing before connecting notification routing to that transaction.
Then port the outbox, per-destination lease recovery and verified
remediation transitions. Run the shared contracts on each adopted backend
before claiming four-database parity. Remaining discovery, provider
installation, guided setup, API/dashboard and V2 qualification remain open.

### PostgreSQL operations checkpoint

The merged master at `d427624` includes PRs #17 and #18. Its [Rust
matrix](https://github.com/infinri/A.S.E/actions/runs/47441994803) passed
on Ubuntu 24.04, macOS and Windows.

The PostgreSQL operations checkpoint adds scheduler leasing, routed
outbox persistence, and verified OSV remediation. The scheduler and CLI,
delivery decision rules, and remediation evidence comparison share the
SQLite application logic. Lease acquisition, stale-write fences and
row-level concurrency remain database-specific SQL.

| Engine | Persistence scope in this checkpoint |
| --- | --- |
| SQLite | Inventory, advisory evidence, scheduled evaluation, exceptions, routing and outbox, verified OSV remediation |
| PostgreSQL 17.12 | Inventory, advisory evidence, scheduled evaluation, exceptions, routing and outbox, verified OSV remediation |
| MySQL 8.4.10 | Shared MySQL-protocol inventory |
| MariaDB 11.8.9 | Shared MySQL-protocol inventory |
| MariaDB 11.4.14 LTS | Shared MySQL-protocol inventory, including logical restore qualification |

Continue with advisory and lifecycle persistence in the shared MySQL
adapter, then compose its scheduler, routing, and remediation transactions.
Reuse the contracts in [PostgreSQL operations](postgresql-inventory.md),
extending them for restart, backup and restore. Preserve safe proof for
OSV and qualify Grype and cross-provider resolution independently. The
remaining discovery, provider installation, guided setup, API/dashboard
and V2 acceptance gates remain open.


### Shared MySQL and MariaDB lifecycle and automation

The MySQL-protocol adapter now stores OSV and Grype scan reports, OSV
evaluation and intelligence evidence, vulnerability occurrences, expiring
exceptions, scheduled rematches and reevaluations, routed notifications with
durable delivery attempts, and verified OSV remediation and reopening.
Migrations 0002–0006 preserve the original inventory migration. Both engines
share SQLx, the InnoDB schema, and transactional SQL. The command paths,
evidence and priority rules, consent checks, and delivery transitions are
shared with SQLite and PostgreSQL.

| Database | Verified evidence for this checkpoint |
| --- | --- |
| SQLite | Default Rust suite including concurrent scheduling, retries, lifecycle, and a restored live backup with inventory, outbox, and remediation history |
| PostgreSQL 17.12 | Inventory, advisory, scheduler, outbox and remediation contracts, populated logical restore |
| MySQL 8.4.10 | Inventory, advisory, scheduler, outbox and remediation contracts, populated logical restore |
| MariaDB 11.4.14 LTS | Inventory, advisory, scheduler, outbox and remediation contracts, populated logical restore |
| MariaDB 11.8.9 | Inventory, advisory, scheduler, outbox and remediation contracts, populated logical restore |

The server contracts used dedicated loopback databases with verified TLS.
Concurrent distinct-destination delivery claims exposed contention on
MariaDB 11.4. Moving terminal lease retirement into its own commit and
locking eligible deliveries by primary key let concurrent workers advance
both destinations through all five attempts. See the [MySQL and MariaDB
guide](mysql-inventory.md#advisory-lifecycle-and-automation) for reproduction
commands, and [PostgreSQL validation](postgresql-inventory.md#scheduling-outbox-and-verified-remediation)
for PostgreSQL restore instructions.

Next qualify Grype and cross-provider remediation. Start with persisted Grype
match coordinates and distro-specific fixed-version evidence, and require
the same deployed selector in the affected and fixed observations, complete
scan coverage, and a current authoritative provider database. Preserve the
existing OSV workflow and verify resolution and reopening with affected,
fixed, and regressed inventories. Then complete repository and organization
registration, infrastructure discovery, and scheduled inventory refresh.
Provider installation with verified release artifacts, guided configuration,
operational health checks, API and dashboard, hosted delivery qualification,
and the final V2 security and performance gates remain open. V3 begins after
the V2 acceptance gates pass.

### Cross-provider check on OSV remediation

The opt-in `remediate --require-grype-check` command checks the current
deployed Grype report for a contradiction before resolving an OSV
occurrence. It uses the OSV advisory's published CVE or GHSA identities
and the exact selected package evidence. The OSV fixed event remains
mandatory, with unknown Grype coverage surfaced in the command output.
The write atomically checks and retains the selected Grype report ID.
New SQLite, PostgreSQL, and MySQL-protocol migrations add a nullable
scan reference to remediation history. See the [remediation guide](remediation.md#check-a-selected-osv-fix-against-grype)
for the shared four-database contract and live CLI replay. Cross-provider
reopening remains an open acceptance gate.

### Verified Grype remediation for Debian

Master `4177c63f` includes PRs #21–#23. Its [Rust matrix](https://github.com/infinri/A.S.E/actions/runs/47579731435)
passed on Ubuntu 24.04, macOS, and Windows. The [legacy PHP workflow](https://github.com/infinri/A.S.E/actions/runs/47579731384)
also passed.

The manual Grype evaluation records exact Debian CVE occurrences and
reports untracked and ignored matches. The remediation proof requires the
same qualified Debian package in affected and fixed deployed observations,
direct Debian Security Tracker evidence for the exact fixed version, the
same current catalog build and Grype version, and a scan that still covers
the package. Only positive exact Grype evaluations of deployed regressions
can reopen the episode. The providers share the existing remediation
transactions and history schema across SQLite, PostgreSQL, MySQL and
MariaDB. The [remediation guide](remediation.md#grype-with-debian-security-tracker-evidence)
specifies scope and reproduction. The full affected, fixed, declared
rollback and deployed rollback contract passed on SQLite, PostgreSQL
17.12, MySQL 8.4.10, MariaDB 11.4.14 LTS and MariaDB 11.8.9.
See [validation evidence](remediation.md#validation-results).

For the next remediation checkpoint, extend distro support one verified
provider and package family at a time. Start with the matching namespace,
authoritative fixed-version semantics, and qualified package identity in the
provider's real reports. Add affected, fixed, unchanged, and regressed
fixtures, then replay the same CLI contract against every database profile.
Keep cross-provider resolution separate until authoritative evidence proves
the same package, advisory and deployment scope. Broader discovery,
automated provider setup, onboarding, operational health, API and dashboard,
hosted notification acceptance, and the full V2 qualification remain open.

### Guarded npm rollback and later Debian fixes

A positive Grype evaluation on a newer deployed observation can reopen a
guarded OSV episode for the original npm selector. It must identify the
same CVE/GHSA directly or through the stored affected OSV evaluation.
Resolution after rollback fences both the OSV and optional Grype scans
against earlier reopening evidence. Returning to a previously observed
deployment reuses its observation ID, so scan IDs establish scan order.
The existing source-specific reopening paths remain available.

For direct Debian matches, the normalized Grype report now preserves a
single advisory-bound version constraint. A later revision qualifies only
when the provider's Debian upper bound agrees with the published fix and
the affected and deployed versions fall on the appropriate sides.
`deb-version` supplies Debian ordering. No database migration is required.

The live SQLite fixtures verified both workflows on December 8. The Grype
0.122.0 catalog used schema 6.1.10, built at 2026-12-08T06:21:43Z, archive
SHA-256 `dde51daeefba96b3f8c70babb9c74dd5014aeb2c4c20a9d8e2fada011cb92f42`.
For CVE-2024-2511, the exact OpenSSL fix and the later
`3.0.14-1~deb12u2` each resolved the occurrence. Both deployed rollbacks
reopened it. For GHSA-35jh-r3h4-6jhm, a Grype evaluation reopened the
guarded OSV episode after lodash rolled back from 4.17.21 to 4.17.20.

Six contracts per server profile passed on PostgreSQL 18.1, MySQL 8.0.44
and MariaDB 11.4.14 over verified TLS. A targeted rerun on each engine
also verified rejection of pre-rollback Grype evidence on re-resolution.
Use the commands in the [remediation guide](remediation.md) and the
[database validation guides](validation.md). Broader Grype matcher and
distribution qualification, scheduling, and V2 acceptance remain open.

The final later-revision OpenSSL CLI contract passed on SQLite and all
three server profiles above with Syft 1.57.2, Grype 0.122.0 and the
December 8 catalog. It checked the resolved package URL, stale and
repeat verification, declared rollback and deployed rollback. Run
`grype_matches_affected` with the later fixture and version override in
the remediation guide. The Linux default suite passed 91 tests, strict
Clippy and the locked release build with Rust 1.100.1.

### Operational monitoring, discovery and operator interface

The development base is the merged `4fb983b` master. All three hosted Rust
jobs passed. The preceding master failure was a macOS runner acquisition
failure. [CI evidence](validation.md#combined-master-after-prs-28-through-30).

- **Monitoring.** Doctor now inspects capture and advisory freshness,
  provider and schedule readiness, coverage degradation and delivery
  failures. Existing inventory receives unknown historical refresh time
  until the next successful capture.
- **Scheduling.** Leased local refresh and Grype evaluation work on all
  four database engines. Unchanged Syft captures, provider pins and current
  catalog evidence can reuse an existing scan. Changed deployments and
  rollback get new scans. OSV rematch consent remains observation-bound.
- **Discovery.** Public GitHub, GitLab, Bitbucket, Azure DevOps and
  Docker Hub catalogs support source registration. Public GitHub SPDX
  exports preserve declared provenance. Manual technology/version
  registration stores an explicit declared inventory atomically.
- **Onboarding.** Guided and unattended setup generate profiles and install
  pinned providers. Both local archive installation and online download
  with fresh Grype catalog provisioning were exercised. Monitored local
  registration creates its schedule in the target transaction. The
  foreground worker runs scheduled jobs and explicitly selected deliveries.
- **Operator interface.** A loopback API and embedded dashboard use the
  existing storage, evaluation, health, scheduling and notification services.
  Imports retain unknown deployment context. A browser smoke test verified
  login, real inventory rendering, a 390-pixel mobile layout and disconnect.
  Authentication was checked on each database profile. The interface uses
  Axum and embedded assets without a production Node.js dependency.

The Linux default suite passed 97 tests with Rust 1.100.1, strict Clippy
and a locked release build. Live DB contracts and published-schema upgrades
passed on SQLite, PostgreSQL 17.12 and 18.1, MySQL 8.0.44 and 8.4.10, and
MariaDB 11.4.14 and 11.8.9. A regression test initially tried to seed a
version-7 database with current inventory SQL. Seeding the historical
fixture with version-7 SQL preserved the retry and idempotency assertions.
Previously published migrations are intact.

#### Remaining acceptance work

| Classification | Remaining work |
| --- | --- |
| Release-blocking functionality | Remote and private Git/registry inventory capture and refresh, wider authoritative remediation and reopening, cross-database data portability, full operational management API and dashboard, production installation and service management |
| Required validation | Cross-platform installer and ARM64 qualification, signed upgrade and rollback, interrupted migrations and failure recovery, ecosystem and security regressions, cold and larger constrained deployments, server database resource profiles, equivalent competitor comparisons |
| External dependency blockers | Hosted Slack, Teams and SMTP delivery with authorized destinations and credentials, private enterprise repository/registry and identity-provider acceptance, release signing credentials |
| Non-blocking improvements | Dashboard presentation and additional public catalog conveniences beyond the required workflows |
| V3 entry gate | Mandatory V2 acceptance remains open. Enterprise governance, wider risk intelligence, policy, reachability and remediation orchestration remain in the original V3 scope. |

Reproduction commands and limits are in [local monitoring](monitoring.md),
[operational health](operational-health.md), [scheduling](scheduling.md)
and [source discovery](discovery-sources.md). The constrained Ubuntu
SQLite workflow reached its 2 GiB ceiling during recovery with zero
OOM kills. Larger deployments and other database profiles require their
own measurements.

### V2 acceptance after master 2b5455b

This gate table supersedes earlier checkpoint lists. It keeps the V2
requirements and the V3 entry decision separate. Each completed entry
applies to the stated scope.

| Requirement | Classification | Evidence or remaining acceptance condition |
| --- | --- | --- |
| Independent Rust runtime, local DB and no mandatory web runtime | Completed and accepted | Packaged native CLI, SQLite, embedded dashboard and opt-in external providers |
| Local, hosted repository and OCI SBOM acquisition | Completed and accepted for the documented paths | Organization catalogs, scoped authentication, hosted SBOM APIs, digest-verified OCI referrers, provenance, scheduled refresh and explicit upload consent; [source contracts](discovery-sources.md) |
| Universal discovery | Release-blocking implementation | Generic private Git acquisition beyond hosted SBOM APIs, inventory for registries without a supported referrer, automatic discovery of new applications within monitored roots or organizations |
| Technology and advisory coverage | Required validation | Expand affected/patched, unsupported and missing-evidence fixtures for every advertised technology, including infrastructure and monorepos; record provider-specific limits |
| Remediation and correlation | Completed and accepted for qualified selectors | Deployed evidence, source-specific resolution and positive cross-provider rollback. Cargo/npm SemVer, PyPI PEP 440 and dpkg qualify specific later versions. [Proof rules and fixtures](remediation.md) |
| Additional remediation semantics | Release-blocking implementation | Extend authoritative paths where provider metadata and ecosystem comparisons support proof; keep ambiguous ranges and unavailable deployed evidence open |
| Database migration and application recovery | Completed and accepted for current application schema | All twelve directed backend pairs; populated snapshots, raw bytes, exceptions, schedules, outbox, watermarks and remediation preserved. Killed transfer, concurrent write, failure rollback, retry and drift checked. [Contracts](database-transfer.md) |
| Native server backup and restore | Completed and accepted for six tested versions | Restored application hashes, migration checksums, source IDs and next generated IDs; [operator procedure](server-backup.md) |
| Database operations | Required validation | Service interruption during active delivery, large-volume transfers and deployment cutover at scale |
| Guided install, local worker and packaging | Completed and accepted on Linux amd64 | Interactive fresh setup and per-target opt-in, pinned providers, catalog, first assessment, idle restart, checksummed native preview archive |
| Production release and provider management | Release-blocking implementation | Native service management beyond the qualified Linux user unit, signed A.S.E. upgrade and rollback and production packaging policy. All 11 pinned provider archives passed [publisher verification](provider-provenance.md) |
| Native platform and provider qualification | Required validation | Run packaged workflow on each advertised OS and architecture; retain explicit Windows ARM64 Grype coverage gap |
| Operational health and local operator UI | Completed and accepted for documented workflows | Authenticated target registration, inventory, findings, risk, correlation, remediation, audited exception grants and revocations, offline schedule and pause, notification queue and delivery state; [operations](monitoring.md) |
| Remaining management UI | Release-blocking implementation | Owner reassignment, provider and route configuration, full scheduling controls and end-to-end acceptance for each |
| Security and documentation | Required validation | Complete platform-specific permission checks, supply-chain and license audit, documented upgrade rehearsal and bounded failure testing on release candidates |
| Constrained performance and competitive acceptance | Required validation | Debian offline comparative runs and file-cache pressure measured. The independent Trivy and historical PHP standalone trials are documented. [Aggregate PostgreSQL trials](server-benchmark.md) passed. Cold and large targets, MySQL/MariaDB resource qualification, additional comparable products and representative operational scenarios remain open; [trial evidence](competitors.md) |
| Hosted notification reliability | External validation requiring credentials or environments | Slack and Teams channel receipts, SMTP relay and inbox receipts and controlled HTTPS retry in approved test destinations; [procedure](notifications.md#hosted-delivery-acceptance) |
| Private tenant and signing acceptance | External validation requiring credentials or environments | Live scoped enterprise accounts and authorized production signing identities |
| Dashboard visual polish | Non-blocking improvement | Additional presentation work beyond the functional workflows |
| Scope exclusions | Proposed scope exclusion requiring review | None proposed. A dependency or unavailable credential does not remove a gate. |

V2 remains open. V3 retains the original dependency and reachability,
supply-chain, provenance, licensing, VEX/SSVC, risk, correlation,
remediation PR, CI policy, RBAC, isolation, identity, approval, SLA,
audit, compliance and restricted-network requirements.

### V2 checkpoint on merged master f4af2651

This table supersedes the remaining-work table above. Acceptance applies to the specific workflows and environments listed. The project retains all prior database migrations and database version qualifications.

| Classification | Requirement and evidence |
| --- | --- |
| Completed and accepted | Passive, scoped private repository and single-platform registry acquisition, including missing published SBOM, immutable identification, source-specific scheduled refresh, and separate OSV upload consent. New root and hosted catalog entries can be enrolled without executing project code. [Discovery](discovery-sources.md) |
| Completed and accepted | Evidence-backed resolution and reopening for the documented selectors, including Go and different deployed rollback versions with an existing cross-provider guard. Unproven ranges, missing deployment evidence and unsupported selectors remain unknown. [Remediation](remediation.md) |
| Completed and accepted | Operator owner reassignment, interval and action settings, pause/re-enable, profile and route editing, pinned local provider management, and loopback authentication. Existing deliveries retain their stored destination. [Monitoring](monitoring.md) |
| Completed and accepted | Local four-destination delivery, stable idempotency on 429, receiver acceptance before sender interruption and recovery after lease expiry. [Notification qualification](notifications.md#reproduce-local-four-destination-delivery) |
| Completed and accepted | The twelve directed migration pairings and documented backup restores retain earlier evidence. A separate SQLite cutover transferred 8,192 additional targets with 128 MiB of snapshot bytes in 8.60 s and verified all 12 tables on round trip. Reproduce with `python3 tests/fixtures/database_transfer.py target/debug/ase --scale`. |
| Completed and accepted | Pinned OSV/Grype evidence replays offline. Verified TLS database-service loss during an active delivery, lease recovery, duplicate receiver identity and no later resend on all seven qualified PostgreSQL, MySQL and MariaDB versions. [Recovery](database-outage.md) and [provider snapshots](technology-coverage.md) |
| Completed and accepted | Offline release preparation, locally verifiable signatures, checksums, compiler-derived CycloneDX inventory, notices, and two-revision signed upgrade and rollback on Linux. [Release procedure](release.md) |
| Completed and accepted | Advisory-specific affected/patched pairs for the eight advertised OSV ecosystems, nested npm/Cargo discovery, and unknown applicability for CPE-only infrastructure. [Technology coverage](technology-coverage.md) |
| Completed and accepted | Constrained MySQL/MariaDB deployments with the Debian OCI fixture and a 1,000-dependency directory starting with a cold catalog. Equivalent public Cargo affected/fixed inputs compared against cargo-audit. The isolated historical PHP and Dependency-Track stack completed two aggregate 1 CPU / 2 GiB trials with the expected affected/fixed outcomes. [Legacy stack measurements](https://github.com/infinri/A.S.E/blob/bb426e96777e474a983be5d4a00e3b7065a6e2f7/docs/rebuild/legacy-benchmark.md). [Server trials](server-benchmark.md#mysql-and-mariadb-on-the-constrained-host) and [competitor trials](competitors.md) |
| Required validation | Complete the PR's five-platform native candidate matrix, including service supervision and signed upgrade rehearsal. Confirm the new Windows profile ACL path on its native host. |
| External acceptance requiring owner action | Provide scoped read-only access to a private tenant and digest-pinned image with known inventory. Verify expected packages and captured identity. Supply four hosted notification destinations and receiver evidence as documented. Sign the accepted manifest using the owner's release identity. Paid comparisons require an authorized comparable deployment. |
| Release-blocking implementation | No known open implementation item in the V2 workflows above. Any failed candidate check remains a blocker until diagnosed. |
| Release-blocking security defect | No confirmed outstanding defect recorded at this checkpoint. |
| Non-blocking improvement | Additional visual polish and catalog conveniences. |
| Proposed scope exclusion requiring approval | None proposed. |

V2 acceptance remains open. The existing V3 work order and external authorization boundaries remain in force.

### Independent V3 inventory and risk checkpoint

The V2 acceptance classifications above still apply. This checkpoint adds offline analysis that can be qualified with local evidence while owner acceptance is pending.

| Capability | Implementation and evidence |
| --- | --- |
| Dependency analysis | Selected-snapshot dependency and reverse-dependent traversal, paths, cycles, bounded results and coverage diagnostics in CLI, API and dashboard. [Graph qualification](dependency-graph.md) |
| License and end-of-life policy | Snapshot simulation using SPDX requirements and dated, exact-version lifecycle records. Missing or ambiguous evidence remains unknown. Both graph and policy CLI fixtures passed on SQLite and on TLS connections to PostgreSQL 18, MySQL 8.0.44 and MariaDB 11.4.14. [Policy qualification](inventory-policy.md) |
| SSVC and CI enforcement | Offline CISA Coordinator scoring across three local mission-impact scenarios, with a fail-closed threshold. CISA's CVE-2024-25522 record with digest `d4e8b5be8839d2fdc0c18cebd3d6d28d28bf5626ae984428d62d2e7f73b676f5` yielded Track, Track* and Attend for low, medium and high impact. [Risk evidence](v3-risk-evidence.md) |
| VEX | Read-only CycloneDX claim matching with exact advisory, versioned package identity and declared product context. The issuer remains unverified. [VEX usage](v3-risk-evidence.md) |

Open V3 milestones include runtime reachability evidence, malicious-package and build provenance intelligence, organization-wide correlation, approved repository remediation, enterprise identity and isolation, SLAs, audit and restricted-network deployment qualification. The scope and release gates in the V3 work order remain in effect.

### Merged baseline and V3 enterprise workflows

Master `b7cd373e342934f98d32ef6bcf7292ce05729640` contains the tips of PRs 33 and 34. Its Git tree matches the final stacked PR. The two original PR native matrices passed. The consolidated [V2 owner acceptance guide](v2-owner-acceptance.md) tracks the five outstanding owner decisions.

| Workflow | Implemented and exercised |
| --- | --- |
| Security intelligence | Offline source-level Go call evidence, active and withdrawn OSV malicious-package reports, publisher-pinned CycloneDX VEX, Sigstore integrity and signed build provenance. The originating providers own these detections and attestations. [Go evidence](go-reachability.md) · [Artifact evidence](provider-provenance.md) |
| Business priority | Existing P0/P1 evaluation with versioned policy, SSVC, explicitly scoped business facts and explainable unknowns. Approved, current deployed evidence can raise notification priority. The CLI, authenticated API and dashboard share evaluation logic. [Risk policy and history](v3-risk-evidence.md) |
| Repository workflows | Read-scoped catalog synchronization, Git commit inventories and pull-request gates using offline Syft and Grype. SARIF connects introduced findings to known manifest paths. GitHub Actions, GitLab CI, Jenkins and generic examples use the same command. [Catalogs](discovery-sources.md) · [CI qualification](ci.md) |
| Inventory policy | SPDX requirements and exact product lifecycle evidence can block a gate, including uncertain inputs. [License and lifecycle policy](inventory-policy.md) |
| Remediation | Current exact Cargo/npm Grype matches can produce a bounded Renovate dry run. Reviewed scan selection enables a dashboard approval and repository PR workflow. Team review, CI and the deployed fix/reopen check remain distinct steps. Existing GitHub issues can synchronize a dedicated label to a verified episode. [Update plans and ticket binding](remediation.md) |
| Enterprise operations | Per-organization instances, target grants, team membership, read-only auditors, OIDC gateway integration, scoped API credentials, API mutation auditing and paged evidence exports. Exact advisory lookup spans targets within one database. Deadlines use the first observed or verified reopened episode. [Organization deployment](organization-deployment.md) · [SSO](oidc-gateway.md) · [Database qualification](database-transfer.md) |
| Competitive evidence | A labelled two-commit comparison records detection, wall time, peak memory and fixed-candidate outcome for the direct providers and A.S.E. [Results and material gaps](competitors.md#commit-gate-against-direct-syft-and-grype) |

The seeded cross-target and remediation fixture passed on SQLite, PostgreSQL 16.15, 17.12 and 18.4, MySQL 8.0.44 and 8.4.10, and MariaDB 11.4.14 and 11.8.9. Audit and policy history survived populated transfers. The isolated organization fixture exercised two live APIs with overlapping target IDs and distinct authorization, schedules and reports. In a network-disabled Linux container with separate OS identities, a process also failed to access the other organization’s database and profile. The [evidence exporter](organization-deployment.md) checks page digests offline and records the collection interval.

| Outstanding classification | Scope |
| --- | --- |
| Required validation | Run the five native jobs on the integrated V3 candidate. Exercise real private repository PR creation, lockfile update, protected CI, issue reconciliation and deployment receipts under separately scoped credentials. Qualify the production IdP, team mapping, deployment isolation and administrative recovery in the target environment. |
| External owner actions | Complete the V2 owner guide, provide hosted credentials and test tenants, and authorize any licensed competitor measurements. Production signing and public distribution have separate authorization. |
| Release-blocking implementation | Assess remaining mandate gaps against the supported operating model. Go is the qualified function-level reachability provider. Renovate plans currently cover unambiguous Cargo/npm fixes, GitHub is the qualified ticket API, and a database belongs to one organization. Any required provider or deployment outside these bounds needs implementation or qualification before acceptance. |
| Security defects | A failed authorization, evidence-binding or integrity check blocks candidate acceptance. See the audit and isolation fixtures for the exercised boundaries. |
| Non-blocking improvements | Additional dashboard presentation and filter conveniences. |

V3 acceptance remains open.

#### Integrated risk, deadlines and operator identity

Production policies now consume expiring package and deployment reviews for compensating controls and remediation availability. Portfolio rules count distinct targets with matching current evidence, and report unknown when the confirmed lower bound falls short. The fixture exercised a newly stale peer on SQLite, PostgreSQL 18.4, MySQL 8.0.44 and MariaDB 11.4.14. Organization and owner SLA profiles supply deadlines across the CLI, API and dashboard. Simulations label their deadline source.

An optional separately credentialed OIDC operator gateway records the verified issuer and subject on authenticated writes. The oauth2-proxy fixture distinguished two users sharing an email, rejected foreign origins and forged identity headers, and preserved auditor read-only access.

The five-job PR 34 native run tested Git tree `42b6e95a950dc9870e91323c37f430e7b39c357d`, identical to merged master. The master workflow separately passed Ubuntu x64 and ARM, Windows, and Intel macOS. Its first Apple silicon job was cancelled before any steps ran. [Master run](https://github.com/infinri/A.S.E/actions/runs/48170146704) · [PR 34 native run](https://github.com/infinri/A.S.E/actions/runs/48153782520)

### Development candidate after PR 35

The following classifications apply to the current documented V2/V3 work order. The deployment and owner checklist links the procedures for the remaining external actions. [Development testing](development-testing.md)

| Milestone or requirement | Classification | Result or remaining evidence |
| --- | --- | --- |
| M0, V2-M1 through M4 | Implemented and validated for the recorded profiles | Historical and native resource trials, scoped discovery and advisory matching, declared/deployed evidence, scheduling, durable delivery and database parity are recorded above. Existing migrations remain in use. |
| V2-M5/M6 native installation, upgrade and recovery | Required engineering validation on each candidate | Use both master and PR native job results and the private release qualification. Candidate-specific signing and operating-environment receipts remain owner actions. |
| V3-M1/M2 priority, malicious packages, provenance, integrity, inventory and lifecycle policies | Implemented and validated for documented evidence | KEV, EPSS, SSVC, signed VEX, direct OSV MAL records, artifact and build authentication and policy gates each retain their evidence and unknown states. Additional provider entitlements and measured commercial coverage remain external. [Competitive matrix](competitors.md) |
| Function-level reachability | Implemented and validated for Go, required engineering validation for additional reliable evidence | The Rust provider assessment records build and analysis limitations. Other deployment-specific call evidence requires a qualified provider result tied to the exact package and build. Missing evidence keeps the risk input unknown. [Reachability limits](go-reachability.md#coverage-outside-go) |
| V3-M3 remediation and dependency intelligence | Implemented and validated for plans, scoped launch, public lookups and CI verification | Eight ecosystem configurations passed strict Renovate validation. Local mode selected the reviewed fix on all ten new managers. The controlled launcher fixture rejects stale evidence, wrong approval and foreign scope. The offline two-commit receipt blocked an unchanged vulnerable Cargo candidate and passed its exact reviewed fix. [Lookup replay](remediation.md#reproduce-public-dependency-lookups) · [Commit receipt](ci.md#require-the-reviewed-fix-in-a-candidate-commit) |
| V3-M3 real repository mutation and verified deployment | External acceptance requiring owner participation | Use the dedicated bot on an owner-approved test repository. Retain approval, PR diff, package-manager artifacts, protected CI, issue label, fixed deployment, rollback and SLA receipts. GitHub issue synchronization and deployment verification have controlled fixtures. |
| V3-M4 organization and team governance | Implemented and validated for the isolated-instance model | Database and OS identity per organization, explicit team grants, role-aware UI, gateway attribution and scoped tickets. Two instances rejected foreign reads and writes across the API routes. Auditor writes were denied. CLI and API audit pages matched on SQLite, PostgreSQL 18.4, MySQL 8.0.44 and MariaDB 11.4.14. The browser audit view was exercised as operator, instance auditor and project auditor. [Organization operations](organization-deployment.md) |
| V3-M5 repository and CI integrations | Implemented and validated for documented Git sources and CI entry points | Git manifest acquisition includes Gradle and uv lockfiles. Scoped TLS Git discovery recorded their package versions against the exact commit. Generic CI, GitHub Actions, GitLab CI and Jenkins use the same commit gate. Hosted branch protection and private provider permissions require owner testing. |
| V3-M6 restricted networks and comparisons | External acceptance requiring owner participation | Existing network-disabled, resource-constrained provider and isolated database trials cover the documented profiles. Retain target-network topology, actual proxy/IdP and destination evidence. Run licensed comparisons on labelled inputs when authorized. |
| V3-M7 final release | Required engineering validation and external acceptance | Preserve exact native checks, dependency and license review, recovery receipts and platform-specific upgrade evidence. Sign private candidates and approve release only through the owner's release process. |
| Release-blocking engineering requirement | Open for any mandatory capability outside the qualified provider and deployment coverage | Non-Go function-level evidence, behavioral package intelligence beyond direct MAL records and broader binary identification have no demonstrated parity. Keep them visible against the original matrix pending qualification or an explicit scope decision. |
| Release-blocking security defect | No confirmed outstanding defect in the exercised controls | A failed authorization, scope, evidence-integrity or restore check blocks acceptance of that candidate. |
| Non-blocking improvement | Dashboard presentation and convenience filters | Existing CLI, dashboard and audit export support the tested operations. |
| Proposed scope exclusion requiring approval | None proposed | All unverified owner and engineering items remain open. |

Master `4a058511d19cf7e3a82731e4c67da2824f538db5` passed the combined PR 35 native matrix on Ubuntu x86-64 and ARM64, Intel and Apple silicon macOS, and Windows x86-64. The general workflow also passed. These runs qualify the merged baseline. [Native job results](https://github.com/infinri/A.S.E/actions/runs/48185920571) · [General CI](https://github.com/infinri/A.S.E/actions/runs/48185920663)

The Linux development guide was rehearsed with the pinned offline provider archives and a preseeded catalog. Standalone SQLite registered a directory and declared infrastructure, ran the local schedule, found the labelled regex 1.5.4 advisory, planned 1.5.5 and verified a restore. A fresh MariaDB 11.4.14 instance using verified TLS passed setup, both provider identity checks, the same labelled scan and exact plan, and a verified transfer to an empty SQLite recovery profile. The restored plan matched the original.

The branch also passed the live OSV plus pinned Grype deployment-resolution and rollback tests across all eight supported application ecosystems. The five-ecosystem matrix ran in 109.71 seconds, PyPI and Cargo in 40.92 seconds together, and npm in 19.45 seconds. A separate public malicious-package metadata replay produced P1 for the version listed in MAL-2026-15556. [Live rollback commands](remediation.md#check-a-selected-osv-fix-against-grype) · [Malicious package replay](v3-risk-evidence.md#malicious-package-reports)
