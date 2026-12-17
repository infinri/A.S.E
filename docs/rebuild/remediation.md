# Verified remediation

## OSV advisory evidence

A.S.E. can resolve an occurrence when a later selected deployed inventory
contains a version covered by the same OSV advisory’s fix evidence and
a complete scan confirms that the advisory and its published aliases do
not match the fixed package. A.S.E. records the affected evaluation, fixed
scan, package URLs and advisory revision. A declared inventory, removal,
partial scan, withdrawn advisory or insufficient version evidence leaves the
occurrence unresolved.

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
evidence. A later positive OSV evaluation of the same advisory or an explicit
OSV alias for the same package reopens the episode on a deployed observation,
including when the affected version comes from a rollback to an earlier inventory. Reopening and
automatic notification routing commit together. Urgent occurrences may
notify again while their existing exceptions and delivery history retain
their ordinary behavior.

This path verifies exact OSV `fixed` events from SEMVER and ECOSYSTEM
ranges using the published package URL or the registered ecosystem and package name.
For Cargo, npm and Go SEMVER ranges and
PyPI ECOSYSTEM ranges, A.S.E. also accepts later releases when the affected
deployment falls in the published affected set and the new version reaches
or exceeds every published fix boundary. Every range for that package must
have complete introduced/fixed pairs. Listed affected versions and overlapping
affected intervals block exact-fix verification, including versions equivalent
under ecosystem ordering. Unclosed or unsupported ranges for the same package
and affected entries with unidentified packages also block verification. Rust's
`semver` and `pep440_rs` libraries provide version precedence. Ambiguous
package identity, open-ended ranges, unsupported range events and downstream
Python local versions disable the later-version proof.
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
when a newer Grype scan reports an exact direct GitHub Advisory Database
match for an installed version of the same package and the same CVE/GHSA or an
alias recorded in its affected OSV evaluation. A.S.E. checks the Grype
artifact type, language namespace, package name and version for npm, Cargo,
PyPI, Maven, Go modules, NuGet, Composer and RubyGems. Maven also requires
the exact group and artifact coordinates in the provider’s search evidence. The history
links the Grype evaluation to that episode. Verifying another guarded fix
after a reopening requires fresh OSV and Grype scans and the same
`--require-grype-check` option. A CPE match or missing package identity
leaves the episode unchanged.

Use the [pinned provider fixture setup](validation.md#offline-distro-advisory-provider)
for the live checks on public package identifiers. The provider-specific evidence
and transactional parity contracts are reproducible with the following
commands.

```sh
cargo test --locked remediation
cargo test --locked --test cli live_osv_remediation_records_current_grype_cross_check -- --ignored
cargo test --locked --test cli grype_alias_rollback -- --ignored --test-threads=1
cargo test --locked --test cli live_application_grype_rollback_matrix -- --ignored
cargo test --locked --test cli live_go_later_fix_and_different_affected_regression -- --ignored
```

The RustSec fixture deploys regex 1.5.4, upgrades to 1.5.6 beyond the
published 1.5.5 fix, and rolls back to the original selector. The PySEC
fixture deploys Flask 0.12.2, upgrades to 3.1.0 beyond the published
0.12.3 fix, and rolls back. Each checks that the audited remediation
records the newer Grype evaluation that found the published GHSA alias.

The December 8, 2026 Linux run passed the two alias cases and all five
additional SQLite rollback cases against public OSV and Grype 0.122.0
with catalog v6.1.10 built December 8 at 06:21:43 UTC (archive SHA-256
`dde51daeefba96b3f8c70babb9c74dd5014aeb2c4c20a9d8e2fada011cb92f42`). These cases also rejected a stale
Grype scan before resolution and checked the stored evaluation ID after
rollback.

| Package | Affected deployment | Verified deployment | OSV advisory |
| --- | --- | --- | --- |
| Maven org.apache.logging.log4j:log4j-core | 2.14.1 | 2.15.0 | GHSA-jfh8-c2jp-5v3q |
| NuGet Newtonsoft.Json | 12.0.1 | 13.0.1 | GHSA-5crp-9r3c-p9vr |
| Composer symfony/http-foundation | 6.4.28 | 6.4.29 | GHSA-3rg7-wf37-54rm |
| RubyGems rack | 2.2.2 | 2.2.8.1 | GHSA-22f2-v57c-j9cx |
| Go golang.org/x/net | 0.7.0 | 0.17.0 | GHSA-qppj-fm5r-hxr3 |

On December 8, the Go CLI fixture resolved golang.org/x/net 0.7.0 after
deployment of 0.18.0, beyond the published 0.17.0 fix. Grype reopened
the episode on deployment of 0.8.0. The full SQLite CLI contract passed
in 23.35 seconds. Its transaction contract also rejected a missing or
superseded Grype check on re-resolution on SQLite, PostgreSQL 17.12,
18.1 and 18.4, MySQL 8.0.44 and 8.4.10, and MariaDB 11.4.14 and 11.8.9.
[OSV advisory](https://osv.dev/vulnerability/GHSA-qppj-fm5r-hxr3)

The npm fixture used the published OSV advisory for lodash and a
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
reevaluation uses the same provider evidence checks. Distribution and matcher
combinations outside the documented contracts retain unknown coverage.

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
`tests/fixtures/local_oci.py` and its `--openssl-version` option.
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


### Ubuntu 22.04 deployment contract

The Ubuntu path accepts direct Grype CVE matches in
`ubuntu:distro:ubuntu:22.04` for installed dpkg artifacts. Both observations
must identify Ubuntu 22.04. The package URL must identify the same Ubuntu
release, architecture and binary package. The proof uses the published
Ubuntu fixed version and the existing Debian version library for a later
revision. Other Ubuntu releases and indirect source-package matches retain
unknown remediation coverage.

With the pinned local providers and preseeded Grype database configured,
generate the public metadata-only Ubuntu fixtures in a disposable directory.

```sh
fixture_dir=$(mktemp -d)
python3 tests/fixtures/local_oci.py "$fixture_dir/before" --distro ubuntu-22.04 --openssl-version 3.0.2-0ubuntu1.6
python3 tests/fixtures/local_oci.py "$fixture_dir/fixed" --distro ubuntu-22.04 --openssl-version 3.0.2-0ubuntu1.7
python3 tests/fixtures/local_oci.py "$fixture_dir/later" --distro ubuntu-22.04 --openssl-version 3.0.2-0ubuntu1.8
export ASE_TEST_GRYPE_DISTRO=ubuntu-22.04
export ASE_TEST_OCI_ARCHIVE="$fixture_dir/before/fixture.oci.tar"
export ASE_TEST_GRYPE_FIXED_OCI_ARCHIVE="$fixture_dir/fixed/fixture.oci.tar"
export ASE_TEST_GRYPE_FIXED_OPENSSL_VERSION=3.0.2-0ubuntu1.7
cargo test --locked --test cli grype_matches_affected -- --ignored
export ASE_TEST_GRYPE_FIXED_OCI_ARCHIVE="$fixture_dir/later/fixture.oci.tar"
export ASE_TEST_GRYPE_FIXED_OPENSSL_VERSION=3.0.2-0ubuntu1.8
cargo test --locked --test cli grype_matches_affected -- --ignored
```

On December 8, 2026, Syft 1.57.2 and Grype 0.122.0 with the December 8
catalog verified CVE-2022-3602 on Linux SQLite. Both the exact Ubuntu
fix (23.62 seconds) and the later Ubuntu revision (21.10 seconds) resolved
the original occurrence, rejected stale and duplicate evidence, stayed
resolved on a declared rollback, and reopened on a deployed rollback.

For a server replay, set `ASE_TEST_GRYPE_DB_DRIVER` to `postgresql`,
`mysql` or `mariadb`. Supply the corresponding `ASE_TEST_POSTGRES_URL`,
`ASE_TEST_MYSQL_URL` or `ASE_TEST_MARIADB_URL` and its matching
`*_CA_FILE`. Point the exact and later runs at separate fresh application
databases so each exercises schema initialization and the full lifecycle.
Use the two Ubuntu commands above on each profile.

All fourteen server replays passed over verified TLS on December 8, 2026.
Each duration covers the complete CLI contract on its own fresh database.

| Database version | Exact fix | Later revision |
| --- | ---: | ---: |
| PostgreSQL 17.12 | 19.61s | 19.31s |
| PostgreSQL 18.1 | 21.15s | 19.62s |
| PostgreSQL 18.4 | 22.68s | 21.54s |
| MySQL 8.0.44 | 21.82s | 20.75s |
| MySQL 8.4.10 | 19.00s | 18.77s |
| MariaDB 11.4.14 LTS | 21.68s | 20.43s |
| MariaDB 11.8.9 | 18.84s | 18.49s |

### Ubuntu 24.04 deployment contract

The Noble fixture uses only OCI and dpkg metadata. Canonical publishes
`3.0.13-0ubuntu3.4` as the Noble fix for CVE-2024-6119.
[Canonical USN-6986-1](https://ubuntu.com/security/notices/USN-6986-1)

Use the Ubuntu 22.04 procedure above and substitute these values:

| Setting | Noble value |
| --- | --- |
| Fixture distribution and `ASE_TEST_GRYPE_DISTRO` | `ubuntu-24.04` |
| Affected OpenSSL | `3.0.13-0ubuntu3.3` |
| Exact fix | `3.0.13-0ubuntu3.4` |
| Later fix and `ASE_TEST_GRYPE_FIXED_OPENSSL_VERSION` for the second run | `3.0.13-0ubuntu3.12` |

Repeat with a disposable database for SQLite, PostgreSQL, MySQL and MariaDB.
The contract scans the affected observation, checks that closure fails before
a current fixed scan, verifies the deployed fix, and reopens the occurrence
after deployed rollback. A declared inventory containing the affected version
does not reopen the deployed finding. Unit tests cover stale and ambiguous
evidence, missing identity, wrong architecture and release, and continuing
matches. A zero-match scan supports closure only alongside complete deployed
inventory and affirmative published fix evidence from the matching advisory.

## Plan a repository update

Use a current Grype report on the selected inventory. The CLI, dashboard and authenticated API use the same planner.

```sh
ase remediation-plan --target 1 --advisory GHSA-m5pq-gvj9-9vr8 --purl pkg:cargo/regex@1.5.4
```

The planner requires a direct application-package match, the exact version in the selected snapshot, and one higher stable fix version reported by Grype. Eight application ecosystems can produce a Renovate package rule as listed below. Ambiguous matches, unsupported packages, changed selections and stale catalogs return an unknown result. A candidate remains unverified until the repository's package manager updates its lockfile and CI passes.

Review the generated rule under the target repository's Renovate `packageRules` using a separately authorized remediation identity. Review the effective repository configuration, including any vulnerability-alert overrides. The rule scopes the package and current version, limits the update to the reported fix, requires dashboard approval and disables automatic merge. The CLI emits a plan locally. Repository operators control PR creation, CI and deployment. After rollout, use the deployed-inventory verification above. [Renovate configuration](https://docs.renovatebot.com/configuration-options/)

For API access, send a GET to `/api/targets/{target}/remediation-plan` with URL-encoded `advisory` and `purl` query parameters. The dashboard exposes **Plan update** in each finding's remediation column.

### Package-manager compatibility

| Grype application identity | Renovate managers | Eligible update |
| --- | --- | --- |
| Cargo, npm | cargo, npm respectively | Existing SemVer and in-range lockfile rules |
| Composer, RubyGems | composer, bundler respectively | In-range lockfile update for the exact installed release |
| Python | pip_requirements, pep621, poetry, pipenv | Reviewed numeric pin, including pip's double-equals spelling |
| Maven coordinate | maven, gradle | Exact group and artifact from the provider's direct match, numeric version pin |
| NuGet | nuget | Case-insensitive package ID and numeric version pin |
| Go module | gomod | Exact module path and numeric version pin including Go's v prefix |

For the six additional ecosystems, both versions must be stable dotted numeric releases with an increasing value. Previews, epochs, local suffixes, conflicting fixes, dynamic Gradle dependencies and unqualified artifact names do not authorize an update. Each candidate uses an anchored exact fix filter. Renovate matches manifest pins or compatible constraints, resolves dependencies and proposes the diff. Keep its wrapper execution permissions disabled. If Gradle requires the repository wrapper to regenerate its lockfile, have the repository's trusted CI produce and verify that change before approval. Other Renovate datasources lack a corresponding verified direct application selector in this planner.

Run the offline CLI fixture below. An installed Renovate validator can additionally verify each complete self-hosted configuration. The fixture uses synthetic provider matches to exercise routing and approval binding.

```sh
python3 qualification/renovate.py target/debug/ase
python3 qualification/renovate.py target/debug/ase --validator "$(command -v renovate-config-validator)"
```

### Reproduce exposure and plan database parity

Run the fixture with a local binary. To qualify server backends, pass freshly created, empty test database profiles. The fixture seeds SQLite, copies the same rows through A.S.E.'s database transfer command, and checks each backend using the public CLI.

```sh
python3 qualification/exposure.py target/debug/ase postgres-test.toml mysql-test.toml mariadb-test.toml
```

SQLite and all seven TLS server profiles passed on December 8, 2026. The server versions were PostgreSQL 16.15, 17.12 and 18.4, MySQL 8.0.44 and 8.4.10, and MariaDB 11.4.14 and 11.8.9. Four targets contained the captured regex inventory and stored advisory reports. The replay uses a synthetic current catalog timestamp to exercise the candidate path. The repository compatibility result remained unknown. The selected package produced a review-only Renovate candidate at 1.5.5, while an absent package produced an unknown plan. The current observation was overdue on the one-day SLA. The target with a superseding OSV scan retained historical evidence and unknown SLA status. Pagination excluded the first occurrence after its cursor. Synthetic remediation episodes exercised the resolved status and a fresh SLA deadline on reopening.

### Run the scoped Renovate workflow

For a registered GitHub or GitLab repository, export a complete self-hosted
configuration on a trusted remediation runner. Use a protected runner directory
outside the checkout. This example assumes the directory already exists.

```sh
ase renovate-config --target 1 --advisory GHSA-m5pq-gvj9-9vr8 \
  --purl pkg:cargo/regex@1.5.4 > "$RUNNER_PRIVATE_DIR/config.json"
RENOVATE_CONFIG_FILE="$RUNNER_PRIVATE_DIR/config.json" renovate
```

The default config requests a full dry run. Review the scan ID, target,
candidate version and Renovate output. To authorize the workflow, repeat
the export with `--approve-scan <reviewed-scan-id>`. Use `--reviewer team:engineering` for a GitHub team or `--reviewer <username>` for a repository reviewer. The option is repeatable. Run Renovate with a
separate least-privilege bot credential scoped to that repository. The
approval dashboard issue tracks the candidate and allows a maintainer to
request its PR. Run the bot again to process the approval. Require the
repository's build, tests and dependency gate in branch protection. A
passing PR moves the plan to review. Verified resolution requires the
separate deployed evidence described above.

The export scopes Renovate to one repository, the listed managers and one advisory plan.
It disables unrelated packages, repository configuration, automatic merge,
stale branch pruning, scripts, plugins and post-upgrade commands. Use a
clean bot environment with operator-managed global configuration. Avoid
additional presets or environment overrides that broaden its permissions.
[Self-hosted Renovate configuration](https://docs.renovatebot.com/self-hosted-configuration/)

### Execute from a dedicated bot runner

The native `ase run-renovate` command compares the complete saved plan against current evidence, builds the configuration from that same result and checks the platform and repository scope. Existing Python jobs can still use `bin/ase-run-renovate` with a matching ASE binary. Install Renovate and its package tools on the dedicated runner. Supply the intended credential as `ASE_RENOVATE_TOKEN` through its secret manager. Use a trusted PATH and a runner isolated from other repositories, services and credentials. It creates a private working directory for the global configuration and child home. The child receives the scoped token and the runner's tool paths. Database credentials and ambient Renovate overrides stay out of its environment.

```sh
ase --config "$ORG_PROFILE" remediation-plan --target "$REPO_ID" \
  --advisory "$ADVISORY" --purl "$PURL" > "$RUNNER_PRIVATE_DIR/plan.json"
export ASE_RENOVATE_SCOPE=github:example-org/application
ase --config "$ORG_PROFILE" run-renovate --plan "$RUNNER_PRIVATE_DIR/plan.json"
```

Review the full dry run and load the separately authorized write credential for the same repository. To create or maintain the approval dashboard, run:

```sh
ase --config "$ORG_PROFILE" run-renovate --plan "$RUNNER_PRIVATE_DIR/plan.json" \
  --approve-scan "$REVIEWED_SCAN_ID" --reviewer "$REPOSITORY_REVIEWER"
```

After the maintainer approves the exact candidate in Renovate, repeat the approved invocation. The bot creates or updates its PR under the repository's own authorization and branch protection. A changed plan requires fresh review. Require the [reviewed fix CI gate](ci.md#require-the-reviewed-fix-in-a-candidate-commit) on that PR before deploying.

### Synchronize an existing GitHub issue

Preview the label decision locally using a registered GitHub repository target, its occurrence ID and an existing issue number. Inspect the repository, episode, and desired label state in the result.

```sh
ase sync-ticket --target 1 --occurrence 3 --issue 17
```

Add the returned `binding` marker on its own line in the intended issue's body. The marker binds that repository and issue number to the selected target, occurrence, provider, advisory and versioned package. Provision a dedicated fine-grained credential for the selected repository with Issues write permission. Load it through the secret manager as `ASE_TICKET_TOKEN` and set `ASE_TICKET_SCOPE` to the exact registered source, such as `github:example/app`. Reserve this credential for ticket synchronization within the owning organization.

```sh
ase sync-ticket --target 1 --occurrence 3 --issue 17 --apply
```

A.S.E. checks the issue number, repository, binding and issue type before editing labels. Verified resolution adds `ase:verified-resolved`. Verified reopening removes that label. An occurrence with no verified episode has an unknown decision and cannot update an issue. Repeating a completed synchronization reports `already_synchronized`. The command preserves the issue body, open or closed state, assignees and other labels. If the local episode changes during the request, the command reports the race. Run it again to reconcile. [GitHub issue labels API](https://docs.github.com/en/rest/issues/labels)

The controlled loopback fixture exercised add, retry and removal. Mismatched repositories and issue numbers, pull requests, and missing or duplicate bindings all failed before mutation. Run `cargo test --locked --bin ase ticket::` to replay it. The database parity fixture above also checks preview decisions for unresolved, resolved and reopened occurrences.

Renovate 45.23.2 accepted the generated GitHub configuration in strict
global-config validation. A local Cargo resolver trial on the same labelled
regex pair rejected the exact 1.5.4 constraint without modifying its lockfile,
then resolved 1.5.5 inside a compatible `~1.5.4` constraint. The repository's
actual constraints and CI remain part of each review.
The Cargo rule uses Renovate's `in-range-only` strategy. An out-of-range
fix requires a separate manifest change approved by the repository owner.

### Apply team remediation deadlines

A versioned profile policy supplies the organization's default and team-specific calendar-day deadlines. For example:

```toml
[remediation_sla]
version = "engineering-2026-12"
default_days = 30

[remediation_sla.owner_days]
payments = 7
```

`ase exposure --advisory <id>`, the API and the dashboard apply the active policy to the current target owner. A verified reopening starts a new deadline. Historical matches retain unknown current SLA status. A query with `--sla-days` reports a simulation and leaves the active profile intact. The report records the applied duration, policy version and calculation time.

### Reproduce public dependency lookups

On Linux, use an installed Renovate and a supported Node runtime on PATH. The opt-in fixture keeps repository credentials out of the child environment, creates temporary Git repositories and uses Renovate's local lookup mode. It checks each proposed package and version. Hosted PR creation and branch protection are separate owner acceptance steps.

```sh
python3 qualification/renovate.py target/debug/ase \
  --validator "$(command -v renovate-config-validator)" --renovate "$(command -v renovate)"
```

Renovate 45.23.2 on Node 24.22.3 selected symfony/http-foundation 6.4.29 with Composer, Flask 0.12.3 with pip, log4j-core 2.15.0 with both Maven and Gradle, Newtonsoft.Json 13.0.1 with NuGet, golang.org/x/net v0.17.0 with gomod and rack 2.2.8.1 with Bundler. The unrelated pip dependency and Go directive had no proposed changes. Strict global configuration validation passed for all eight application ecosystems. The local installation used Renovate's JavaScript regex fallback. Flask 0.12.3 was also selected from Pipfile, Poetry and PEP 621 with a uv lockfile. Lookups verified the proposed versions. Installation and regenerated artifacts remain subject to repository CI.
