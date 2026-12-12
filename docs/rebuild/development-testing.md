# Isolated development deployment and owner acceptance

Use one disposable organization, a private work directory, test destinations and a repository where the owner can authorize a test PR. Record the full candidate commit with each result. The commands below use a POSIX shell. Windows uses the same native subcommands with ase.exe and environment variables set in PowerShell.

## Build and initialize

From the reviewed checkout with the pinned Rust toolchain and a C compiler:

```sh
git rev-parse HEAD
cargo +1.100.1 build --release --locked
export PATH="$PWD/target/release:$PATH"
umask 077
DEV_DIR=$(mktemp -d)
cd "$DEV_DIR"
```

Choose one setup command. For standalone SQLite:

```sh
ase init --setup monitor.toml --driver sqlite --allow-download --enable-local-worker
```

For MariaDB 11.4 LTS, create an empty database and an organization-specific role with migration and data access to that database. Configure TLS with the database hostname in its certificate. Supply the role's connection URL through `ASE_DATABASE_URL` and set `CA_FILE` to the CA certificate. Run:

```sh
ase init --setup monitor.toml --driver mariadb --tls-ca "$CA_FILE" --allow-download --enable-local-worker
```

Both setups install the pinned Syft and Grype releases and initialize the catalog. To initialize offline, substitute `--syft-archive "$SYFT_ARCHIVE" --grype-archive "$GRYPE_ARCHIVE" --grype-cache "$CACHE"` for the download option. For a webhook at setup time, append `--notification-host "$TEST_WEBHOOK_HOST" --notification-owner platform` and supply its HTTPS URL as `ASE_NOTIFICATION_URL` to the delivery worker. Keep endpoint secrets outside the profile. [Provider setup](local-providers.md) · [MariaDB setup and TLS](mysql-inventory.md)

```sh
export ASE_CONFIG="$PWD/monitor.toml"
ase provider list
ase provider verify syft
ase provider verify grype
ase doctor
```

Expect a fresh instance to report zero targets. In a second terminal, load the same absolute profile and database environment, set `ASE_API_TOKEN` to an independently generated secret, and run `ase serve`. Open the printed loopback address and enter the token. Run workers separately so each process only receives its own credentials.

## Register sources and monitor

Set `APP_DIR` to a trusted local checkout. Replace the repository example with the exact private development repository. Capture each ID returned by registration.

```sh
ase add "$APP_DIR" --owner platform --monitor-local
ase start --once
ase add nginx --version 1.28.0 --owner platform
export ASE_SOURCE_SCOPE=github:example-org/application
ase add "$ASE_SOURCE_SCOPE" --owner platform
ase targets
```

Load a read-only repository credential as documented for the host. Use `REPO_ID` for its numeric target ID. A declared infrastructure version records inventory. Consult coverage for the actual advisory selectors available for that technology.

```sh
ase discover --target "$REPO_ID" --allow-source-lookup --trusted-source
ase inventory --target "$REPO_ID"
ase coverage --target "$REPO_ID"
ase schedule set --target "$REPO_ID" --every-seconds 3600 --refresh-inventory --allow-source-lookup
ase start --once --refresh-source "$ASE_SOURCE_SCOPE" --trusted-local-providers
ase schedule show --target "$REPO_ID"
```

Run the same worker without `--once` for continuous monitoring. Use the authenticated dashboard to check last refresh, owner, schedule state and findings. To exercise delivery, select a saved evaluation ID, configure the named test destination, and check both sender and receiver.

```sh
ase notify enqueue --evaluation "$EVAL_ID" --destination security
ase notify deliver --destination security --allow-notification-delivery
ase notify status --evaluation "$EVAL_ID"
```

[Private source credentials and OCI registration](discovery-sources.md) · [Slack, Teams, email, webhook and priority routes](notifications.md)

## Detect, remediate and reopen

Use the affected and fixed SBOMs from the same labelled test deployment. The application workflow below uses a current Grype catalog for the repository plan and OSV for verified application remediation. The OSV steps send eligible package identifiers or advisory identifiers to their providers. Use approved fixture inputs.

```sh
ase import "$AFFECTED_SBOM" --target "$REPO_ID" --context deployed
ase scan --target "$REPO_ID" --provider grype --trusted-provider-data
ase remediation-plan --target "$REPO_ID" --advisory "$ADVISORY" --purl "$PURL"
ase scan --target "$REPO_ID" --allow-provider-upload
ase evaluate --target "$REPO_ID" --allow-advisory-lookup
ase lifecycle --target "$REPO_ID"
ase exposure --advisory "$ADVISORY"
```

Choose the occurrence for the OSV assessment. For a registered GitHub or GitLab repository, review the full Renovate dry run on a disposable, isolated bot runner. Bind its write identity to that repository. Review the exact package, candidate, manager and file edits, authorize the reviewed scan, have the maintainer approve the dashboard item and rerun Renovate. Require the protected commit comparison with `--verify-remediation` and the project tests before merging in the development repository. Inspect the resulting lockfile and capture the inventory independently after deployment. [Scoped bot runner](remediation.md#execute-from-a-dedicated-bot-runner) · [Issue binding](remediation.md#synchronize-an-existing-github-issue) · [CI configuration and SARIF](ci.md)

```sh
ase import "$FIXED_SBOM" --target "$REPO_ID" --context deployed
ase scan --target "$REPO_ID" --allow-provider-upload
ase remediate --target "$REPO_ID" --occurrence "$OCCURRENCE" --allow-advisory-lookup
ase remediation-history --target "$REPO_ID" --occurrence "$OCCURRENCE"
```

Roll back the test deployment, capture its affected inventory again and repeat the deployed import, OSV scan and evaluation. Check history for a reopened episode, the new SLA deadline and the bound issue label decision. Verify a declared-only rollback leaves the deployed episode unchanged. The Debian offline test and eight application fixture identities are in the [remediation guide](remediation.md).

## Check access and recover

Deploy each test organization under its own service identity, database, profile and credentials. Configure teams and project grants in the organization account directory. Restart the API after changing credentials or grants. Log in separately as operator, instance auditor and project auditor. Review access grants, dependency paths, risk history and the audit journal. Attempt a write as each auditor and a cross-organization read with an otherwise valid token. Expect HTTP 403 on the auditor writes and 401 on a foreign token. Retain the denied and permitted event IDs. Test the OIDC operator and auditor groups through their respective gateways. [Organization provisioning and team file](organization-deployment.md) · [OIDC setup and group tests](oidc-gateway.md) · [Reviewed policy configuration](v3-risk-evidence.md)

```sh
ase audit
ase risk-history --target "$REPO_ID"
ase doctor
```

Pause schedules, stop API and worker writers, and retain the profile, pins and credential references with the database backup. For SQLite or a portable copy, prepare a second profile naming a new, empty database. Restore and verify with the same executable.

```sh
ase --config "$ASE_CONFIG" migrate-database --to-config "$RESTORE_PROFILE"
ase --config "$ASE_CONFIG" migrate-database --to-config "$RESTORE_PROFILE" --verify-only
ase --config "$RESTORE_PROFILE" doctor
```

For a MariaDB disaster-recovery rehearsal, take a vendor-native dump, restore into a fresh database and compare the application manifest. Test inventory, schedules and audit history before resuming a single worker. [MariaDB backup and restore commands](server-backup.md) · [Transfer recovery](database-transfer.md)

If a provider check fails, inspect its executable pin and catalog age. For an idle target, inspect its schedule, worker permissions and exact source scope. For missing findings, inspect coverage, selected observation and provider timestamps. For delivery failures inspect per-destination status, hostname and retry time. For a denied dashboard operation check the session role, team grants and gateway origin. [Operational diagnostics](operational-health.md)

To uninstall the foreground setup, stop the API and worker with Ctrl+C, revoke the development credentials and remove the candidate directory from PATH. If a service was installed, disable its startup registration using the platform instructions. Verify the backup in a separate database before retiring any data. After stopping the service and verifying the restore, remove the development binary and its service registration. Keep the profile, database and export under the owner's retention policy. [Platform worker management](monitoring.md)

## Owner acceptance checklist

Record commit, operator, date, environment, expected and observed result, and private evidence reference per row. Mark a failed check open.

Use the [engineering completion matrix](engineering-completion.md) for candidate qualification and the exact owner-controlled receipts. For optional local evidence review, the [package behavior guide](package-behavior.md) shows how to inspect saved static and dynamic provider reports.

- [ ] Test a real private repository and digest-pinned registry image with known components. Record immutable source IDs and coverage.
- [ ] Receive one synthetic delivery at each approved Slack, Teams, SMTP and HTTPS destination. Verify inbox receipt, retry identity and worker restart.
- [ ] Approve a scoped dependency update in a development repository, review its actual diff and protected CI, deploy, resolve, roll back, reopen and reconcile the bound ticket. Record the PR, CI run, deployed observation IDs, SLA and ticket evidence.
- [ ] Verify two organization deployments, service accounts, team membership changes, OIDC operator and auditor sessions, denied writes, cross-organization denials and evidence export verification.
- [ ] Review risk, reachability, provenance, license and lifecycle decisions against known fixtures. Record unsupported evidence. Complete licensed competitor comparisons where authorized.
- [ ] Restore the target database, rotate test credentials and verify worker recovery in the owner's network and OS environment.
- [ ] Arrange independent specialist acceptance where required; retain the reviewed scope and disposition (O8).
- [ ] For production acceptance, retain and sign the exact candidate on all five native targets, verify signatures independently and record the owner's decision. Public distribution is a separate decision.

Development testing can begin with the controlled fixtures and disposable profiles. The V2 product incorporates both qualified internal V2 and V3 engineering milestones; consult the [engineering completion matrix](engineering-completion.md) for the exact candidate and remaining owner acceptance. Production acceptance requires the owner evidence above and the [release verification procedure](release.md). Detailed receipts for the original V2 actions are in the [V2 checklist](v2-owner-acceptance.md).
