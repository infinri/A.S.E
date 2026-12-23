# A.S.E. V2 operator manual

Use this manual after [installation and first scan](getting-started.md). Run the
examples with the intended ASE profile selected. Replace target ID `1` and
evaluation ID `42` with the values for your installation.

## Choose an operating profile

| Profile | Components | When to use it |
| --- | --- | --- |
| Local native | ASE worker, SQLite, verified providers, optional loopback dashboard | One operator or an isolated evaluation |
| Linux Compose | Setup container, worker, loopback dashboard, persistent SQLite directory | A Linux host with Docker Compose |
| Server database | ASE services, dedicated PostgreSQL, MySQL or MariaDB database, verified TLS | Central operations and database-managed recovery |
| Organization deployment | Separate service identity, profile and database per organization, with optional OIDC gateway | Shared hosts with separately scoped organizations |

Follow the [native or Compose installation guide](getting-started.md),
[server profile guide](rebuild/monitoring.md) or
[organization deployment guide](rebuild/organization-deployment.md).

## Daily checks

```sh
ase doctor
ase targets
ase schedule show --target 1
ase findings --target 1 --provider grype
ase lifecycle --target 1
```

Check that inventory and advisory evidence correspond to the intended target
and current observation. A source repository upload describes the build input
or supplied inventory. Verification of a deployed fix requires evidence bound
to the actual deployment. Review unsupported components and stale or absent
catalog evidence before deciding that an application is clear.
[Inventory coverage](rebuild/technology-coverage.md) ·
[Dashboard and API](rebuild/monitoring.md)

## Change ownership, pause or purge a project

Use `ase assign-owner --target 1 --owner platform` to change who receives
routed alerts. Use `ase schedule pause --target 1` to stop new scheduled
assessments and keep the project and its history. Check both with `ase targets` and
`ase schedule show --target 1`.

To permanently remove a project, verify the organization profile and the
project ID in `ase targets`. Stop the assessment and delivery workers and
quiesce other writers for the instance. Verify the applicable backup under
your retention policy. As an operator, open **Monitoring > Projects** and
select the project. Under **Permanently delete project**, enter the displayed
project ID and submit. In a shell, supply the same numeric ID in both CLI
arguments.

```sh
ase --config /absolute/path/to/ase.toml purge-project --target 1 --confirm 1
```

The purge deletes the registration, schedules, inventory, findings, queued
deliveries and other project-owned records from the active A.S.E. database.
If the purge reports in-flight work, wait for the existing leases to expire
before retrying with the workers stopped.
The organization retains a receipt with the target ID, actor and timestamp,
its mutation history, and shared records used by other projects. Check `ase targets`
to verify removal before restarting workers. Update external enrollment or
configuration that would register the source again. A later registration
gets a new ID and requires new scoped grants.

Manage old backups, exports, delivered alerts and external ticket state
under the applicable retention policy. Restoring a backup taken before the
purge can restore the project and its historical records.
[SQLite backup](getting-started.md#back-up-recover-and-uninstall) ·
[Server backup and restore](rebuild/server-backup.md)

## Triage, fix and verify

1. Inspect the advisory, affected package, inventory source and available dependency path. Assign an owner and record any approved exception with an expiry.
2. Review the provider-backed fix and dependency change. Run the repository's tests and the approved ASE CI check before rollout.
3. After deployment, collect fresh inventory for that deployment and follow the provider-specific verification procedure. For a rollback, collect new deployed evidence again so ASE can evaluate whether the finding should reopen.

```mermaid
flowchart TD
    Finding["Observed finding"] --> Review["Owner reviews fix"]
    Review --> Deploy["Approved rollout"]
    Deploy --> Evidence["Collect deployed inventory"]
    Evidence --> Verify{"Does the evidence verify the fix?"}
    Verify -->|Yes| Resolved["Verified resolution"]
    Verify -->|Insufficient| Pending["Retain finding and review coverage"]
    Resolved --> Rollback{"Affected deployment returns?"}
    Rollback -->|Verified| Reopen["Reopen finding"]
```

[Remediation and rollback verification](rebuild/remediation.md) ·
[Dependency graphs](rebuild/dependency-graph.md) ·
[CI checks and SBOM publishing](rebuild/ci.md)

## Alerts and tickets

Configure named destinations and owner routes, then opt in to delivery from the
worker. Check individual delivery receipts with `ase notify status --evaluation 42`.
Slack, Teams and HTTPS destinations can include a sample of the saved finding
context when explicitly enabled. Review what that destination is allowed to see.

For GitHub Issues, Jira Cloud or Linear, preview the native
`ase sync-tickets` command against the intended target and route before scheduling
it with write credentials. Ticket closure or reopening follows ASE's verified
remediation evidence. Retain the private ticket state database alongside the
ASE recovery data. [Routing, retry and tracker setup](rebuild/notifications.md)

## Troubleshoot and recover

| Symptom | First check |
| --- | --- |
| Target has no recent scan | Confirm worker health, due schedule, mounted source path and provider verification. |
| Finding has unknown coverage | Check whether the exact package identity and source or deployment context were captured. |
| Alert is queued | Verify the worker selected that destination and check `notify status` for retries or terminal failures. |
| A ticket create has an uncertain outcome | Use its binding marker to check the exact tracker destination and follow the verified adoption procedure. |
| Dashboard cannot connect | Verify that `ase serve` is running on the expected loopback port. For machine API requests, verify that the bearer token belongs to this instance. |
| Upgrade or database failure | Stop writers and restore into a separate environment before resuming work. |

Before upgrading, keep the verified previous binary, private profile and a
restorable backup. Validate the recovered target list and health, and
reconcile schedules and ticket state before restarting outbound delivery.
[SQLite recovery](getting-started.md#back-up-recover-and-uninstall) ·
[Server backup and restore](rebuild/server-backup.md) ·
[Signed upgrade and rollback](rebuild/release.md)
