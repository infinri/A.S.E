# Notification routing and delivery

A.S.E. can queue a saved advisory evaluation for multiple named destinations.
Each destination gets its own durable delivery row, lease, next retry time,
and terminal result. Re-enqueuing the same evaluation and destination
returns the existing delivery ID. Endpoint URLs and credentials are read
from the local worker environment at delivery time.

Configure approved HTTPS endpoints by exact hostname.

```toml
[notifications.security]
provider = "slack"
endpoint_env = "ASE_SECURITY_SLACK_WEBHOOK"
allowed_host = "hooks.slack.com"

[notifications.audit]
provider = "webhook"
endpoint_env = "ASE_AUDIT_WEBHOOK"
allowed_host = "notifications.example.org"
```

Use `provider = "teams"` for an approved Teams Workflows webhook that accepts
an Adaptive Card. Specify its actual workflow hostname in `allowed_host`.
Keep each configured destination ID attached to one logical recipient when
rotating credentials. The worker accepts HTTPS on port 443, matches the
configured hostname exactly, and disables redirects.
[Slack incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) ·
[Teams Workflows webhooks](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook)

```sh
ase --config ase.toml notify enqueue --evaluation 42 --destination security --destination audit
ase --config ase.toml notify deliver --destination security --destination audit --allow-notification-delivery
ase --config ase.toml notify status --evaluation 42
```

The outbound payload identifies the target and evaluation. Failed or missing
destination configuration leaves its rows waiting while other approved routes
can still send. Webhook timeouts, rate limits, and temporary HTTP errors can
retry with a capped backoff and bounded Retry-After. Each delivery allows up
to five attempts. Status distinguishes acceptance by the endpoint from
retryable or terminal failures. A worker crash after remote acceptance can
still lead to a duplicate. The idempotency key stays stable across retries
for recipients that support it.

## Automatic routing

Set an exact owner key that matches the target's `--owner` value. P1 sends to
the `p1` list. P0 sends to both lists, with an overlapping destination receiving
one delivery. Scheduled evaluations use the existing urgent priority policy.

```toml
[notification_routes.platform]
p1 = ["security"]
p0 = ["audit"]
```

```sh
ase --config ase.toml run-due --allow-advisory-lookup --allow-provider-upload
ase --config ase.toml notify deliver --destination security --destination audit --allow-notification-delivery
```

Run the evaluation and delivery commands periodically under an external
scheduler. The package upload flag enables rematching for schedules that
already authorize the current inventory observation. Routing commits alongside
the new evaluation and queues at most one message per destination for that
evaluation. Each exact provider occurrence and destination retains its highest
queued priority. A repeated P1 or P0 is quiet, while P1 to P0 queues an
escalation. An unknown assessment or lack of a current match retains the
saved priority. The first scheduled evaluation after owner routing is
configured can send alerts for existing urgent occurrences. Targets with
no matching owner route and manual evaluations can still be queued explicitly.

Tests cover the local HTTP contract with an inert receiver, typed Slack and
Teams payloads, blocked destinations, redacted configuration errors, durable
retries, and lease recovery. Hosted channel delivery remains open.

```sh
cargo test --locked notify::tests
cargo test --locked store::notifications::tests
cargo test --locked --test cli notification
cargo test --locked scheduled_evaluations_route_once_per_destination_and_escalate
```

## Email over a verified SMTP relay

Configure one recipient per destination so each mailbox has independent
delivery and retry state. Use separate destination names for separate
mailboxes.

```toml
[notifications.triage_mail]
provider = "email"
smtp_host = "smtp.example.org"
tls = "starttls"
from = "ase@example.org"
to = "triage@example.org"
username_env = "ASE_SMTP_USERNAME"
password_env = "ASE_SMTP_PASSWORD"
```

The worker loads SMTP credentials from its environment. Use
`tls = "implicit"` for port 465 or `tls = "starttls"` for mandatory
STARTTLS on port 587. Both modes verify the certificate against the
configured relay hostname and use the system trust store. A connection
that cannot upgrade stops before authentication or message submission.
[Lettre SMTP TLS modes](https://docs.rs/lettre/0.11.25/lettre/transport/smtp/struct.AsyncSmtpTransport.html)

The same `notify enqueue`, `notify deliver`, and `notify status` commands
work with email destinations. SMTP 4xx and transport errors retry with
bounded backoff, and definitive SMTP 5xx responses record terminal failure.
Acceptance by the relay records the delivery as delivered. The saved
delivery key determines a stable Message-ID across retries. SMTP relay
acceptance can be followed by delivery to the inbox, filtering or a
bounce. A worker interruption around relay acceptance can cause a duplicate.

```sh
cargo test --locked notify::email::tests
cargo test --locked --test cli notification
```

The loopback fixture checks SMTP acceptance, temporary and permanent error
classification, stable Message-ID, and rejection when the relay omits
STARTTLS. The CLI fixture confirms missing credentials leave the configured
email route queued without consuming an attempt. Hosted SMTP and inbox
delivery still require qualification.

## Time-bound exceptions

Use the occurrence ID from `ase lifecycle --target 1` to grant an exception.
The actor is an operator-supplied audit label. Access to these commands follows
the local database permissions.

```sh
ase exception grant --target 1 --occurrence 42 --for-seconds 86400 --actor platform --reason "Scheduled upgrade"
ase exception list --target 1 --occurrence 42
ase exception revoke --target 1 --exception 7 --actor platform --reason "Upgrade window complete"
```

Grant duration can be up to 365 days. Use the exception ID returned by
`grant` for revocation. The lifecycle view exposes the active exception ID and
its Unix expiry while it is in effect. Expiration follows the database clock
and requires no background cleanup. History records granted, expired and
revoked exceptions.

An active exception suppresses new automatic deliveries for that exact
occurrence. An urgent evaluation can still create deliveries for other
occurrences on the target. Queued deliveries retain their original retry
state. Explicit manual enqueue remains available. A subsequent scheduled
evaluation can queue a priority first reached during a now-expired or revoked
exception. Previously queued priorities retain their deduplication watermark.

## Hosted delivery acceptance

Use owned test channels, a disposable inbox, and a test HTTPS endpoint.
Use a local test database and a synthetic saved evaluation so the run
cannot disclose an actual customer inventory or page a production team.

1. Configure one named destination each for Slack, Teams Workflows, SMTP
   and generic HTTPS. Export their endpoint or credential variables to
   the worker using a private local procedure.
2. Queue the synthetic evaluation to all four destinations. Run
   `notify deliver` with all four explicit destinations and
   `--allow-notification-delivery`. Compare `notify status --evaluation`
   with receipt in each channel or inbox. Record run time, provider,
   delivery ID, attempt count and receiver-side evidence with secrets
   and recipient details redacted.
3. Configure the owned HTTPS endpoint to return 429 with a short
   `Retry-After`, then accept a retry. Confirm the other destinations are
   delivered once and only the HTTPS row is reclaimed after its due time.
   On the HTTPS receiver, compare the two `Idempotency-Key` values.
4. Verify recovery by restarting the worker between attempts. Use the
   local lease recovery tests to reproduce an interrupted claim, and
   record independently any hosted receiver acceptance before a worker
   interruption. SMTP acceptance by a relay and inbox receipt are
   separate checks.

For Slack, a retry can create another message if Slack posted the alert before
A.S.E. recorded the response. Slack's incoming webhook contract does not
document deduplication using `Idempotency-Key`. Compare the scan and evaluation
IDs when alerts repeat. [Slack incoming webhook documentation](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)

Local fixtures validate request contracts and retry behavior. Hosted
delivery qualification needs access to those destinations.

For a four-receiver hosted run, use the security, audit and triage_mail
configuration examples above with your approved test endpoints. Add the
Teams Workflows destination below, using the exact HTTPS hostname from
the issued URL. Load the three webhook URLs into the process environment
through the operator's secret manager. SMTP uses its two separately named
credential variables. Keep credential values out of the receipt record.

```toml
[notifications.teams_test]
provider = "teams"
endpoint_env = "ASE_TEST_TEAMS_WEBHOOK"
allowed_host = "replace-with-issued-workflow-host.example"
```

With a saved evaluation from the synthetic target selected, use:

```sh
ase --config test.toml notify enqueue --evaluation "$EVAL" --destination security --destination teams_test --destination audit --destination triage_mail
ase --config test.toml notify deliver --destination security --destination teams_test --destination audit --destination triage_mail --allow-notification-delivery
ase --config test.toml notify status --evaluation "$EVAL"
```

Record each receiver timestamp, matching evaluation, final outbox state
and attempt count. Repeat enqueue for the same evaluation and destinations
and confirm the same delivery IDs. Preserve the webhook request key and
SMTP Message-ID only in the private qualification record. Repeat the
controlled retry and restart procedure above before marking hosted
acceptance complete.

## Reproduce local four-destination delivery

Run on Linux with Docker and an A.S.E. binary compatible with the container. The process needs Python 3 and OpenSSL. The isolated container maps every receiver to loopback, creates a temporary test CA and generates a synthetic evaluation. The fixture checks the Slack response body, Teams Adaptive Card, SMTP envelope and Message-ID, and the generic webhook payload. It compares outbox states and receiver records across a 429 retry. It then kills a sender between receiver acceptance and acknowledgement, waits for the lease to expire, and checks the duplicate has the original idempotency key.

```sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  --add-host hooks.slack.com:127.0.0.1 --add-host teams.test:127.0.0.1 \
  --add-host audit.test:127.0.0.1 --add-host smtp.test:127.0.0.1 \
  -v "$PWD/target/debug/ase:/ase:ro" -v "$PWD/qualification/notification_delivery.py:/fixture.py:ro" \
  mcr.microsoft.com/playwright/python:v1.51.0-noble python3 /fixture.py /ase
```

Pass `--interrupt slack` to exercise the recovery window with the local Slack
receiver. The fixture records both requests and compares their payloads and
idempotency keys.

All four synthetic receipts passed on Linux. Hosted acceptance still needs the Slack incoming webhook for a test channel, Teams workflow URL and hostname for a test channel, a verified SMTP relay account and access to the recipient inbox, and a controlled HTTPS endpoint with request logs and a configurable 429 response. Use the hosted procedure above and retain redacted receiver timestamps and delivery identifiers.

## Finding context and ticket handoff

Slack advisory alerts explain who should review the findings and what to do.
They show raw vulnerability matches by severity and count distinct critical
advisories and identified packages separately. A dependency match can require
technical review before anyone can determine whether a live system is affected.

The Slack alert compares distinct advisories with the previous saved assessment
for the same project, scanner, inventory origin, and inventory context. Newly
detected means absent from that previous assessment, so it can include a
returning advisory. A first assessment establishes the comparison baseline.
The dashboard report displays the scan and evaluation IDs.

Set the dashboard base URL on the Slack destination:

```toml
dashboard_base_url = "https://audit.example.com/"
```

**Review critical findings** opens only the critical matches from the saved
evaluation. **View technical report** opens the full evaluation, including
advisories, versions, dependency paths, occurrences, and reported fixes. The
links open the dashboard in read-only mode. Anyone who can reach the dashboard
address can read its findings.

For automatic Slack delivery after a scheduled Grype scan with matches, set
`grype_summary = ["security"]` in the owner's notification route. Replace
`security` with the configured Slack destination name. This route sends
assessment summaries. Slack keeps package and advisory details in the
dashboard even if the destination has `include_findings = true`.

For Teams and generic HTTPS destinations, `include_findings = true` enables
the existing bounded sample with advisory, package, published fix and dependency
path when available. Review the destination's data access before enabling it.

A ticket relay can consume the generic HTTPS payload and use
`Idempotency-Key` to deduplicate delivery retries. Use a separate persisted
ticket key for the complete advisory occurrence, including the ASE
installation, target, provider, and package identity. Fetch and validate
the full scoped finding before creating a ticket. Treat each item's priority
separately because an evaluation-level priority applies to the delivery.

| Tracker | Mapping for an approved relay |
| --- | --- |
| GitHub Issues | Bind the issue to an ASE occurrence and use the existing `sync-ticket` workflow for its verified-remediation label. |
| Jira | Map owner to project, advisory and package to summary, and the saved evaluation to a linked reference. |
| Linear | Map owner to team, advisory and package to title, and the saved evaluation to a linked reference. |

Only change ticket state after checking for a verified remediation or
reopening episode. Preserve detection, ownership, fix evidence, deployment
identity and timestamps for audit. A missing finding or failed scan supplies
no closure evidence. Jira and Linear mappings are for an external relay.

## Scheduled native ticket reconciliation

Run `ase --config PROFILE sync-tickets` directly from the Rust binary
after the ASE worker or from a timer. Use one private state database and
one route file per scheduled tracker destination. The command reads exact
P0/P1 occurrence routing evidence saved for a target and an existing
notification destination. Select a destination that receives only P0 if
you want P0-only tickets. The command reads the configured ASE database
in pages of 100 and rechecks each selected occurrence before reconciliation.
This works with SQLite, PostgreSQL, MySQL and MariaDB.

Existing jobs can use the Python launcher `bin/ase-sync-tickets` with
`--profile` and `--ase` pointing to the updated binary. Keep the installation
UUID, tracker scope, route and state file unchanged during migration.
Stop the old job before enabling the new schedule. The singular
`sync-ticket` command manages a GitHub label on one existing issue.

Example route for GitHub Issues:

```toml
installation = "a06f3353-68e8-4d9f-b97e-066a702f23c0"
target = 1
destination = "security"
provider = "github"
repository = "example/security-triage"
p0_label = "priority: high"
token_env = "ASE_GITHUB_TICKET_TOKEN"
```

Assign your own stable UUID to the installation. Use a dedicated token
with write access for issues in the configured repository. The optional
`p0_label` must name an existing label. For Jira Cloud,
replace the provider-specific fields with the following:

```toml
provider = "jira"
host = "example.atlassian.net"
project = "SEC"
issue_type = "10001"
p0_priority = "1"
closed_transition = "31"
reopened_transition = "41"
closed_state = "10003"
reopened_state = "10000"
user_env = "ASE_JIRA_TICKET_EMAIL"
token_env = "ASE_JIRA_TICKET_TOKEN"
```

Use the actual issue type, optional P0 priority, transition and status IDs from the project
workflow. The configured transition must be available from the issue's
current status and lead to the configured destination status. For Linear,
use a dedicated personal API key allowed to create and update issues on
the selected team:

```toml
provider = "linear"
team = "11111111-1111-4111-8111-111111111111"
closed_state = "22222222-2222-4222-8222-222222222222"
reopened_state = "33333333-3333-4333-8333-333333333333"
token_env = "ASE_LINEAR_TICKET_TOKEN"
```

Use the actual Linear team and workflow state UUIDs. New Linear P0 issues
use Urgent priority and P1 issues use High. The command rejects
redirects and validates ticket identity and the ASE binding before it
changes state.

```sh
install -d -m 700 /path/to/private/tickets
ase --config /path/to/ase.toml sync-tickets \
  --route /path/to/tickets.toml --state /path/to/private/tickets/state.db
```

Preview makes no tracker calls and requires no tracker credentials. Add
`--apply` to create or synchronize issues, then schedule that same command.
Creation requires an observed routed occurrence without an active
exception. The command closes or reopens an existing bound issue only
when ASE supplies a new verified remediation episode. The command preserves
operator priority changes on existing issues. A skipped or
incomplete scan never closes a ticket. Each status change is confirmed
against the provider and applied once per episode and lifecycle state.

Keep the state database in backups. If a create response is lost, the
database retains a reservation and blocks another create. Find the issue
by the emitted binding marker and adopt it with
`--apply --adopt OCCURRENCE_ID REMOTE_ID`. The command checks its repository,
project or team and exact binding before adopting it. If the tracker
never created an issue, an operator must first confirm that in the
tracker and reconcile the reservation in the private state database.

### Diagnosing delivery failures

Each worker attempt includes its queue (`kind`), target ID, delivery ID,
destination name and attempt number. IDs are local to each queue.
`retryable_failure` means a retry was scheduled. `attempts_exhausted`
means the last retry failed. `lease_lost` means the worker could no longer
record a result. Check the receiver before replaying a delivery.

In `ase doctor`, the counters under `operations.notifications` describe
advisory deliveries. The separate `package_behavior_issues` list shows up
to 20 package deliveries by descending ID with failed state, scheduled retry
or expired lease. Any of these degrades health. Inspect the evidence using
`ase package-behavior-review show --evidence ID`. A delivery worker can
retire an expired fifth attempt even after the route has been removed.
