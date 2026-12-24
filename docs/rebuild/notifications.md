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
For Slack, Teams and security email, set `dashboard_base_url` on the destination when its
audience is approved to receive authenticated record links. Use an HTTPS root
URL or a loopback HTTP URL for a local test. The dashboard verifies each
recipient’s access to the linked project.
Without a dashboard URL, use the project and saved record references in the
message to locate the evidence after sign-in. Assessment and evidence links
open the full saved results when the message shows a preview.
Keep each configured destination ID attached to one logical recipient when
rotating credentials. The worker accepts HTTPS on port 443, matches the
configured hostname exactly, and disables redirects.
[Slack incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) ·
[Teams Workflows webhooks](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook)

In **Your Apps**, select the Slack app that owns the configured incoming
webhook. In **Basic Information → Display Information**, set the display name
to **A.S.E. Security Intelligence**, upload the [512 × 512 Infinri ram](../../dashboard/infinri-ram.png)
as the app icon, and save. Use **Incoming Webhooks** to confirm the isolated
test channel before sending an acceptance message. Incoming webhooks inherit
their app identity. [Slack Your Apps](https://api.slack.com/apps) · [Slack app display settings](https://docs.slack.dev/surfaces/app-home/#using-the-about-tab)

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
ase --config ase.toml start --allow-advisory-lookup --allow-provider-upload \
  --deliver-to security --deliver-to audit
```

The foreground worker evaluates due schedules and sends to the selected
destinations. The package upload flag enables rematching for schedules that
already authorize the current inventory observation. Routing commits alongside
the new evaluation and queues at most one message per destination for that
evaluation. Each exact provider occurrence and destination retains its highest
queued priority. A destination can receive an alert for its first eligible
disclosure, a P1 to P0 escalation, a changed known severity, a newly
available published fix, or a verified reopening. Severity and fix changes
must still meet the destination's urgent threshold. An unknown assessment
or lack of a current match retains the saved priority and disclosure state.
A newly configured route can send an initial alert for existing eligible
occurrences. Targets with no matching owner route and manual evaluations
can still be queued explicitly.

On upgrade, existing OSV urgent-priority watermarks still suppress repeat
disclosure. The first eligible assessment seeds the severity and fix
baseline for those older watermarks.

Tests cover the local HTTP contract with an inert receiver, typed Slack and
Teams payloads, blocked destinations, redacted configuration errors, durable
retries, and lease recovery. Hosted channel delivery remains open.

```sh
cargo test --locked notify::tests
cargo test --locked store::notifications::tests
cargo test --locked --test cli notification
cargo test --locked scheduled_evaluations_route_once_per_destination_and_escalate
```

## Slack summaries for scheduled Grype scans

In the dashboard, open **Notifications** and expand **Owner routing**.
Select **Grype scan summaries** for the target owner, or set the route in
the profile:

```toml
[notification_routes.platform]
grype_summary = ["security"]
```

Set `security` to a configured Slack destination and run the worker with
`ase start --deliver-to security`. Set `dashboard_base_url` on that destination
to the dashboard URL Slack recipients can open, such as
`https://ase.example.org/` or `https://ase.example.org/?sso=1` behind the
existing SSO gateway. HTTP is accepted for a loopback dashboard. Links
carry project, evaluation, and finding IDs. The dashboard applies the
same authentication and project grants as the inventory and lifecycle views.

A scheduled Grype evaluation queues at most one Block Kit alert per
project and selected destination when it finds a new provider finding, a changed
known severity, a newly available verified fixed version, or a verified
reopening. The Slack message shows a plain-language recommendation, severity
totals for findings requiring review, and what changed since the previous comparable
assessment. **Review critical findings** opens critical matches requiring review, and
**View technical report** opens all matches for that exact evaluation.
Package coordinates, paths, fixes and individual evidence are available in
the authenticated dashboard. Conflicting provider evidence prompts a
publisher check before an update is approved. Reused scans and fresh
assessments with unchanged findings stay quiet.

Advisory, package behavior and verified remediation Slack notifications
use the same concise layout. Each links to the saved evidence for that
notification when `dashboard_base_url` is configured. OSV publication
timestamps distinguish advisories published since the previous comparable
assessment from older advisories newly detected in the project. Missing
timestamps and assessments without a comparable baseline leave publication
timing unverified. Grype detection does not establish a publication date.

Dependency scope and observation context are separate from severity.
Production exposure requires deployment and usage evidence. Explicit
development and build dependencies remain reviewable. A match supported
only by a lockfile in a recognized test-fixture directory stays visible in
the dashboard and does not trigger a scheduled advisory notification on its
own. Example and vendored lockfiles with unconfirmed usage remain
reviewable with unknown applicability.

The network-disabled `qualification/slack_grype_triage.py` fixture
captures and renders the actual webhook payload with a loopback receiver.
It checks both report links and the finding endpoint with operator,
project-scoped, and anonymous requests.

## Verified remediation confirmations

Select **Verified remediations** in **Owner routing**, or add the
`verified_remediation` list to the target owner's profile route. Any existing
Slack, Teams, HTTPS webhook, or email destination can receive confirmations.

```toml
[notification_routes.platform]
p1 = ["security"]
verified_remediation = ["security", "service-owners"]
```

A successful `ase remediate` queues one confirmation per destination for
the newly verified resolution episode. Routing uses the profile of the
verification command. A clean scan, a published fix, or a failed
verification provides no confirmation. Existing remediation records are
not backfilled when the route is enabled. If a finding reopens, a later
successful verification can queue another confirmation with its own
remediation ID and delivery key.

The normal delivery worker sends confirmations with the same retry policy as
other advisory notifications. Use `ase notify status --evaluation ID` with
the affected assessment ID to see the confirmation's `remediation_id`.
HTTPS webhooks use event type `ase.remediation.verified`. With
`include_findings = true`, HTTP destinations also receive the advisory
and affected and verified fixed package selectors. Email includes the
target, remediation, and affected assessment IDs.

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
# Optional authenticated record links for this recipient
dashboard_base_url = "https://ase.example.org/"
```

The worker loads SMTP credentials from its environment. Use
`tls = "implicit"` for port 465 or `tls = "starttls"` for mandatory
STARTTLS on port 587. Both modes verify the certificate against the
configured relay hostname and use the system trust store. A connection
that cannot upgrade stops before authentication or message submission.
[Lettre SMTP TLS modes](https://docs.rs/lettre/0.11.25/lettre/transport/smtp/struct.AsyncSmtpTransport.html)

The same `notify enqueue`, `notify deliver`, and `notify status` commands
work with email destinations. The HTML and plain-text bodies use the same
record scope. Package-level details are available after dashboard sign-in.
SMTP 4xx and transport errors retry with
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
occurrence. The evaluation can still create deliveries for other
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
records through their evidence links when alerts repeat. [Slack incoming webhook documentation](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)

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
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  --add-host hooks.slack.com:127.0.0.1 --add-host teams.test:127.0.0.1 \
  --add-host audit.test:127.0.0.1 --add-host smtp.test:127.0.0.1 \
  --add-host api.osv.dev:127.0.0.1 --add-host api.first.org:127.0.0.1 --add-host www.cisa.gov:127.0.0.1 \
  -v "$PWD/target/debug/ase:/ase:ro" -v "$PWD/qualification/notification_delivery.py:/fixture.py:ro" \
  mcr.microsoft.com/playwright/python:v1.51.0-noble python3 /fixture.py /ase
```

Pass `--interrupt slack` to exercise the recovery window with the local Slack
receiver. The fixture records both requests and compares their payloads and
idempotency keys.

Pass `--recovery-only` to check browser account recovery when the local SMTP
relay refuses the first message and accepts a retry. Both requests return the
same account-neutral response.

All four synthetic receipts passed on Linux. Hosted acceptance still needs the Slack incoming webhook for a test channel, Teams workflow URL and hostname for a test channel, a verified SMTP relay account and access to the recipient inbox, and a controlled HTTPS endpoint with request logs and a configurable 429 response. Use the hosted procedure above and retain redacted receiver timestamps and delivery identifiers.

## Finding context and ticket handoff

Set `include_findings = true` on an approved Slack, Teams or generic HTTPS
destination to share a sample from the exact scan attached to an evaluation.
The default keeps the existing minimal payload. The sample includes the
advisory, affected package/version, a published fix when matching OSV advisory evidence or a single supported
direct Grype match supplies one, and a dependency path when the snapshot's
graph shows it. OSV samples include the saved package-level decision and
reason when available. When the current reports disagree on the exact
finding, the sample directs the operator to verify publisher evidence before
approving a fix. The HTTPS payload retains both provider claims. Follow the
advisory or the saved evaluation for full evidence.
Automatic deliveries sample the exact findings that triggered the route.
Explicit manual deliveries retain the saved evaluation sample. Review the
destination's data access before enabling it.

On approved Slack and Teams destinations, the same option includes the affected
and verified fixed releases for remediation, and the package and provider's
reported behavior for package reviews. SMTP security messages give the project
and evidence record IDs under their existing disclosure rules. The dashboard's
integration destination view shows which Slack and Teams destinations have
finding details and authenticated links enabled.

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

Verified remediation drives the bound ticket workflow and any configured
confirmation routes. Only change ticket state after checking for a verified remediation or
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
