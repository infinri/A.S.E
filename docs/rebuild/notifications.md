# Notification outbox preview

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

This preview queues evaluations through an explicit command. Policy-triggered
alert creation, escalation routing, and email delivery remain open. Tests
cover the local HTTP contract with an inert receiver, typed Slack and Teams
payloads, blocked destinations, redacted configuration errors, durable retries,
and lease recovery. Hosted channel delivery remains unverified.

```sh
cargo test --locked notify::tests
cargo test --locked store::notifications::tests
cargo test --locked --test cli notification
```
