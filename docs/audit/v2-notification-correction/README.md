# A.S.E. V2 notification correction

The tested source is `538bb9db6943a11107aecb3d7d60e10b022a877a`, on the local branch `codex/v2-notification-correction`. The locked Linux release executable has SHA-256 `ddf1503f6a40aac550dcab584d471cd57b1eed42e9dd0021ccb45c3a2bf4c881`. Owner approval and hosted validation are pending.

## Cause and correction

The earlier Slack resend fixture created empty OSV scans and used SQL to stamp P0 and P1 onto the queued deliveries. The contradictory claim came from the fixture. A separate renderer bug called coverage complete whenever the saved status was `queried`, including zero-selector legacy records. The corrected fixture serves synthetic OSV, KEV and EPSS data on loopback. Normal scanning, assessment, prioritization and routing produce the positive P0 and P1 deliveries. A fresh scan with no eligible selectors produces no advisory evaluation. The legacy replay reports zero assessed selectors and directs an unsupported queued priority to evidence review.

An assessment that queried eligible selectors and received no matches now has a separate outcome. Partial coverage identifies omitted packages. Slack and Teams show concise facts and a bounded sample when `include_findings` authorizes it. Provider severity and saved action priority have separate labels. Grype summaries identify raw matches and tracked findings separately where the saved records support both. Its recurring alert still reports material changes and stays quiet on an unchanged repeat. A disappearance supplies no claim of verified resolution.

The remediation fixture recorded affected and fixed Grype evidence, then called the real verification command. Authorized Slack and Teams views include the exact affected and fixed releases and follow-up scan. Links select the specific verification episode. Package behavior summaries identify the selected release and provider-reported signals under the same disclosure opt-in. They retain the unconfirmed classification. Provider-only observation counts do not establish production exposure.

SMTP uses the existing delivery scope, so security messages identify the relevant project and evidence by ID. Password recovery keeps its single-use link. HTTPS recipients retain schema version 1 and the existing opt-in details. The two Grype examples now populate the existing `finding_sample` field for exact saved selectors in older grouped alerts. Dashboard notification destinations display the existing link and disclosure settings. [Channel coverage and disclosure](../v2-branding.md#notification-coverage) · [Paired HTTPS payloads](webhook-comparison.json)

## Received message previews

These screenshots and HTML previews use messages accepted by isolated TLS receivers. Slack and Teams are local previews of the captured Block Kit and Adaptive Card data. The email preview renders the captured HTML MIME body and exposes its plain-text alternative. Hosted clients control their own presentation. [Before, all channels](before.html) · [After, all channels](after.html)

| Case | Desktop comparison | Mobile comparison |
| --- | --- | --- |
| Manual advisory assessment | [Desktop](assessment-desktop.png) | [Mobile](assessment-mobile.png) |
| P0 immediate advisory | [Desktop](p0-desktop.png) | [Mobile](p0-mobile.png) |
| P1 high-priority advisory with partial coverage | [Desktop](p1-desktop.png) | [Mobile](p1-mobile.png) |
| Assessed selectors with no matches | [Desktop](no-findings-desktop.png) | [Mobile](no-findings-mobile.png) |
| Legacy saved assessment with zero selectors | [Desktop](coverage-zero-legacy-desktop.png) | [Mobile](coverage-zero-legacy-mobile.png) |
| Assessment with unavailable coverage | [Desktop](coverage-unavailable-desktop.png) | [Mobile](coverage-unavailable-mobile.png) |
| Legacy queued priority with zero supporting coverage | [Desktop](legacy-priority-conflict-desktop.png) | [Mobile](legacy-priority-conflict-mobile.png) |
| Manual Grype first assessment | [Desktop](grype-first-desktop.png) | [Mobile](grype-first-mobile.png) |
| Manual Grype comparable assessment | [Desktop](grype-comparable-desktop.png) | [Mobile](grype-comparable-mobile.png) |
| Scheduled Grype first assessment | [Desktop](scheduled-first-desktop.png) | [Mobile](scheduled-first-mobile.png) |
| Scheduled Grype severity and fix changes | [Desktop](scheduled-changes-desktop.png) | [Mobile](scheduled-changes-mobile.png) |
| Verified remediation | [Desktop](remediation-desktop.png) | [Mobile](remediation-mobile.png) |
| Reopened advisory presentation | [Desktop](reopened-desktop.png) | [Mobile](reopened-mobile.png) |
| Package behavior review | [Desktop](behavior-desktop.png) | [Mobile](behavior-mobile.png) |
| Password recovery email | [Desktop](password-recovery-desktop.png) | [Mobile](password-recovery-mobile.png) |

## Qualification

- Rust formatting, strict all-target Clippy and the locked release build passed. The offline test suite passed 183 unit and 25 CLI tests.
- SQLite lifecycle, notification routing, verified remediation and reopening, purge and audit checks passed. PostgreSQL 17.12, MySQL 8.4.10 and MariaDB 11.8.9 each passed eight TLS contracts plus package behavior, monitoring, transfer, purge and audit.
- The browser opened the exact verification episode, checked its saved IDs and fixed releases, and followed the package behavior and advisory assessment links. The Slack Grype fixture checked anonymous, wrong-project and authorized evidence access. Dedicated checks passed for package behavior destination authorization, CSRF, session expiry, rate limiting and bearer scope. [Authenticated verification record](verification-record.png)
- All four receivers accepted each of the 12 compared security cases. HTTP 429 and 503 retries retained stable keys. The interrupted sender reclaimed its lease after 119.6 seconds and recorded one delivered row. The password recovery relay refused the first attempt and accepted the retry. Chromium checked 15 comparisons at desktop and mobile widths, and all 12 Teams cards passed local schema validation. [Notification delivery fixture](../../../qualification/notification_delivery.py) · [Grype scope and deduplication fixture](../../../qualification/slack_grype_triage.py) · [Delivery timings and wire sizes](delivery-measurements.json)

## Owner acceptance

Use [Slack Your Apps](https://api.slack.com/apps) to select the app that owns the isolated webhook. Open **Basic Information → Display Information**, set the name to **A.S.E. Security Intelligence**, upload the [official 512 × 512 Infinri ram](../../../dashboard/infinri-ram.png), and save. Under **Incoming Webhooks**, confirm the intended private test channel before acceptance. The webhook app controls the visible icon and sender name. The existing webhook supports native headings, fields, dividers and links. Custom colors and typography are used where the client supports them. [Slack app identity](https://docs.slack.dev/surfaces/app-home/#using-the-about-tab) · [Slack section block](https://docs.slack.dev/reference/block-kit/blocks/section-block/)

Hosted Slack desktop and mobile, Teams, and mailbox screenshots require access to the approved private destinations. The Block Kit skill’s external validator was replaced here by local checks against the documented message shape and limits to keep the fixture payloads inside the isolated test environment. Follow the [hosted acceptance procedure](../../rebuild/notifications.md#hosted-delivery-acceptance) once the test destinations and owner sign-in are available. The running ASE laptop deployment remains on the prior candidate while this correction awaits approval.
