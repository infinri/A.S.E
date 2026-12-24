# A.S.E. V2 branding and notification acceptance

The local `2.0.0-rc.1` presentation candidate is `fc0dc995ae816fe8383065b17cc3a1758fae4135` on `codex/v2-branding-candidate`. It includes the dashboard and operational changes that were already in the working copy when this refinement began. The prior owner acceptance and native signing process still applies. [Owner acceptance checklist](../rebuild/v2-owner-acceptance.md)

| Build evidence | Result |
| --- | --- |
| Locked Linux x86-64 release build | Rust 1.100.1, offline. Executable SHA-256 `01dbfc9233ec78f5cb46d79c35273d40d45215a9fd002ba632e89be49ba9cce8`. |
| Formatting, lint and tests | Formatting and strict all-target Clippy passed. In a network-disabled container, 183 unit and 25 CLI tests passed. |
| SQLite | Lifecycle, notification routing, verified remediation and reopening, project purge and API audit passed. |
| PostgreSQL 17.12, MySQL 8.4.10, MariaDB 11.8.9 | Eight contracts per engine passed with disposable TLS services, plus package behavior, monitoring lifecycle, portable transfer, project purge and API audit. |
| Evidence export | Live scoped project and auditor bundles verified offline, including member digests, denied access, pagination, redirects, integrity and overwrite protection. |
| Local Linux archive | Verified the candidate executable digest and exact three upstream font licenses in the package. Archive SHA-256 `9a802be3500323142e558988412573baeefedcbb8e711f64a928e9f9009d9808`. |

The release executable grew from 34,573,192 to 34,996,872 bytes, an increase of 423,680 bytes (1.23%). The two upstream license files that contain a trailing space were preserved byte for byte. The local checks cover Linux. Hosted delivery, owner signatures and the remaining native platform receipts are tracked through the owner checklist.

## Review artifacts

- [Dashboard screenshots, accessibility, asset provenance and browser measurements](v2-branding/dashboard/README.md)
- [Before notification previews](v2-branding/notifications-before.html) and [after notification previews](v2-branding/notifications-after.html)
- [Nine paired HTTPS webhook payloads](v2-branding/webhook-comparisons.json)
- [Notification timings, peak memory and wire sizes](v2-branding/notification-measurements.json)

## Notification coverage

| Event or output | Slack | Teams Workflows | SMTP | Generic HTTPS | Other surfaces |
| --- | --- | --- | --- | --- | --- |
| P0 immediate advisory | Owner route | Owner route | Owner route | Owner route | Saved findings, outbox, eligible tracker issue |
| P1 high-priority advisory | Owner route | Owner route | Owner route | Owner route | Saved findings, outbox, eligible tracker issue |
| Manual advisory assessment, including a stored Grype evaluation | Explicit enqueue | Explicit enqueue | Explicit enqueue | Explicit enqueue | Assessment, history and original records |
| Scheduled Grype summary | `grype_summary` owner route | | | | Grype report and assessment history |
| Verified remediation | `verified_remediation` owner route | Same | Same | Same | Verification evidence and bound tracker state |
| Package behavior review | Existing package behavior owner route | Same | Same | Same | Saved package behavior evidence |
| Reopened finding | Qualifying advisory or Grype change | Qualifying advisory change | Qualifying advisory change | Qualifying advisory change | Lifecycle history and bound tracker state |
| Password recovery | | | Transactional SMTP | | Account-neutral request and reset screens |
| Operational, administrative, failure and recovery states | | | | | Dashboard system pages, CLI status and logs |
| Saved provider reports, evidence bundles and CLI exports | | | | | Authenticated report views and machine-readable downloads |

Blank cells indicate that the event has no route on that channel. Reopening is a lifecycle change on an existing advisory route. P0 and P1 refer to the saved policy decision. P0 routes include the P1 destinations and deduplicate an overlapping destination. Scanner severity, deployment applicability, and reachability are separate evidence fields.

Slack and Teams links depend on an approved `dashboard_base_url` and require the same dashboard login and project access as direct navigation. Teams and generic HTTPS support `include_findings` for destinations approved for finding details. Generic HTTPS and security SMTP provide saved record identifiers under their existing disclosure rules. Account recovery email uses the configured browser origin and its existing single-use reset link.

Operational failures, retry and recovery results, and administrative state are surfaced through the console and CLI. Provider originals, JSON reports, archives and exports retain their formats and evidence integrity. The dashboard supplies the branded view of those records. Native issue creation uses saved routing priority and occurrence identifiers. Existing tracker bindings and state transitions follow the same verification rules.

## Delivery qualification

The frozen Linux candidate delivered 36 messages across four local receivers in a network-disabled Docker fixture. The nine saved cases covered P0, P1, manual advisory assessment, unavailable coverage, manual Grype first and comparable assessments, verified remediation, reopening and package behavior. Separate fixtures exercised Slack-only scheduled Grype first and recurring changes, silence for an unchanged repeat, and password recovery after a temporary SMTP refusal. The P0, P1 and reopened presentation cases used seeded saved records. Policy and eligibility were exercised independently by the Rust and database contracts.

All nine HTTPS webhook objects were structurally identical before and after. The HTTP 429 retry, foreground 503 retry and interrupted sender retained their delivery keys. The interrupted sender recovered after the 120-second lease window. Browser sign-in reached the exact assessment, verified remediation and package behavior records. Scope checks denied anonymous and unauthorized evidence access. The standalone HTTP package behavior browser fixture could not complete Chromium session setup, so the exact route was verified through the TLS receiver fixture.

All nine final Teams cards passed the Adaptive Card schema. Slack's public block validator accepted all eleven synthetic block sets from the preview build. The final captures matched those validated blocks after normalizing fixture timestamps. Automatic approval review blocked a repeat external validation request, so the final comparison ran locally. The paired previews at 390 and 1280 pixels rendered without horizontal overflow and displayed the inline email logo. The security email fixtures verified the plain alternative, related HTML and PNG, and absence of remote content. [Slack block validation](https://docs.slack.dev/reference/methods/blocks.validate/) · [Adaptive Card schema](https://adaptivecards.io/schemas/adaptive-card.json)

Across nine matched four-destination commands, median wall time rose from 68.22 to 72.37 ms. Median peak RSS moved from 22,344 to 22,308 KiB. The 80-match Grype fixture stayed within the same bounded message layout. These samples are from local loopback delivery and include sender process startup.

| Adapter | Baseline wire bytes | Candidate wire bytes |
| --- | ---: | ---: |
| Slack | 1,151–2,599 | 1,093–2,666 |
| Teams | 314–623 | 861–1,649 |
| SMTP | 308–372 | 14,126–14,839 |
| Generic HTTPS | 82–676 | 82–676 |

The SMTP increase includes both body formats and the 8,248-byte inline logo. Email contrast on the branded card measured 13.92:1 for body text and at least 6.87:1 for urgency headings. Teams colors depend on its host theme. Slack presents urgency through native headings and emphasis. Hosted Slack, Teams and inbox appearances require acceptance in the approved test environments.

## Owner configuration

In the Slack app that owns the approved incoming webhook, open **Basic Information → Display Information** and upload the [official Infinri ram avatar](../../dashboard/infinri-ram.png). The Slack app identity is managed in the workspace’s app settings. Slack inherits the app icon for incoming webhooks, and the app manifest has no icon field. [Slack app settings](https://docs.slack.dev/surfaces/app-home/#using-the-about-tab) · [Incoming webhook identity](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) · [Slack manifest reference](https://docs.slack.dev/reference/app-manifest/)

For hosted acceptance, use a private Slack test channel, an approved Teams Workflows destination, a verified SMTP relay and controlled recipient, and a test HTTPS receiver. The existing procedure covers receiver receipts and stable delivery keys across retries. Teams text colors and type are rendered by the host. Email clients use local system font fallbacks, and a client that hides inline images still displays the sender and event title. [Hosted delivery acceptance](../rebuild/notifications.md#hosted-delivery-acceptance) · [Teams Workflows cards](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook)
