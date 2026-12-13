# Infinri 30-day evaluation

Use a dedicated Ubuntu 24.04 x86-64 host and SQLite profile. The pilot
covers one disposable deployment of an Infinri-owned PHP application, one
private repository and one image referenced by digest. Keep customer
production systems outside the pilot. Keep the pilot paused until the owner
names the host, authorizes the read-only inputs and notification receivers,
and supplies the reviewed candidate and public-key fingerprint.

## Setup and first finding

1. Record the candidate commit and archive checksum. Follow
   [signature verification](release.md#owner-signature-and-trust) and
   [first-run setup](../getting-started.md) on a clean host. Use a separate
   OS account and private data directory. Record the provider versions,
   executable checksums, catalog build, free disk and host resource limits.
2. Use the [development procedure](development-testing.md#detect-remediate-and-reopen)
   for deployed PHP inventory and the [private acquisition procedure](discovery-sources.md#private-repository-and-oci-acquisition)
   for the private Git and pinned image targets. Record commit, digest,
   owner, target ID, observation ID, collection time and declared or
   deployed context for each target. Keep secrets out of the profile and
   evidence files.
3. Start with one worker and daily schedules. Run the first due job
   in the foreground and confirm the expected finding in the
   [dashboard and API](monitoring.md#use-the-dashboard-and-api). Capture
   its evaluation ID, advisory, package and ownership, and verify the
   [receiver receipts](notifications.md#hosted-delivery-acceptance).
4. Keep a verified backup before the controlled change. Capture the new
   deployed inventory after the reviewed update. Verify and record closure,
   then roll back in staging and confirm reopening. Break provider
   availability in a disposable copy and check that incomplete evidence
   leaves the finding open. Record each job, delivery and observed state.
5. Restore into a separate private directory with the previous verified
   binary and alternate loopback port. Follow [upgrade and rollback](release.md#upgrade-and-rollback).
   Check inventory, schedules and the audit trail, rotate credentials
   before resuming delivery, and record measured recovery time and
   recovery-point age. Keep the source deployment intact during the drill.

## Weekly review

Retain a private row per expected job with due time, claim time, completion,
provider status, advisory outcomes, attempts, receipt and any recovery
action. Review scheduled completions, queue delays, false or missed findings,
duplicate alerts, disk headroom and memory pressure on days 7, 14, 21 and 30.
Track operator minutes separately from machine timings. Proposed exit criteria
are at least 99% of daily jobs completed within their interval, all staged
lifecycle transitions and receiver receipts verified, zero closures from
incomplete proof, and a separate verified restore within owner-approved
point and time objectives. Report numerators and denominators.

Use [O1–O8](v2-owner-acceptance.md) for the signed decisions. Mark O1 private
credentials, O2 real receivers, O3 deployed update and rollback, O4 selected
identity provider, O5 licensed products, O6 independent restore, O7 owner
signing and O8 specialist disposition pending until their receipts exist.
Report the elapsed-time outcome only after day 30.

## Independent handoff

Give the same authorized archive, checksum, signed manifest, trusted public
key, expected commit and [first-run guide](../getting-started.md) separately
to two operators unfamiliar with A.S.E. Ask each to verify the bundle,
initialize it, verify providers, schedule an approved fixture, locate the
first finding in the dashboard, then back up and restore to a different
path. Record elapsed time, active operator time, completion, commands that
failed and requested assistance. Provide no coaching before collecting the
initial result.

Give the specialist the reviewed revision, artifact digests, test run and
attempt links, and the [trust boundaries](implementation.md#trust-boundaries)
and [organization model](organization-deployment.md). Ask for explicit
coverage of authentication, organization isolation, credential exposure,
provider process execution, update provenance, imports and recovery. Record
scope, reproduction evidence, impact, disposition and follow-up for each
finding. Internal fixtures are engineering evidence.

## Support scope and cost worksheet

Pilot support covers one organization, one Linux x86-64 instance, SQLite,
pinned providers, scheduled assessments and local recovery. Name a primary
operator and backup, set review and update windows, and agree on log and
backup retention and secure offboarding. Production response commitments and
customer pricing require owner approval after the pilot.

| Monthly input | Measurement and calculation |
| --- | --- |
| Compute | Record the tested host class and provider bill. Use its actual monthly charge or the measured allocation for a dedicated instance. |
| Storage | Measure database, catalog, logs and retained backups in GiB. Multiply billed quantities by the observed rates. |
| Network | Record provider downloads, transfer and alert traffic. Apply actual billable egress rates. |
| Operator time | Add active setup, triage, update, backup and recovery minutes. Convert to hours and multiply by the approved loaded hourly cost. |
| Support and third parties | Add applicable monitoring, delivery and license invoices. Record shared allocation separately. |
| Total | Add observed monthly categories. Show setup labor separately and leave missing inputs blank. |

No monthly instance cost is established until the pilot owner supplies the
billing rates and the measured pilot usage.
