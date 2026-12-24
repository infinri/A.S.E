# A.S.E. V2 release candidate record

The accepted engineering candidate is `2.0.0-rc.1` at `bb29b5a081e7311e7cfb3a894d5f554059f51e41`. The release documentation records the evidence for this revision and its qualified baselines. Owner production acceptance and stable distribution are pending.

The Infinri dashboard and notification refinement has its own source revision and qualification record. A subsequent correction is ready for owner review. [Branding acceptance](../audit/v2-branding.md) · [Notification correction](../audit/v2-notification-correction/README.md)

| Evidence | Scope |
| --- | --- |
| [Engineering completion](engineering-completion.md) | 21 of 21 V2 engineering requirements qualified within the documented scopes. Covers acquisition, inventory and findings, evidence-based prioritization, verified remediation and reopening, scheduling, delivery, access, recovery and packaging. |
| [Functional acceptance audit](../audit/functional-acceptance-2026-12.md) | December 22 pre-purge baseline. Subsequent qualification on `dab5f31` exercised project purge, Chrome console access, local Slack, Teams, SMTP and HTTPS receivers, and native Linux restart and restore. |
| [Storage audit](../audit/storage-2026-12.md) · [Paired measurements](../audit/storage-performance-2026-12-23.json) | The final Linux build passed format, Clippy, 174 unit and 25 CLI tests, plus SQLite and TLS PostgreSQL, MySQL and MariaDB qualification. Includes bounded storage, legacy reads, portable transfer, native restore, project purge and shared catalog evidence. |
| [Exact Linux x86-64 package manifest](../audit/v2-rc1-linux-x86_64-manifest.json) | The Linux package contains the executable used in the paired replay, SHA-256 `bf7ec37ce8b7acd56a5c0e62f99ecea4ce49828ec2935820a81582eeedb14cf5`. A disposable-key rehearsal exercised upgrade, restore and rejection of modified artifacts. The five-platform owner signing and verification receipts are pending. |
| [Resource measurements](server-benchmark.md#concurrent-pilot-capacity-replay) · [Storage budget](storage-management.md#volume-requirements) | Start a small isolated pilot with a single SQLite worker, 1 vCPU and 2 GiB. The packed 100-project replay with four active clients on that tier measured 359–414 ms Overview p95 against a 250 ms target. Earlier 2 vCPU and 2 GiB tests measured 174–182 ms for warmed unchanged assessments and about 205–206 ms in a controlled change and rollback. Validate the target host and workload before production. |

The storage results include the raw and packed SQLite source data comparison, preserving all 100 original inventory digests while reducing the allocated database from 95.5 MB to 10.2 MB in that replay. The measured catalog and pinned executables occupy about 4.37 GB. Use 16 GiB of usable application space for the measured mix, or 24 GiB when raw refresh input or local backups share the volume. The 24-hour endurance run remains deferred to live qualification.

[Audit and benchmark index](../audit/README.md) · [Ubuntu 24.04 installation](ubuntu-24-04.md) · [Owner acceptance checklist](v2-owner-acceptance.md)
