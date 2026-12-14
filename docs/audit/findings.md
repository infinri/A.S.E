# Findings register

All implemented entries are present at production revision `ff77d05`. The linked registers include file and function locators, the failure or maintenance cost, its cause, the selected change and the associated verification.

| ID | Severity | Location and finding | Disposition and evidence |
| --- | --- | --- | --- |
| APP-01 | Medium | API inventory import conflated failed database reads with missing targets | Fixed. Separate 404 and 500 cases passed on loopback. [Application](application.md) |
| APP-02 | Medium | Doctor hashed the binary-signature launcher on the API runtime thread | Fixed. A concurrent authenticated session request completed during a real launcher hash. [Application](application.md) |
| APP-03 | Low | Inventory graph reference limit omitted the subject when no relationship rows existed | Fixed. Explicit 100,001-node regression passed. [Application](application.md) |
| APP-04 | Low | HTTP access middleware and domain endpoints shared one oversized module | Extracted and reviewed authorization, session and headers. [Application](application.md) |
| APP-05 | Low | Evaluation mixed deployment-policy application with report creation and storage | Extracted policy application. [Application](application.md) |
| APP-06 | Low | Digest checks and signature encoding repeated the same operations | Consolidated the shared predicate and encoding. [Application](application.md) |
| DB-01 | Medium | SQLite bulk registration repeatedly scanned unindexed target sources | Added forward migration 0018. Verified plans, duplicate sources, populated upgrade, timing and rollback. [Persistence](persistence.md) |
| DB-02 | Low | Package behavior combined evidence and delivery persistence | Extracted outbox operations. Compared original SQL and exercised leases on all backends. [Persistence](persistence.md) |
| DB-03 | Low | Adapters repeated the latest evaluation, scan and generation queries | Shared typed reads and retained placeholder differences. Live server contracts passed on the final production revision. [Persistence](persistence.md) |
| DB-04 | Low | Evidence import normalized the same registry identity twice | Reused the derived identity and verified receipt handling. [Persistence](persistence.md) |
| DB-05 | Medium | MariaDB bulk registration retained a block nested loop on the measured catalog | Open performance limitation. Tested index and query alternatives. Collation errors, a MySQL regression or a narrower supported version range ruled out the tested changes. [Persistence](persistence.md) |
| OPS-01 | Medium | Dashboard submitted a local policy file after a target or session change | Fixed, including pending gateway sign-out. Regression failed on the earlier implementation and passed after correction. [Operations](operations.md) |
| OPS-02 | Medium | Protected CI upload treated an HTTP redirect as success | Enforced a successful status. Exercised transport failure, denial, redirect and success. [Operations](operations.md) |
| OPS-03 | Medium | Edits to live database contracts could miss the workflow that executes them | Extended path filters. [Operations](operations.md) |
| OPS-04 | Low | Dashboard detail coordinator mixed fetching and rendering | Extracted inventory and reachability renderers. Chromium exercised both views. [Operations](operations.md) |
| OPS-05 | Medium | Protected upload guide described an unsupported writable project credential | Corrected gateway and operator credential guidance against access middleware. [Operations](operations.md) |
| OPS-06 | Low | Documented project access omitted allowed resources and session access | Reconciled route descriptions against the authorization allowlist. [Operations](operations.md) |
| OPS-07 | Medium | Upgrade guide invoked read-only doctor before applying pending migrations | Corrected order to backup, initialize with the existing profile, then check health. Verified on schema 17 to 18. [Operations](operations.md) |
| COL-01 | Medium | Packaged collectors compared entire archive members, DLLs and binaries in memory | Streamed comparisons and staging. Verified byte-level equivalence and measured peak allocations. [Audit summary](README.md) |
| DUP-01 | Low | Five credential entry points independently validated the same bearer-token syntax | Centralized syntax validation, preserving per-caller scope, uniqueness checks and diagnostics. Verified 1,028 comparisons. [Duplication ledger](duplication.md) |
