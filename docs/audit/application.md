# Application audit

Baseline `12cb3f9894cb9baba5d24d6fea7020cb6732bd91`. Locations below refer to symbols so they remain useful after extraction. Review covered the named execution paths. The table records what was inspected in each file. It does not certify every failure path or external integration. See the verification register for executed commands.

## Findings and removal ledger

| ID | Priority | Baseline location and evidence | Change | Checks |
|---|---|---|---|---|
| APP-01 | Medium | `api::import` mapped every `target_source` error to HTTP 404. The query in `store/targets.rs` can fail before reading any row. | Preserve a SQLx RowNotFound cause on genuine absence in each adapter. Map the missing row to 404 and other storage failures to 500. Keep the CLI missing-target diagnostic. | `serves_authenticated_inventory_and_health_on_loopback` checks both outcomes against a disposable SQLite database, including an unavailable column. |
| APP-02 | Medium | `doctor::inspect`, called by the authenticated health endpoint, synchronously hashed a configured binary-signature launcher on the current-thread Tokio runtime. `discovery::copy_verified_provider` permits files up to 256 MiB. | Run the hash on Tokio's blocking pool as already done for Syft and Grype. Both join failure and verification failure report a failed provider check. | Existing provider and API health tests cover the surrounding paths. The independent concurrent-session measurement below exercises this hash. |
| APP-03 | Low | `graph::analyze` omitted the subject from the initial component/service bound. The later node-count check ran only while iterating relationship declarations. A document could reach SCC analysis with 100,001 nodes and no declarations. | Check actual graph size after registering components and services. Keep the limit on additional unresolved relationship references. | `graph::tests::counts_the_subject_when_checking_the_reference_limit` exercises this input. |
| APP-04 | Low | The 1,062-line baseline `api.rs` mixed bearer identity, audited request dispatch, browser headers, route construction and domain handlers. | Move access middleware, session, browser headers and access discovery into a private submodule. Routes, middleware ordering and permission decisions use the same implementations. | Loopback CLI integration exercises roles, project grants, host filter, audit intents and outcomes. |
| APP-05 | Low | `evaluation::evaluate` contained 266 physical lines including deployment policy selection, evidence loading, report assembly and persistence. | Extract deployment policy application into a dedicated private function. Preserve the selection checks, lazy one-inventory reuse and transactional evidence. | Existing evaluation and scheduling regression tests. |
| APP-06 | Low | Identical 64-byte ASCII-hex predicates in deployed reachability, binary identification, artifact manifests and provider executable staging. | Remove both old predicate definitions and the two inline copies. Put one predicate next to the shared SHA-256 encoder in input.rs. Use the existing hex crate to encode signature bytes in signed reachability receipts. | Call-site search and existing binary evidence, signed reachability, artifact and provider verification tests. The case-insensitive rule is unchanged. |

## Application file dispositions

Each location is relative to src/. “Retain” records a judgment about the named path and its boundary.

| File | Caller, responsibility, failure or boundary reviewed | Disposition |
|---|---|---|
| api.rs | serve builds the loopback listener and fixed router, current_config reads an atomic profile revision, import queries the target before persistence. | APP-01, APP-04. Remaining handlers own HTTP extraction and response mapping. |
| api/access.rs | Router middleware calls authorize and browser_headers. Writes record intent before dispatch and outcome afterward. Read-denied roles and exhausted permits stop before handlers. | New private extraction, APP-04. |
| artifact.rs | CLI run/provenance use cosign verification, basename-bound manifest lookup, and workflow_source. Absent or ambiguous dependencies produce unknown. | APP-06. Keep workflow source and checksum verification distinct. |
| behavior.rs | CLI and package behavior storage consume GuardDog inspect. Requires a single-package report and checks its package name and ecosystem. | Retain the format-specific normalizer. |
| binary_identification.rs | Syft file capture calls supplement, verifies staged subject and digest, and preserves explicit unsupported/provider-unavailable outcomes. Inventory import calls from_subject to validate recorded evidence. | APP-06. |
| ci.rs | CLI comparison stages manifests at two commit IDs, invokes Syft/Grype and compares matching catalogs. Empty component coverage or ignored matches stop the gate. | Retain snapshot comparison and explicit unknown outcomes. |
| cli.rs | Clap commands define input types, option groups and names. main passes the parsed command to dispatch. | Retain separate declarations from execution. |
| cli/dispatch.rs | check_consent precedes configured execution. Read-only inventory paths avoid mutable database setup. run_advisory delegates schedule claim, scan publication and delivery. | Retain dispatch match arms. Splitting exhaustive matches into further independent routers would duplicate command classification. |
| config.rs | API, worker and CLI call Config::parse/check_database. Database settings and provider scopes are validated before use. | Retain database identity checks on reload. |
| correlation.rs | CLI/API correlate reads both provider scans and checks current snapshot again after comparison. Grype and OSV coordinates require compatible versioned selectors. | Retain provider-specific mapping and stale-selection check. |
| deployed_reachability.rs | Java and native evidence use read_signed, verify_inventory and show_selected. Ambiguous runtime library identity prevents acceptance. | APP-06. |
| discovery.rs | Scheduled and explicit local scans stage files and verified executables. run_bounded joins limited stdout/stderr reads with child wait and kills the child on timeout or error. | APP-06. Keep staging and execution limits. |
| discovery_sources.rs | Enrollment and refresh call catalog/repository_inventory. Source credentials are scoped, redirect policy and catalog pagination have explicit limits. | Retain host-specific response validation. |
| discovery_sources/git.rs | Remote inventory reads advertised HEAD, bounds and validates its shallow pack, stages manifests, then invokes approved Syft. CI also calls stage_manifests for a local commit. | Retain shared staging and target-specific acquisition. |
| discovery_sources/git/pack.rs | Git acquisition invokes check_limits before indexing. Cap objects, declared size and aggregate expansion including delta results. | Retain pre-index check. |
| discovery_sources/registry.rs | Inventory checks referrers, subject digest and layer identity before import. Fallback to image layers requires approved Syft. Repeated layer references count against both limits. | Retain separate published-document and fallback paths. Disk and decompression time on remote acquisition have not been measured. |
| discovery_sources/repository.rs | repository_inventory calls host identification and retrieval for GitLab, Azure and Bitbucket. Unsupported branch names and malformed paths fail explicitly. | Retain provider-specific URL construction. |
| doctor.rs | Health endpoint and CLI verify migration ledger, operation status and configured provider pins. Failure to read monitoring tables degrades health separately from schema status. | APP-02. |
| doctor/operations.rs | inspect_connection calls collect to obtain target observations, schedule health and delivery status through backend readers. Missing observations and overdue work affect the report. | Retain operational read model separate from scheduling writes. |
| doctor/scan_health.rs | collect calls scan health normalization. Missing selectors, stale timestamps, unknown source state and absent evaluations degrade provider health. | Retain summary decoding with ignored finding payloads. |
| enrollment.rs | add, catalog sync and worker refresh share Registration and page-level bulk registration. Local watched roots cap registered entries and reject changed parents. | Retain incremental catalog commits for retry. |
| evaluation.rs | CLI and worker evaluate match coverage, enrich IDs, evaluate deployed policies, compute routing and publish with expected generation. Missing match metadata aborts before record_evaluation. | APP-05. |
| evidence.rs | CLI export uses scoped credentials and requires increasing cursors. Temporary bundle persists after completion. verify checks manifest, duplicate members, counts and bounded hashes. | Retain separate capture and offline verification. |
| function_reachability.rs | CLI/API show distinguishes unsupported ecosystems and delegates Maven. Record verifies observer and publisher signatures, inventory, bytes and source lineage; policy checks pinned observation. | APP-06. Keep provider-bound checks. |
| graph.rs | API and notification context use analyze/dependency_report. Traversal preserves unresolved edges and distinguishes truncated, depth-limited and missing evidence. | APP-03. SCC, traversal and output paging share the same graph and reference map. |
| grype.rs | scan::grype_report and CI call scan_cyclonedx. Stages configuration and pinned executable, validates provider configuration, catalog identity and result limits before accepting a report. | Retain offline-only contract. Real catalog scans need an approved fixture. |
| grype_remediation.rs | Worker/CLI evaluate_scan binds current selection and catalog age. Explicit prove requires deployed, matching dpkg identities and a supported fixed version. | Retain separate positive-match publication and explicit remediation proof. |
| input.rs | Shared file and HTTP readers enforce limits on actual streamed bytes. hash_stream retries interrupted reads. HTTP transport errors strip the URL. | APP-06. |
| intelligence.rs | Evaluation calls fetch_signals with distinct validated CVEs. KEV/EPSS record source status, bounds and timestamps. Partial or malformed source responses remain distinguishable. | Retain separate enrichment sources and bounded lookup. |
| inventory.rs | Import and assessment select exactly one SBOM format. CycloneDX parsing validates BOM version, detects duplicate refs and retains unknown selectors. | Retain format dispatch before typed parsing. Parsing a Value directly in dispatch could silently change duplicate-header handling. |
| inventory_policy.rs | API and CLI evaluate license rules and dated lifecycle records against selected inventory. Conflicting rules and duplicate normalized lifecycle selectors are rejected. | Retain allow, deny and unknown as separate states. |
| java_reachability.rs | CLI/worker use signed build, pinned WALA and indexed release evidence. Runtime classpath digest lists require lowercase hex. Failed WALA completion yields unknown. | APP-06 affects signed artifact digests only. Keep WALA lowercase protocol rule. |
| main.rs | Parses Cli, initializes the Tokio runtime, maps errors to process failure. Existing 84-line entry point already delegates workflow execution. | Retain. |
| notify.rs | Worker validates configured destinations, shares one HTTP client per batch, rotates two outboxes, sends a persisted idempotency key and finalizes the leased delivery. Slack requires an exact successful response body. | Retain differentiated retry/permanent failure cases. |
| notify/context.rs | Optional delivery detail uses a single immutable evaluation-keyed sample. Cap five details. Unavailable context leaves the underlying notification deliverable. | Retain bounded sample and provider escaping. |
| notify/email.rs | Email delivery constructs STARTTLS relay transport and validates single mailboxes. Delivery maps acceptance and permanent or transient failures to the outbox contract. | Retain separate SMTP transport. |
| onboarding.rs | CLI init stages a profile and initializes providers. Continuous worker checks database identity on reload, gates discovery, bounds batch size and sleeps when queues are drained. | Retain independent discovery cadence and worker permissions. |
| operator_gateway.rs | API access validates gateway token plus configured issuer, group and subject. Write permission also requires its configured origin. | Retain exact single-header checks. |
| osv.rs | Provider scan batches supported selectors with response/result ceilings and deadlines. Enrichment bounds distinct advisory lookups and concurrency; metadata is validated independently of match results. | Retain separate outbound authorization and provider operations. |
| package_observations.rs | Package behavior inspection validates OpenSSF observation identity and aggregates phase/action counts. Output excludes raw commands and environment. | Retain format-specific redaction and missing phase semantics. |
| priority.rs | Evaluation passes optional CVSS, EPSS and other evidence to assess_advisory; invalid score ranges fail. Business review changes priority through a domain method. | Retain explicit unknown signals. |
| profile.rs | API updates verify revision and database identity, obtain a lock and publish via private temporary file. CLI show takes a read-only path. | Retain atomic compare-and-update. |
| profile_access.ps1 | Windows-only profile update copies DACL and re-reads it before replacement, exiting nonzero if ordering or inheritance differs. | Retain platform-specific behavior. Runtime verification requires Windows. |
| project_access.rs | API initialization validates unique credentials, reserved digests and positive target grants. Project allows performs an exact route/resource comparison. | Retain principal-specific least-privilege handling. |
| provider_install.rs | Provider CLI stages offline or official HTTPS assets, limits redirects and size, checks pinned bytes, and publishes via persist_noclobber. Existing executable must match. | Retain archive-format-specific extraction. |
| provider_setup.rs | Doctor and CLI verify configured executables on the blocking pool, including Grype cache layout. Per-call executable overrides require both path and pin. | Retain type-specific verification rule. |
| providers.rs | AdvisoryProvider separates matching and enrichment operations. OSV delegates transport to osv.rs, while scan/evaluation own persistence. | Retain narrow trait for caller isolation and existing regression fakes. |
| reachability.rs | govulncheck adapter validates the first message, protocol and exact module/version. Missing called symbol remains unknown. | Retain source-symbol evidence scope. |
| reachability_osv.rs | OSV-Scanner adapter requires results, package/version match and an unambiguous advisory group. Experimental symbol counts do not establish deployment. | Retain scanner-specific evidence model. |
| reachability_semgrep.rs | Semgrep adapter checks report version, advisory and versioned dependency identity; third-party match classifications remain distinct from deployed reachability. | Retain format-specific validation. |
| remediation.rs | Verify compares affected and fixed reports with exact selectors and shared deployed identity. Missing package selector, ignored matches or positive contradictory evidence stops resolution. | Retain cross-provider check. |
| remediation_plan.rs | Plan uses saved scan and inventory, binds host and selection, validates reviewers and generates ecosystem-specific version constraints. | Retain explicit per-manager behavior. |
| renovate.rs | CLI reconstructs reviewed config from current state, checks scan approval and scoped token before running Renovate. Child status propagates. | Retain isolated working directory and operator-owned subprocess. |
| risk_policy.rs | Activation::apply validates deployed observation, expiry, approval, exact selector, pinned evidence digest and provenance. Errors become unapplied reviews. | Retain fail-closed semantics. The 211-line function still combines distinct evidence types; further extraction needs broader cross-evidence fixtures. |
| runtime.rs | CLI/API open exactly one configured backend. unix_seconds returns clock/conversion failures. | Retain concrete database enum. |
| scan.rs | CLI/scheduler share require_inventory, Grype wrapping and OSV matching. Empty eligible set skips publication. Leased upload rechecks registration and selected observation. | Retain scope and provenance boundaries. |
| schedule.rs | run_due claims bounded jobs and calls lease-aware refresh, Grype or OSV evaluation and finalization. Failed work schedules retry; replacement or expired lease yields lease_lost. | Retain ordered stages and deterministic publication. |
| spdx.rs | Format dispatcher calls parse_spdx, validates element IDs, document metadata and identity, reverses supported inverse relationships and preserves unmapped dependency counts. | Retain separate format adapter. |
| ssvc.rs | CLI and policy use the shipped CISA decision table and require a matching CVE record and model. Missing evidence returns a reason. | Retain pinned table lookup. |
| ticket.rs | CLI and tracker reconciliation consume paged candidates. Explicit token scope, bound repository and issue marker are checked before issue mutation. | Retain stored binding check. |
| ticket_sync.rs | CLI locks local SQLite state across reconciliation, commits creation reservation separately and re-reads evidence before remote writes. An uncertain create requires explicit adoption. | Retain separate reservation and process lock. |
| ticket_sync/tracker.rs | Reconciliation delegates tracker-specific create/read/transition. Validate tenant, identifiers, expected binding and workflow mapping before mutation. | Retain provider-specific request and transition semantics. |
| vex.rs | CLI and policy verify publisher signature and bind document identities to selected inventory. Missing target/unsupported statements remain unknown. | Retain explicit publisher/key boundary. |

## Remaining duplication and verification limits

* The local provider verifier hashes bytes into a private staged executable for actual execution and can hash into a sink for inspection. Keep both call sites. Verification against a path alone cannot substitute for staging the bytes that will run.
* The native and Maven deployed evidence paths share signed-file reading, selector digest and inventory matching. Native evidence accepts a validated local file URL; the Java build manifest requires HTTPS. Independent Java attribution additionally requires verified release-role evidence and reviewed classpath. Their applicability checks must remain separate.
* The API Java and native reachability GET handlers share request extraction but call different applicability policies. Combining them would move the route decision into runtime branching.
* Grype and OSV implement different coverage proofs. Confirming an absent direct distro finding requires the deployed package and catalog evidence. OSV uses exact queried selectors and verified fixed ranges.
* Target and package policy application both build deployment evidence. Only a package binding may consume selected inventory and function evidence. Sharing the construction would make this distinction harder to see.
* GuardDog, OpenSSF, govulncheck and OSV-Scanner share some selector parsing, but their provider schemas, qualification rules and unknown states differ. A shared wire model would blur the evidence source.
* SHA-256 digests of provider artifacts accept either case. WALA class hashes and independently attested revisions require lowercase hexadecimal input. Ed25519 key validation belongs with signature verification.

Code inspection does not establish live external-provider behavior, Windows ACL behavior, race behavior across real database instances or workload latency. See the main verification register for test and benchmark results.

## Independent review of persistence and dashboard changes

Compared the changes through `5bf68bd` to `12cb3f9`.

* **Outbox extraction.** Compared the baseline suffix from `struct Delivery` to the end of package_behavior.rs against the new outbox.rs suffix. The only differing line after the struct declaration was `delivery_status` visibility. The struct and that function now have parent visibility. The delivery queue SQL, lock ordering, route and inventory rechecks, retry/lease state and original test body are identical. The parent re-exports queue, claim and authorized_routes. The parent now computes the pure registry identity tuple once; both hash inputs still serialize the same fields in the same order.
* **Latest-report query.** Checked the old queries in advisory.rs, mysql.rs and postgres.rs against the new macro expansion in advisory.rs. All three select the same id/report tuple ordered by descending id, bind the scan exactly once, and return an optional row. PostgreSQL keeps its numbered placeholder. MySQL/MariaDB and SQLite retain anonymous placeholders.
* **SQLite migration.** Applied the full SQLite schema through migration 17 to a disposable in-memory database containing duplicate sources, then applied migration 18. Before and after, the same two IDs were returned. Another row with the same source could be inserted after migration. The lookup plan changed from a table scan to a covering index search, and `PRAGMA integrity_check` returned `ok`. No historical migration changed.
* **Dashboard policy file read.** Ran the updated `node qualification/runtime_dashboard.cjs --receipt-navigation` against unmodified baseline and candidate dashboard sources. The baseline failed the stale file post assertion; the candidate passed stale and current submission checks. Reviewed the extracted inventory and reachability UI: the same bounded pagination, snapshot, target, request generation and event handlers are passed.
* **Additional case found during independent review.** The gateway sign-out branch originally returned before incrementing request generation. A pending policy file read could still submit before the browser finished navigating. The implementer moved generation invalidation before the gateway branch. Independently replayed the gateway sign-out regression: the pre-fix dashboard at 5bf68bd failed with "policy file submitted after sign-out", and the corrected handler passed. In-flight requests that already reached the server cannot be withdrawn by changing browser generation.

The tracked final inventory has 63 non-store production files under src/, including the new access module. Comparing the file list against the disposition table found no missing or extra rows. Independent execution of the graph reference-limit regression passed. The independent API regression initially could not bind loopback under the sandbox. The same compiled test passed with loopback enabled. It exercised both the 404 missing-target response and 500 failed-query response. The full Linux suite also records passes for these cases.

Additional repeated production blocks reviewed against the baseline duplicate-window register:

| Repeated area | Disposition |
|---|---|
| API pagination validation and exception command response wrapping | Keep local HTTP status mapping and extraction on each handler. The store owns the shared exception command executor. Grant and revoke require different IDs and request fields. |
| CLI options and evidence-report entry points | Keep individual Clap help and required/conflicting option declarations. All file-based analyzers use input::read_limited and print_json; the remaining argument lists select different evidence dimensions. |
| Notification, discovery and OSV HTTPS clients | Keep owner-specific configuration. Source acquisition attaches scoped credentials; notifications validate an operator-selected host and their own response semantics; OSV applies provider-specific batch and lookup deadlines. A shared initialized client could carry credentials or policy across those contexts. |
| GitHub/GitLab catalog response construction | Keep the same JSON envelope for API compatibility. Provider-specific parsing and validation account for GitHub organization ownership versus GitLab subgroups and namespace boundaries. |
| Git stage_manifests path limits | The byte budget is cumulative across directories and annotated blobs. Directory paths include a trailing separator; file paths do not. Each charge is applied at allocation time. |
| CycloneDX tool normalization | CycloneDX exposes distinct component and service Rust types. The two small projections preserve their names, optional version, and vendor group. A generic trait for three fields would introduce an extra abstraction over external models. |
| Policy conditions and observed evidence | The same names represent configured predicates and reported observations. The observation model also holds checked portfolio and signed deployment evidence. Keep the serde contracts distinct. |

## Health-check contention measurement

Compared the optimized baseline and candidate executables on the same Linux host with separate, temporary SQLite databases. Each instance used the same 128 MiB sparse launcher fixture and its actual SHA-256 digest. The health request performed real file reads and digest verification. Once the benchmark observed the server holding the fixture open in /proc, it timed a separate authenticated GET /api/session and validated both responses. One warm-up per binary was discarded. Twelve measured rounds alternated which binary ran first.

| Session latency during one concurrent health check | Baseline | Candidate |
|---|---:|---:|
| Median | 132.73 ms | 1.01 ms |
| Minimum | 126.96 ms | 0.65 ms |
| Maximum (nearest-rank p95 at n=12) | 139.99 ms | 2.79 ms |

The timed session request included loopback HTTP, reading the profile and validating the response. The scope is one warm, synthetic launcher on one host. Host scheduling and the sub-millisecond file-descriptor sampling interval introduce timing noise. This measurement does not estimate health-request throughput, cold storage behavior or end-user WAN latency.
