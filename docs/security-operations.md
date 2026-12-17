# Security operations for A.S.E. V2

## What leaves the host

The local worker runs Syft and Grype on the operator's machine. Online installation downloads provider executables and a vulnerability catalog. The local assessment uses those files. An OSV match sends eligible package names, ecosystems and versions to OSV. Review the selected inventory before enabling provider uploads. Scheduled rematches require permission for both the selected observation and the worker. A changed observation requires fresh consent. Advisory enrichment queries external services for vulnerability identifiers. Configured notification destinations receive alert details.

Keep ordinary discovery passive. Run function collectors only on trusted inputs in an isolated analysis environment. Missing provider coverage or runtime evidence leaves the result unknown. Review and approve repository changes separately from verifying that a fix reached the deployed application.

## Who can access the data

Dashboard users sign in with a password or the configured OIDC provider.
Use a private authentication database per instance. Native operator,
instance auditor, and project auditor accounts use the same scope checks
as their API counterparts. See [dashboard account setup](rebuild/monitoring.md#use-the-dashboard-and-api).

For read-only access to one standalone instance, set an independent random
`ASE_AUDITOR_TOKEN` of 32 to 1024 visible ASCII characters before starting
`ase serve`. The token allows authenticated GET and HEAD requests. Write
requests return HTTP 403. The operator token retains administrative access.
Both roles span the instance's database. Use independent databases and
credentials for deployments with different trust boundaries.

A project auditor or evidence-export service can use a token restricted to
specific target IDs. Point `ASE_PROJECT_ACCOUNTS` to an operator-owned JSON
file and supply each secret through its named environment variable.

```json
[{"name":"payments-audit","token_env":"ASE_PAYMENTS_AUDIT_TOKEN","targets":[3,7]}]
```

Restart the API after rotating a credential or changing its scope. These
credentials can read their role and grants through `GET /api/session`.
For granted targets they can read inventory, graph, lifecycle, risk history,
reachability evidence, correlation and update plans. Requests to other
registered resources and mutations return 403.
Keep account files with their database deployment since target IDs are local.

## API mutation audit

The authenticated API writes an intent to `api_audit` before processing a non-read request and records the returned HTTP status afterward. The journal includes denied write attempts by authenticated read-only accounts. It identifies the shared operator credential as `operator`, the shared auditor credential as `auditor` and project-scoped accounts by configured account name. Application logs cannot attribute a shared credential to an individual. Operator and auditor accounts can read up to 100 events at a time through `GET /api/audit?after=0`. The returned cursor continues the export.

Each event contains its time, HTTP method, route template, positive numeric resource identifiers and outcome. Request bodies, raw URLs, query parameters, credentials and headers are excluded. A missing outcome indicates an interrupted request or an outcome write failure and requires reconciliation against application state. A failed intent write prevents dispatch. Over-capacity and unauthenticated requests are rejected before journaling. CLI commands, background jobs and access at the database level are outside the HTTP journal. Administrators should apply their existing database access and retention controls to the journal. It participates in the portable database transfer and backup.

The optional [operator SSO gateway](rebuild/oidc-gateway.md#optional-operator-sso) uses a dedicated credential, an issuer-bound subject and an exact HTTPS Origin check for mutations. Its requests use the per-user OIDC principal in the API audit journal.
