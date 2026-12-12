# Security operations — A.S.E. V2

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
credentials can read inventory, graph, lifecycle, correlation and update
plans for the listed targets. Global endpoints and mutations return 403.
Keep account files with their database deployment since target IDs are local.

### API mutation audit

The authenticated API writes an intent to `api_audit` before processing a non-read request and records the returned HTTP status afterward. The journal includes denied write attempts by authenticated read-only accounts. It identifies the shared operator credential as `operator`, the shared auditor credential as `auditor` and project-scoped accounts by configured account name. Application logs cannot attribute a shared credential to an individual. Operator and auditor accounts can read up to 100 events at a time through `GET /api/audit?after=0`. The returned cursor continues the export.

Each event contains its time, HTTP method, route template, positive numeric resource identifiers and outcome. Request bodies, raw URLs, query parameters, credentials and headers are excluded. A missing outcome indicates an interrupted request or an outcome write failure and requires reconciliation against application state. A failed intent write prevents dispatch. Over-capacity and unauthenticated requests are rejected before journaling. CLI commands, background jobs and access at the database level are outside the HTTP journal. Administrators should apply their existing database access and retention controls to the journal. It participates in the portable database transfer and backup.

The optional [operator SSO gateway](rebuild/oidc-gateway.md#optional-operator-sso) uses a dedicated credential, an issuer-bound subject and an exact HTTPS Origin check for mutations. Its requests use the per-user OIDC principal in the API audit journal.
