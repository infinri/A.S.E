# Isolated organization deployments

Run one database, service identity, API and worker per organization. Inside one organization the target owner identifies the responsible team. Target-scoped service credentials grant access to named projects. The database is the organization boundary for target IDs, reports, jobs and delivery records. Port numbers and target owner names alone provide no isolation.

## Standalone Linux deployment

The optional systemd templates in `rust/integrations/systemd` use a dedicated local account named `ase-<organization>`. Use a short lowercase organization slug. Provision a service account and group without interactive login for each slug. Set up an organization-private state directory at `/var/lib/ase-<organization>`, owned by that account and group with mode 0700. Install the reviewed native binary as root at `/usr/local/bin/ase`. As the service account initialize the profile:

```sh
ase init --setup /var/lib/ase-north/monitor.toml
```

This creates the standalone SQLite database beside the profile. For server storage, provision a distinct database and database role with access limited to that organization. Set up providers, schedules and destinations using the organization's own profile. Scope source credentials to the organization and configure routing to its approved destinations. Keep a remediation bot's write credentials on a separate runner.

Install the two template units in the system service directory. For each organization install root-owned, mode 0600 files under `/etc/ase/<organization>/`. The API environment file is `api.env`. Supply a unique `ASE_PORT`, `ASE_API_TOKEN`, optional auditor and project credentials, and the organization's database connection variable if required. The worker reads `worker.env` with only its required database, provider and delivery variables. Configure secrets independently for every organization. Use the same database for that organization's API and worker. Bind the organization's authenticated gateway to its own loopback backend.

After reviewing the files, the host administrator can enable the two instances, for example `ase-org-api@north.service` and `ase-org-worker@north.service`. Keep all instance state and backups private to the organization's service identity. Apply the same separation to compliance exports and notification destinations. Local root and database administrators remain trusted operators.

## Project and auditor access

The instance operator configures target owners and service accounts. Each account receives a separate token and explicit target grants. The instance auditor can export cross-target evidence. A project auditor can only read the target resources listed in its grants. Use a separate project account for automated evidence collection and rotate credentials at the organization gateway or in the service environment. [Credential configuration](../../SECURITY.md)

The controlled fixture below uses two live loopback APIs, distinct databases and credentials. It tests colliding target IDs, cross-organization requests, worker schedule enumeration and evidence exports. It runs as one test user. Host filesystem isolation requires the separate OS identities above.

```sh
python3 rust/qualification/organizations.py /absolute/path/to/ase
```

Define shared project grants once with a team directory in the same accounts
file. Effective access is the union of explicit target IDs and the targets of
each assigned team. Project ownership and permission grants are independent.
Reassigning an operational owner does not implicitly share its inventory.

```json
{
  "teams": {"payments": [3, 7]},
  "accounts": [
    {"name": "payments-reviewer", "token_env": "ASE_PAYMENTS_REVIEW", "teams": ["payments"]},
    {"name": "export-job", "token_env": "ASE_EXPORT_JOB", "targets": [7]}
  ]
}
```

The dashboard uses `GET /api/session` to show authorized controls and projects.
Instance operators and auditors can review the effective access matrix at
`GET /api/access`. Export pages of the mutation journal via
`GET /api/audit?after=0` and advisory evidence via
`GET /api/exposure?advisory=GHSA-m5pq-gvj9-9vr8&sla_days=7`.
Include the organization, timestamp and page cursors when collecting evidence.
