# Security policy

## Supported versions

The standalone A.S.E. V2 release candidate is the current development line. Security reports are welcome against this line. Production support begins with an authorized signed release; the historical V1 release and PHP/Dependency-Track architecture are not the current standalone product.

## Report a vulnerability

Please do not disclose an unpatched vulnerability in a public issue, discussion or pull request.

Email **lucio.saldivar@infinri.com** with subject `[ASE security] <short summary>`. Include the affected version or commit, environment, impact, safe reproduction steps and suggested mitigation if available. Remove credentials, customer data and secrets. Request a secure transfer method if necessary.

We aim to acknowledge reports within 72 hours, triage within seven days and coordinate disclosure and mitigation with the reporter. These are targets, not guaranteed service levels. The previous policy targeted high/critical fixes within 30 days and coordinated disclosure within 90 days; actual timing depends on severity and a safe fix. Reporters may request anonymity.

Only test systems you own or are authorized to assess. Report upstream-only issues to the relevant provider; report A.S.E.'s integration or trust-boundary defects here.

## Secure operation

Use verified release artifacts, least-privilege service identities, separate organization databases and credentials, protected backups, and private authenticated dashboard access. Review provider permissions, outbound data transfers and coverage gaps. Never execute untrusted workloads in ordinary discovery. Use isolated trusted environments for runtime collectors.

- [Operational security, scoped access and audit](docs/security-operations.md)
- [Release signature verification](docs/rebuild/release.md)
- [Organization isolation](docs/rebuild/organization-deployment.md)
- [OIDC gateway](docs/rebuild/oidc-gateway.md)
- [Engineering and owner acceptance](docs/rebuild/engineering-completion.md)

Engineering qualification is not independent security certification. No scanner can guarantee that an environment is secure.
