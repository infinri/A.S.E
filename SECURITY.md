# Security policy

## Supported versions

The standalone A.S.E. V2 release candidate is the current development line. Security reports are welcome against this line. Production acceptance and the standalone support policy are pending owner authorization. The historical PHP integration has a separate release history.

## Reporting a Vulnerability

Please do not disclose an unpatched vulnerability in a public issue, discussion or pull request.

Email **lucio.saldivar@infinri.com** with subject `[ASE security] <short summary>`. Include the affected version or commit, environment, impact, safe reproduction steps and suggested mitigation if available. Remove credentials, customer data and secrets. Request a secure transfer method if necessary.

The existing disclosure policy targets acknowledgment within 72 hours, initial triage within seven days and high or critical fixes within 30 days. For low-severity issues, maintainers provide status updates at least every 14 days until closure. Disclosure is coordinated with the reporter, with a maximum embargo of 90 days. If a fix is unavailable by day 90, publish mitigation guidance. Reporters receive credit unless they request anonymity.

Only test systems you own or are authorized to assess. Report upstream-only issues to the relevant provider; report A.S.E.'s integration or trust-boundary defects here.

## Secure operation

Use verified release artifacts, least-privilege service identities, separate organization databases and credentials, protected backups, and private authenticated dashboard access. Review provider permissions, outbound data transfers and coverage gaps. Never execute untrusted workloads in ordinary discovery. Use isolated trusted environments for runtime collectors.

- [Operational security, scoped access and audit](docs/security-operations.md)
- [Release signature verification](docs/rebuild/release.md)
- [Organization isolation](docs/rebuild/organization-deployment.md)
- [OIDC gateway](docs/rebuild/oidc-gateway.md)
- [Engineering and owner acceptance](docs/rebuild/engineering-completion.md)

Engineering qualification is not independent security certification. No scanner can guarantee that an environment is secure.
