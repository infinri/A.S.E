# A.S.E. V2 (Automated Security Evaluator)

**Current development candidate: `2.1.0-rc.1`.** Use a reviewed build in an isolated environment. Public signed V2 packages and production acceptance are pending.

A.S.E. is a self-hosted security monitoring platform written in Rust. It helps individuals and teams discover software, track known vulnerabilities, prioritize risks and verify fixes across applications, servers and software supply chains.

[Get started](docs/getting-started.md) · [Documentation](docs/README.md) · [Security](SECURITY.md) · [MIT license](LICENSE)

## What can A.S.E. do for you?

- **Discover your software.** Register application directories, repositories, container images or software inventories.
- **Find known security risks.** Syft inventories your software and Grype checks it against a local vulnerability catalog. A.S.E. schedules these checks and keeps the evidence. Optional online providers can add intelligence with your permission.
- **Prioritize and notify.** Focus on actionable findings and route alerts to Slack, Teams, email or HTTPS webhooks.
- **Track fixes.** Review proposed updates, verify deployed remediation and reopen findings after a rollback.
- **Manage security in one place.** Use the browser dashboard, command line or API. Configure access, policies and audit history for your team.

## Getting started

A.S.E. runs on your own computer or server. Choose SQLite for a simple setup, or use PostgreSQL, MySQL or MariaDB. The core does not require PHP, Docker, Dependency-Track or an Infinri account.

The [beginner's installation guide](docs/getting-started.md) walks through setup, your first scan and opening the dashboard. Optional providers have their own prerequisites.

## Supported environments

| Area | Supported scope |
| --- | --- |
| Operating systems | Ubuntu x64/ARM64, macOS Intel/Apple silicon, Windows x64 |
| Databases | SQLite, PostgreSQL, MySQL, MariaDB |
| Application ecosystems | Go, Java, Rust, JavaScript/TypeScript, Python, PHP, .NET, Ruby, plus additional provider-dependent inventory coverage |
| Interfaces | Browser dashboard, CLI, authenticated API |

For qualified applications, A.S.E. can show whether a deployed program reaches an affected function. Coverage depends on the provider, build and deployment evidence. A.S.E. does not guarantee detection of every vulnerability. Unknown or incomplete evidence is not proof that software is safe. See [coverage](docs/rebuild/technology-coverage.md) and [function-level evidence](docs/rebuild/function-reachability.md).

## Help and trust

- [Installation and everyday use](docs/getting-started.md)
- [Documentation index](docs/README.md)
- [Report a bug or request a feature](https://github.com/infinri/A.S.E/issues)
- [Report a security vulnerability privately](SECURITY.md)
- [Contributing](CONTRIBUTING.md) and [Code of conduct](CODE_OF_CONDUCT.md)

A.S.E. is MIT-licensed. Native bundles include dependency notices. Optional third-party tools retain their own licenses. The repository retains the [historical PHP integration guide](https://github.com/infinri/A.S.E/blob/90fd28662979f98c508334b78c72e830a9353813/docs/legacy-readme.md).
