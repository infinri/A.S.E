# A.S.E. — Automated Security Evaluator

**Know what software you run, which security issues matter, and what to fix next.**

A.S.E. is a self-hosted security monitoring platform from Infinri. It helps individuals and teams discover software, track known vulnerabilities, prioritize risks and verify fixes — across applications, servers and software supply chains.

[Get started](docs/getting-started.md) · [Documentation](docs/README.md) · [Security](SECURITY.md) · [MIT license](LICENSE)

## What can A.S.E. do for you?

- **Discover your software.** Register application directories, repositories, container images or software inventories.
- **Find known security risks.** Combine vulnerability intelligence with information about the software you actually run.
- **Prioritize and notify.** Focus on actionable findings and route alerts to Slack, Teams, email or HTTPS webhooks.
- **Track fixes.** Review proposed updates, verify deployed remediation and reopen findings after a rollback.
- **Manage security in one place.** Use the browser dashboard, command line or API; configure access, policies and audit history for your team.

## Getting started

A.S.E. runs on your own computer or server. Choose SQLite for a simple setup, or use PostgreSQL, MySQL or MariaDB. The core does not require PHP, Docker, Dependency-Track or an Infinri account.

The [beginner's installation guide](docs/getting-started.md) walks through setup, your first scan and opening the dashboard. Optional providers have their own prerequisites.

**Release status:** The standalone V2 release candidate has completed documented engineering qualification. Public signed V2 packages, owner-controlled live acceptance and independent specialist acceptance are still pending. Use a reviewed development candidate in an isolated environment; the historical GitHub release is not the new V2 installer.

## Supported environments

| Area | Supported scope |
| --- | --- |
| Operating systems | Ubuntu x64/ARM64, macOS Intel/Apple silicon, Windows x64 |
| Databases | SQLite, PostgreSQL, MySQL, MariaDB |
| Application ecosystems | Go, Java, Rust, JavaScript/TypeScript, Python, PHP, .NET, Ruby, plus additional provider-dependent inventory coverage |
| Interfaces | Browser dashboard, CLI, authenticated API |

Coverage depends on the selected providers and evidence available. A.S.E. does not guarantee detection of every vulnerability. Unknown or incomplete evidence is not proof that software is safe. See [coverage](docs/rebuild/technology-coverage.md) and [function-level evidence](docs/rebuild/function-reachability.md).

## Help and trust

- [Installation and everyday use](docs/getting-started.md)
- [Documentation index](docs/README.md)
- [Report a bug or request a feature](https://github.com/infinri/A.S.E/issues)
- [Report a security vulnerability privately](SECURITY.md)
- [Contributing](CONTRIBUTING.md) and [Code of conduct](CODE_OF_CONDUCT.md)

A.S.E. is MIT-licensed. Optional third-party tools retain their own licenses. Historical PHP/Dependency-Track documentation is available [here](docs/legacy-readme.md).
