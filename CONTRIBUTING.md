# Contributing to A.S.E.

Thank you for helping improve A.S.E. Read the [code of conduct](CODE_OF_CONDUCT.md) and [security policy](SECURITY.md) first.

For bugs, use GitHub Issues with the exact version or commit, operating system, database and provider versions, expected and actual results, and a minimal safe reproduction. Remove tokens, private inventories and customer information. Report security vulnerabilities privately.

For changes, branch from current master, keep changes focused, explain why they are needed, update user documentation and add regression tests. Use established providers and shared application services rather than duplicating engines or database business rules.

## Development

Use Rust 1.100.1 and a C toolchain. From the repository root:

```sh
cargo +1.100.1 fmt --all -- --check
cargo +1.100.1 clippy --locked --all-targets -- -D warnings
cargo +1.100.1 test --locked
cargo +1.100.1 build --release --locked
```

CI disables incremental compilation and uses limited debug information to reduce the build cache on disposable runners. To reproduce the test build locally, run `CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=1 cargo +1.100.1 test --locked` in a POSIX shell. Debug assertions and overflow checks remain enabled. Local development and release profiles keep their usual settings.

Run relevant opt-in contracts and native qualification when affected. See the [development guide](docs/rebuild/development-testing.md) and [engineering matrix](docs/rebuild/engineering-completion.md). Historical PHP tests remain separate.

Open a pull request describing behavior, tests, compatibility and known limitations. Do not silently weaken coverage, trust controls or migrations. Never commit credentials, production data or private signing material. Do not publish releases or deploy to production without maintainer authorization.

Contributions are subject to the repository's [MIT license](LICENSE). Respect third-party licenses and attribution.
