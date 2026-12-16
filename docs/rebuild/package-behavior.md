# Package behavior evidence

A.S.E. can read saved GuardDog 3.2.0 single-package JSON scans and original OpenSSF Package Analysis strace JSON. The inspection commands read local reports without opening a database. The organization workflow stores their normalized evidence in the selected profile. Run analysis on a separate, isolated provider runner and retain the original reports privately.

## Static source and metadata evidence

```sh
ase package-behavior --report guarddog.json --purl 'pkg:npm/ase-guarddog-fixture@1.0.0'
```

GuardDog reports rule matches from source and package metadata. A.S.E. keeps rule IDs, match counts, failed rule IDs and the report SHA-256. An empty result means no signals in the rules recorded in that report. A failed scan or missing rule coverage leaves the result unknown. When GuardDog reports a package version, A.S.E. checks both the reported name and the version against the requested package URL. Local scans with no reported version rely on the operator's asserted subject. The output contains neither package source snippets nor provider error messages. These heuristics inform package behavior triage. The advisory lifecycle continues to use separately sourced advisory evidence. [GuardDog documentation](https://github.com/DataDog/guarddog)

### Reproduce with GuardDog 3.2.0

Use two first-party fixture directories, named `with-hook` and `without-hook`. Inside each create `package/package.json`. The nested path is required by the provider's rule. Use these respective contents:

```json
{"name":"ase-guarddog-fixture","version":"1.0.0","scripts":{"preinstall":"echo fixture"}}
```

```json
{"name":"ase-guarddog-fixture","version":"1.0.1"}
```

```sh
guarddog npm scan ./with-hook --rules threat-npm-preinstall-script --output-format=json > with-hook.json
guarddog npm scan ./without-hook --rules threat-npm-preinstall-script --output-format=json > without-hook.json
ase package-behavior --report with-hook.json --purl 'pkg:npm/ase-guarddog-fixture@1.0.0'
ase package-behavior --report without-hook.json --purl 'pkg:npm/ase-guarddog-fixture@1.0.1'
cargo test --locked --test cli inspects_guarddog_signals_without_repeating_sensitive_source_data
```

The GuardDog 3.2.0 first-party fixture run found one source match on 1.0.0 and zero on 1.0.1. Its optional RubyGems metadata refresh returned HTTP 429, outside the selected npm source-rule check. The test host lacked GuardDog's kernel sandbox, so the test used its unsandboxed mode on the two locally authored JSON files. Neither fixture runs its script. The normal command above uses GuardDog's sandbox default. The CLI regression fixture covers a metadata signal, a source match, a provider error, an unsupported result shape and mismatched subjects.

## Dynamic provider observations

```sh
ase package-observations --report strace-result.json --purl 'pkg:pypi/example-widget@1.2.3'
cargo test --locked --bin ase package_observations::
```

A.S.E. accepts the original OpenSSF result envelope with the exact ecosystem, normalized package name and version. It reports per-phase status and counts for file operations, sockets, commands and DNS observations. Missing phases and unavailable categories remain null. The report has no artifact digest to bind the observations to deployed bytes. Its SHA-256 identifies the input report. These counts describe the provider's observed activity and carry no maliciousness verdict. [OpenSSF strace result schema](https://github.com/ossf/package-analysis/blob/fd9788808d4b406113bdd936f31f2b53a4a89b56/docs/data_schema.md)

The public Django 4.1.3 receipt replay returned 8,234 file records, 18 socket records, 5 commands and 2 DNS queries during install. Import reported 5,545 file records and 23 commands. Its socket and DNS categories and the execute phase were absent. The following replay fetches the receipt only. [Upstream result](https://storage.googleapis.com/ossf-malware-analysis-results/pypi/django/4.1.3.json)

```sh
curl -fsS https://storage.googleapis.com/ossf-malware-analysis-results/pypi/django/4.1.3.json -o django-4.1.3.json
printf '%s  %s\n' 47235f1e2b42d31bd9f096ba9a0484b24494b613678b96b563db523d3db6034c django-4.1.3.json | sha256sum -c
ase package-observations --report django-4.1.3.json --purl 'pkg:pypi/django@4.1.3'
```

### Replay original receipts across five registries

The OpenSSF npm receipt for axios 0.15.1 predates the `Delete` field. A.S.E.
preserves read and write counts and leaves the deletion count unknown when any
file record lacks that field. The PyPI receipt for requests 2.32.3 reported a
failed execute phase with partial observations. Its failed status and observed
counts are both retained. Neither receipt contains a deployable artifact digest
or a maliciousness determination.

```sh
reports=$(mktemp -d)
base=https://storage.googleapis.com/ossf-malware-analysis-results
curl -fsS "$base/npm/axios/0.15.1.json" -o "$reports/npm-axios-0.15.1.json"
curl -fsS "$base/pypi/requests/2.32.3.json" -o "$reports/pypi-requests-2.32.3.json"
curl -fsS "$base/rubygems/rake/13.2.0.json" -o "$reports/rubygems-rake-13.2.0.json"
curl -fsS "$base/crates.io/serde/1.0.145.json" -o "$reports/crates.io-serde-1.0.145.json"
curl -fsS "$base/packagist/monolog/monolog/2.11.0.json" -o "$reports/packagist-monolog-monolog-2.11.0.json"
python3 qualification/package_observations.py target/debug/ase "$reports"
```

The [replay script](../../qualification/package_observations.py) checks
the original report digests, exact package bindings, successful, failed and
absent phases, legacy field coverage and rejection of wrong versions. All five
replays passed on Linux x86-64.

A separate first-party PyPI fixture produced one GuardDog 3.2.0
`capability-filesystem-delete` heuristic for an ordinary cleanup function
containing `path.unlink(missing_ok=True)`. A companion fixture using only
`path.exists()` produced zero matches for that rule. A.S.E. preserved the
operator-asserted subject scope and identified the finding as a source
heuristic. GuardDog read the local fixture files without running them.
The host lacked GuardDog's kernel sandbox. The test used its unsandboxed
mode only on these two first-party files.

## Organization review workflow

Import a previously generated receipt and select its evidence ID from the JSON output.

```sh
ase --config ase.toml package-behavior-review import --provider guarddog \
  --purl 'pkg:pypi/example-widget@1.2.3' --report guarddog.json
ase --config ase.toml package-behavior-review list
ase --config ase.toml package-behavior-review show --evidence 1
ase --config ase.toml package-behavior-review decide --evidence 1 \
  --action escalate --actor 'supply-chain-ops' --reason 'Reviewed provider evidence'
ase --config ase.toml package-behavior-review queue --evidence 1
```

Use `--provider openssf` for Package Analysis JSON. Imports are idempotent by
provider, exact registry release and receipt digest. A review shows receipts for
the same release and correlates current inventory selections in the selected
organization database. Each match includes the target, owner, snapshot,
observation and deployment context. Qualified package URLs and version
differences exclude a match. The receipt digest identifies the provider input.
Artifact-level binding stays unknown.
Review results include the dependency scope of each match and count the deployed
targets eligible for urgent routing. Development-only and explicitly excluded
matches remain available for review. A match with production evidence remains
eligible for the deployed route even when other occurrences are development-only.

The assessment reports P1 for an eligible deployed release with GuardDog heuristics where
the report names the release, or when an operator escalates evidence for a
eligible deployed release. Other heuristic and observed dynamic signals are P2.
Absent provider observations leave urgency unknown. All receipts retain
unconfirmed maliciousness. Dismiss and reopen decisions and time-limited
notification exceptions have append-only history. Use `--action except
--for-seconds N` to suppress routing for up to one year, and `--action revoke`
to end the exception early.

Queue P1 notifications for eligible deployed targets using their existing
owner routes. Use the returned target cursor to queue additional pages.
The existing notification worker and `ase notify deliver` use the same
configured destinations, delivery permission, retry transitions and lease
duration as advisory deliveries. Package behavior deliveries have their own
persisted history and stable delivery keys. At claim time the selected
observation, dependency scope and owner route must still qualify. An active
exception or dismissal holds the delivery. The webhook payload carries only the evidence and
target IDs, priority and unconfirmed status.

The dashboard exposes imports, correlation, review, exception and queue
controls under **Package behavior reviews**. The same operations use
`/api/package-behavior`, `/api/package-behavior/{evidence}` and its `/review`
and `/notifications` routes. Operators can write. Instance auditors can read.
Project-scoped credentials receive no organization-wide access. API write
audit events record the authenticated principal and HTTP outcome.

### Reproduce the organization contract

```sh
cargo build --locked
python3 qualification/package_behavior.py target/debug/ase \
  /absolute/path/postgresql.toml /absolute/path/mysql.toml /absolute/path/mariadb.toml \
  --transport
python3 qualification/package_behavior.py target/debug/ase --dashboard
python3 tests/fixtures/database_transfer.py target/debug/ase
python3 qualification/organizations.py target/debug/ase
```

Use empty disposable databases with verified TLS for server profiles. The
fixture always runs SQLite. The transport option uses OpenSSL and a loopback
TLS webhook to exercise notification routing, suppression and delivery.
The dashboard option uses Playwright Chromium and exercises the embedded
operator forms. The populated transfer fixture includes all three package behavior tables.

The Linux x86-64 qualification passed on SQLite, PostgreSQL 17.12, MySQL
8.4.9 and MariaDB 11.4.10, with verified TLS for the three servers and the
webhook. The portable receipt preserved 16 populated tables across five
transfers, including interrupted SQLite recovery. A separate Chromium run
exercised import, review submission and disconnect from the embedded dashboard.
The organization fixture checked two isolated databases and distinct credentials.
