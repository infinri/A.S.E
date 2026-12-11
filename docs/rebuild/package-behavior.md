# Package behavior evidence

A.S.E. can read saved GuardDog 3.2.0 single-package JSON scans and original OpenSSF Package Analysis strace JSON. Both commands work from local files without a configured database. The commands read reports and produce summaries. Run analysis on a separate, isolated provider runner and retain the original reports privately.

## Static source and metadata evidence

```sh
ase package-behavior --report guarddog.json --purl 'pkg:npm/ase-guarddog-fixture@1.0.0'
```

GuardDog reports rule matches from source and package metadata. A.S.E. keeps rule IDs, match counts, failed rule IDs and the report SHA-256. An empty result means no signals in the rules recorded in that report. A failed scan or missing rule coverage leaves the result unknown. When GuardDog reports a package version, A.S.E. checks both the reported name and the version against the requested package URL. Local scans with no reported version rely on the operator's asserted subject. The output contains neither package source snippets nor provider error messages. These are reviewable heuristics with no effect on vulnerability matches, risk decisions or remediation state. [GuardDog documentation](https://github.com/DataDog/guarddog)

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
python3 rust/qualification/package_observations.py target/debug/ase "$reports"
```

The [replay script](../../rust/qualification/package_observations.py) checks
the original report digests, exact package bindings, successful, failed and
absent phases, legacy field coverage and rejection of wrong versions. All five
replays passed on Linux x86-64. Organization persistence, policy, review and
notification decisions remain part of V3-04.

A separate first-party PyPI fixture produced one GuardDog 3.2.0
`capability-filesystem-delete` heuristic for an ordinary cleanup function
containing `path.unlink(missing_ok=True)`. A companion fixture using only
`path.exists()` produced zero matches for that rule. A.S.E. preserved the
operator-asserted subject scope and identified the finding as a source
heuristic. GuardDog read the local fixture files without running them.
The host lacked GuardDog's kernel sandbox. The test used its unsandboxed
mode only on these two first-party files.

The existing notification and exception tables reference advisory
evaluations and occurrences. Direct OSV MAL records can already follow
that lifecycle. Behavioral observations require separate review state and
an auditable route into organization policy, prioritization and notification.
