# V2 technology coverage

V2-M2 requires an affected and patched fixture for each advertised
ecosystem. The eight application ecosystems accepted by the OSV adapter
have advisory-specific pairs in the existing live contract. Each
assertion checks one named advisory against both exact selectors. Other
advisories can still affect the patched deployment.

| OSV ecosystem | Public coordinates | Affected | Patched | Advisory |
| --- | --- | --- | --- | --- |
| npm | lodash | 4.17.20 | 4.17.21 | GHSA-35jh-r3h4-6jhm |
| PyPI | Flask | 0.12.2 | 3.1.0 | PYSEC-2018-66 |
| Maven | org.apache.logging.log4j:log4j-core | 2.14.1 | 2.17.1 | GHSA-jfh8-c2jp-5v3q |
| Cargo | regex | 1.5.4 | 1.5.6 | RUSTSEC-2022-0013 |
| Packagist | symfony/http-foundation | 6.4.28 | 6.4.29 | GHSA-3rg7-wf37-54rm |
| Go | golang.org/x/net | v0.16.0 | v0.17.0 | GO-2023-2102 |
| NuGet | Newtonsoft.Json | 12.0.3 | 13.0.1 | GHSA-5crp-9r3c-p9vr |
| RubyGems | rack | 2.2.8 | 2.2.8.1 | GHSA-22f2-v57c-j9cx |

The application and distribution remediation contracts separately verify
affected deployment, qualifying fixed deployment, advisory identity,
and regression. Distribution fixtures cover dpkg packages on Debian 12
and Ubuntu 22.04 and 24.04 with pinned Grype and current catalog evidence.
A supported Ubuntu host can scan targets from other releases. The
`dpkg_remediation_coverage` evaluation field describes the scanned
distribution, and a supported release still requires the advisory and
deployed package proof before closure.
[Remediation fixtures](remediation.md) and [inventory qualification](validation.md).

## Coverage limits

Inventory coverage, advisory matching, deployed function evidence and verified
remediation have separate eligibility rules. Keep provider versions and the
catalog current. Treat omitted selectors and missing deployment evidence as
unknown. Use the specific provider, ecosystem and release receipts when
deciding whether an observed package is covered. Hosted integration and
production workload acceptance are recorded separately in the
[owner checklist](v2-owner-acceptance.md).

## Mixed repositories and infrastructure

The December 8, 2026 Linux CLI run used pinned Syft 1.57.2 to discover
`apps/web/package-lock.json` and `services/worker/Cargo.lock` in a single
temporary repository. The generated inventory contained lodash and regex
with their exact package URLs. Public OSV matched both named advisories
on the affected capture, then omitted each on the patched capture. The
directory capture retained unknown deployment context. The fixture
required no builds, package installation or checkout scripts.

The same run registered a versioned appliance declaration and imported a
CPE-only device inventory. Both reported zero eligible OSV selectors and
a specific skipped component. Exact raw export retained the CPE. An
appliance product/version or CPE alone supplies inventory evidence.
Advisory applicability and verified remediation remain unknown without
an independently qualified provider and matching deployment evidence.
Arbitrary operating systems, proprietary appliances and SaaS products
have no demonstrated detection coverage from this contract.

The inventory regressions also cover absent or inconsistent versions,
ambiguous package identities, missing relationships and unsupported
ecosystems. OSV and Grype coverage, even for the same package, remains
provider-specific. A registered OCI source or polyglot repository can
contain eligible and ineligible components together.

Syft 1.57.2 omits Composer development packages and relationships,
Pipenv development packages, and legacy npm shrinkwrap filenames.
Its npm lock cataloger can link a parent to multiple installed versions
and omit root development edges even with development discovery enabled.
For trusted source and Git discovery, A.S.E. supplements the Syft
inventory with the selected lockfiles. It records package scope and
declared development edge references under each component's `lockfile`
evidence. npm edges follow the installed paths in the lock, including
separate copies of the same package version.

Private npm roots identified by the project manifest and local workspace
or file dependencies retain their versions and graph edges. Public
registry advisory matching requires a registry identity, so discovery
removes inferred package URLs and CPEs from these local entries. It also
removes a Syft link entry when the lock resolves it to the retained local
component. A dependency declared in both runtime and development groups
keeps its runtime edge.

Composer edges connect named locked packages through `require`.
An adjacent `composer.json` supplies the root's production and development
edges. Platform requirements and virtual-provider choices are outside
this graph. Pipenv lockfiles record groups of exact versions and lack
per-package graph edges. VCS and other unpinned entries do not supply
versioned identities. npm links outside the lock and relationships
without a resolvable installed path remain unresolved. Imported SBOMs
and OCI inventories use the source evidence supplied to Syft or A.S.E.
Advisory eligibility describes the selectors in the stored inventory.
For SPDX imports, a component's scope is reported only when all of its
incoming dependency edges establish the same scope. An unscoped use in a
second package leaves the component's scope unknown.

```sh
cargo test --locked --bin ase live_osv_distinguishes_affected_and_fixed_versions -- --ignored
cargo test --locked --bin ase inventory::tests
cargo test --locked --test cli reports_missing_coverage_and_requires_explicit_network_consent
python3 qualification/technology_coverage.py target/debug/ase \
  --syft "$ASE_TEST_SYFT_EXE" --syft-sha256 "$ASE_TEST_SYFT_SHA256" --query-public-osv
python3 qualification/lockfile_discovery.py target/debug/ase \
  --syft "$ASE_TEST_SYFT_EXE" --syft-sha256 "$ASE_TEST_SYFT_SHA256"
```

Omit `--query-public-osv` to replay the passive mixed-repository and
declaration checks offline. The live command authorizes lookup of the
generated public fixture coordinates.

## Pinned OSV and Grype replay

The public capture on December 8, 2026 queried OSV for regex 1.5.4 and
1.5.6 on the same two-component deployed inventory. OSV returned
RUSTSEC-2022-0013 and GHSA-m5pq-gvj9-9vr8 for 1.5.4. Both references
carried the revision `2023-11-08T04:08:33.272453Z`. Grype 0.122.0
reported the GHSA directly for 1.5.4 with fix 1.5.5. Neither provider
reported this advisory for the queried 1.5.6 selector. The Grype catalog
was built at `2026-12-08T06:21:43Z`, schema v6.1.10, archive SHA-256
`dde51daeefba96b3f8c70babb9c74dd5014aeb2c4c20a9d8e2fada011cb92f42`.

The checked-in fixture contains the actual normalized provider reports,
their common inventory and the scan-bound OSV alias evaluation. The
offline regression stores those reports and invokes the ordinary
`correlate` CLI. It requires exactly one correlation covering both OSV
finding indexes and the direct Grype match, and no unmatched findings.
The comparison groups exact package versions using direct Grype application
matches and unambiguous OSV aliases tied to the matched revision. It retains the
original finding indexes and reports differences in published fixed versions
or withdrawal status when both sources supply comparable evidence.
The OSV pin covers these responses and revisions. It supplies no offline
catalog for unrelated packages. [Captured reports](../../tests/fixtures/regex-provider-snapshot.json).

```sh
sha256sum tests/fixtures/regex-provider-snapshot.json
cargo test --locked --test cli correlates_pinned_osv_and_grype_snapshots_offline
```

The fixture SHA-256 is `7c7d52f18c72c917fab131b379e4b5b20c506c627887cabe9d8ddcc3f38ebd43`.
