# A.S.E. V2 CLI quick start

For guided or unattended installation, the foreground worker and the authenticated
local dashboard, see [local monitoring and onboarding](monitoring.md).

See [notification outbox](notifications.md) for routing saved evaluations and
[local provider setup](local-providers.md) for installing and configuring Syft and Grype.

Run from this checkout with Rust 1.100.1, a C toolchain for bundled SQLite,
and access to the locked Rust dependencies. A.S.E. can read inventories and
evaluate manually supplied risk signals without PHP, Dependency-Track or a
database server.

```sh
cargo build --release --locked
target/release/ase --database ./ase.db init
target/release/ase --database ./ase.db add /opt/storefront --name storefront --owner commerce
target/release/ase --database ./ase.db targets
target/release/ase --database ./ase.db import ./inventory.cdx.json --target 1
target/release/ase --database ./ase.db inventory --target 1
target/release/ase --database ./ase.db inventory --target 1 --raw > exported.cdx.json
```

Syft remains the default for managed discovery. If your build already provides
a CycloneDX JSON SBOM from cdxgen or another generator, import that file with
`ase import ./bom.json --target 1 --context declared`. Use the matching
registered target. For example, run `cdxgen -o bom.json /path/to/project` in
your approved build environment and pass the produced file to ASE. Generator
coverage depends on its input and configuration.

Replace `1` with the ID returned by `add`. Import detects CycloneDX JSON
and SPDX 2.3 JSON from the document header.
Registration stores the target identifier and owner. For an existing local
directory, `add` also records its canonical path for subsequent discovery.
Use `add --source-kind directory` to require an existing directory. A source
identifier such as `repo:storefront` can still be registered for manual
inventory import or discovery with an explicit path. Use a dedicated,
operator-controlled database directory and keep the database private. The
default path is `ase.db` in the current directory. Alternatively pass
`--config ase.toml` with the following configuration.

```toml
[database]
driver = "sqlite"
path = "ase.db"
```

Run `ase --config ase.toml doctor` to check the migration ledger and configured
Syft and Grype executable pins. The Grype configuration check also inspects the
local cache layout. The command reads persisted operational evidence and prints
JSON. It exits unsuccessfully when a check fails.

| Evidence | How to interpret it |
| --- | --- |
| Inventory | Each target reports the last successful import or discovery, including byte-identical refreshes. The freshness window is seven days. Existing heads have unknown refresh time until their next successful refresh. |
| Advisory matching | Doctor checks the selected observation's latest OSV or Grype scan against a 24-hour window. It reports OSV skipped components and exact-selector coverage, Grype ignored matches, and known untracked Grype findings. Grype catalog age uses the existing five-day verification rule. |
| Advisory enrichment | OSV evaluation and KEV/EPSS lookup timestamps use a 24-hour window. Each source retains its own lookup state and publication dates. A scan with no saved evaluation has unknown enrichment. |
| Scheduler | Each target reports a paused, unconfigured, running, due, failing or overdue schedule, including expired leases and changed upload consent. Work becomes overdue after a full additional schedule interval. |
| Notification delivery | The outbox reports counts by state, due work, expired leases, and the latest 20 terminal failures with evaluation and destination. Retrying or failed deliveries, expired leases and work waiting over an hour degrade health. Inspect a failure with `notify status --evaluation ID`. |

An unused optional provider appears as unconfigured. An empty installation
reports `no_targets`. A healthy target with no enabled schedule reports manual
monitoring at the installation level. Review each target's coverage before
drawing conclusions from its findings. All doctor checks are local reads and
use saved provider evidence.

Relative configured database paths resolve beside the configuration file.
The parent directory must exist. Inventory input is limited to 16 MiB. A
repeat import of byte-identical input for the same target reuses its immutable
snapshot. `inventory --raw` returns the exact input in its original format.
The default view shows normalized components, selected package relationships,
document metadata and the snapshot's provenance.

```sh
target/release/ase import ./project.spdx.json --target 1 --context declared
target/release/ase import ./deployment.spdx.json --target 1 --context deployed
```

Use `declared` for an SBOM that describes expected dependencies and `deployed`
when you know it describes a deployment. These values record an operator
assertion. Ordinary imports, local Syft directory discovery and pre-upgrade
inventories use `unknown` context. The same bytes can retain multiple contexts
without duplicating the snapshot. Repeating the same input, origin and context
reselects existing provenance with its original recording time.

SPDX import retains eligible package URLs, identifiers, package dependency
edges and unambiguous scope information. Other SPDX details and unsupported
relationships remain available in the original document. Raw export preserves
the input format and does not convert between formats.

To discover a trusted local directory, supply an absolute path to the extracted
Syft executable and the SHA-256 of that executable. Obtain Syft from its official
release and verify the release archive before extracting it.

```sh
target/release/ase discover --target 1 \
  --syft /opt/tools/syft --syft-sha256 "$ASE_SYFT_SHA256" --trusted-source
target/release/ase coverage --target 1
```

Omit the path to use the target's registered local source. Run discovery on
the host that holds that source. A.S.E. requires fresh operator trust for each
invocation. Pass a path to discover a different trusted local source without
changing its registration. A.S.E. verifies and executes a private copy, isolates
provider configuration,
clears inherited environment settings, disables Syft updates and documented
network enrichment, and bounds runtime and output. Syft retains the local
account's OS permissions. Use this command on directories you trust the
provider to read and run under an account scoped to the intended files.
This adapter has been exercised with Syft 1.57.2 on Linux amd64.
See the [Syft configuration reference](https://oss.anchore.com/docs/reference/syft/configuration/)
and [official releases](https://github.com/anchore/syft/releases).

`coverage` reports the registered local source kind, the selected inventory
if present, and OSV selector eligibility without contacting a provider. It
lists recorded components that OSV would skip, including packages from
unsupported ecosystems and components without consistent versions. An empty
or missing inventory cannot show whether uncatalogued components are present.
Review saved provider reports for actual query coverage.

To consult the public OSV service, explicitly authorize sending the inventory's
eligible package names and versions. The request does not include source files,
target names, owners or repository identifiers. Review inventories that contain
private package identities before authorizing the query.

```sh
target/release/ase --database ./ase.db scan --target 1 --allow-provider-upload
target/release/ase --database ./ase.db findings --target 1
target/release/ase prioritize --cvss 9.0 --epss 0.10 --kev false
```

The OSV adapter is limited to exact, eligible Cargo, Composer, Go, Maven,
npm, NuGet, PyPI and RubyGems selectors. Qualifiers, subpaths, conflicting
versions, unsupported identities and CPE-only components are skipped and
reported. The live adapter has one affected/fixed advisory regression per
eligible ecosystem. An empty advisory result only describes that upstream query.
Stored report provenance identifies the selected context at scan time.
`current_inventory` compares snapshot bytes and `current_provenance` compares
the selected provenance record. Both describe selection independently of
report age. A query with no eligible components makes no provider request and
creates no report.

`prioritize` accepts a numeric CVSS base score or a CVSS vector, plus optional
EPSS and yes/no evidence for KEV, ransomware and installed status. Missing
signals are preserved. Its result is a decision on the evidence supplied,
without automatic advisory enrichment or notification.

For private and hosted sources, see the [source guide](discovery-sources.md). The
[monitoring guide](monitoring.md) covers continuous assessment and the operator
dashboard. The [owner acceptance checklist](v2-owner-acceptance.md) records
the remaining steps before production use.

## Containers and root filesystems

Use the same verified Syft binary for a local OCI image archive or an unpacked
root filesystem you trust. The original `--trusted-directory` spelling remains
an alias for `--trusted-source`.

```sh
target/release/ase add ./service.oci.tar --source-kind oci-archive --owner platform
target/release/ase discover --target 2 \
  --syft /opt/tools/syft --syft-sha256 "$ASE_SYFT_SHA256" --trusted-source
target/release/ase discover /srv/rootfs --target 2 --source-kind directory \
  --syft /opt/tools/syft --syft-sha256 "$ASE_SYFT_SHA256" --trusted-source
```

Replace `2` with the ID returned by `add`. A.S.E. stages OCI archives of
up to 512 MiB and runs Syft with a 120-second child deadline and bounded
output. The cap counts the input archive bytes. The caller's OS permissions
and resource limits apply to extraction and cataloging. These examples use
local inputs and require no registry or container daemon. Inspect distro PURLs
in the normalized inventory. The public OSV adapter uses ordinary
application-package coordinates. [Syft scan targets](https://oss.anchore.com/docs/guides/sbom/scan-targets/)

## Evaluate saved advisories

```sh
target/release/ase scan --target 1 --allow-provider-upload
target/release/ase evaluate --target 1 --allow-advisory-lookup
target/release/ase lifecycle --target 1
target/release/ase lifecycle --target 1 --report
```

Run `evaluate` again to refresh evidence for the saved advisory IDs against
the same selected scan. Run `scan` again to discover newly matching
advisories. Evaluation sends advisory IDs to OSV and CVE IDs to FIRST EPSS.
The CISA KEV download uses the public catalog or its official mirror.
Evaluation records source coverage and availability. An unavailable source
produces an unknown signal. Each evaluation supports up to 128 distinct OSV
advisories and 200 EPSS lookups. If OSV metadata lookup fails or exceeds its
limit, A.S.E. reports the error and keeps the previous committed lifecycle.
[OSV schema](https://ossf.github.io/osv-schema/) · [CISA KEV mirror](https://github.com/cisagov/kev-data) · [FIRST EPSS data](https://www.first.org/epss/data)

Occurrences are keyed by target, provider, exact versioned package URL and
provider advisory ID. A.S.E. records observations, withdrawals and absence
from a later report. `not_observed` expresses that report's coverage and
carries no remediation claim. An occurrence observed again retains its
original identity and first evaluation. Current selection requires the
evaluated scan to still belong to the selected inventory and provenance.
Order and page occurrences by ID using `--after` with the returned
`next_after`. Use `--report` to include the complete saved evaluation.

## Scan a local CycloneDX inventory with Grype

Use this profile for distro advisories from a stored Syft inventory. Verify
the Grype release download and the official database archive. Preseed a
dedicated schema 6 database cache under your control. Keep application
updates, database updates and external source enrichment disabled at scan
time. Grype validates database hash and age on every scan.
[Grype scan targets](https://oss.anchore.com/docs/guides/vulnerability/scan-targets/) ·
[Grype database configuration](https://oss.anchore.com/docs/reference/grype/configuration/)

```sh
target/release/ase scan --target 2 --provider grype \
  --grype /opt/tools/grype --grype-sha256 "$ASE_GRYPE_SHA256" \
  --grype-db-cache /opt/ase/grype-db --trusted-provider-data
target/release/ase findings --target 2 --provider grype
```

The scan uses the selected CycloneDX bytes from the configured database, with the same raw
snapshot and provenance links as OSV. The report includes distro identity,
database version/build date, exact or CPE match evidence, and available fix
versions. Grype's report counts describe its results and its ignored matches.
Its distro matches are separate from the OSV enrichment and lifecycle flow.

The tested profile uses Grype 0.122.0 on Linux amd64. It runs with the local
account's OS permissions and trusts the operator-controlled binary and cache
paths. Use OS-level network or filesystem isolation when required by your
deployment. The provider is optional and the tested preseeded database
occupies 3.46 GiB.

## Run scheduled evaluations

Start with an OSV scan for the target's selected inventory. Enable an
interval between 300 and 604,800 seconds. The first evaluation is due
immediately.

```sh
target/release/ase schedule set --target 1 --every-seconds 3600 --allow-advisory-lookup
target/release/ase run-due --max-jobs 4 --allow-advisory-lookup
target/release/ase schedule show --target 1
target/release/ase schedule pause --target 1
```

A local service timer can call `run-due` periodically with an absolute
database path. Each invocation claims at most the configured number of
due evaluations and exits. Workers coordinate through leases in the configured database.
A failed attempt records its outcome and retries with bounded backoff.
Pausing prevents new claims and rejects stale evaluation commits. A lookup
that started before the pause can finish its provider requests.

By default a schedule refreshes risk evidence for saved matches and sends
public advisory identifiers through the consent-gated evaluation path.

To discover newly matching advisories, opt the selected inventory observation
into OSV package uploads. Also grant upload permission to the worker.

```sh
target/release/ase schedule set --target 1 --every-seconds 3600 --rematch --allow-advisory-lookup --allow-provider-upload
target/release/ase run-due --max-jobs 4 --allow-advisory-lookup --allow-provider-upload
```

The rematch uses the existing selected SBOM. After selection changes, authorize
the new observation with `schedule set --rematch`. A runner without the upload
flag leaves rematches due for an authorized invocation. An evaluation-only
schedule can still run on that worker. A failed metadata lookup can leave the
successful match report available in `findings` while its evaluation retries.
