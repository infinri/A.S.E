# Rust development preview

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

Replace `1` with the ID returned by `add` and use a local CycloneDX JSON file.
Registration stores the target identifier and owner. Run a separate discovery or
import command to populate the newly registered target. Use a dedicated, operator-controlled database directory
and keep the database private. The default path is `ase.db` in the current
directory. Alternatively pass `--config ase.toml` with:

```toml
[database]
driver = "sqlite"
path = "ase.db"
```

Relative configured database paths resolve beside the configuration file.
The parent directory must exist. Inventory input is limited to 16 MiB. A
repeat import of byte-identical input for the same target reuses its immutable
snapshot. `inventory --raw` returns the retained original; the default
view shows normalized component data. Imported inventory describes whatever
the source actually observed or declared. It is not evidence of deployment.

To discover a trusted local directory, supply an absolute path to the extracted
Syft executable and the SHA-256 of that executable. Obtain Syft from its official
release and verify the release archive before extracting it.

```sh
target/release/ase discover /opt/storefront --target 1 \
  --syft /opt/tools/syft --syft-sha256 "$ASE_SYFT_SHA256" --trusted-directory
```

A.S.E. verifies and executes a private copy, isolates provider configuration,
clears inherited environment settings, disables Syft updates and documented
network enrichment, and bounds runtime and output. Syft retains the local
account's OS permissions. Use this command on directories you trust the
provider to read and run under an account scoped to the intended files.
This adapter has been exercised with Syft 1.57.2 on Linux amd64.
See the [Syft configuration reference](https://oss.anchore.com/docs/reference/syft/configuration/)
and [official releases](https://github.com/anchore/syft/releases).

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
reported. These eligible selectors are not a tested support matrix for every
ecosystem. An empty advisory result only describes that upstream query.
Stored report provenance identifies the scanned snapshot, even when a later
import changes the target's current inventory. A query with no eligible
components makes no provider request and creates no report.

`prioritize` accepts a numeric CVSS base score or a CVSS vector, plus optional
EPSS and yes/no evidence for KEV, ransomware and installed status. Missing
signals are preserved. Its result is a decision on the evidence supplied,
without automatic advisory enrichment or notification.

This preview covers manual registration, trusted local discovery, CycloneDX
JSON, OSV advisory matching and the standalone SQLite profile. Repository,
organization and container discovery, native legacy migration, automatic risk
enrichment, advisory alias resolution, lifecycle and outbox,
remaining database providers, API/dashboard, enterprise integrations, and
production artifacts are pending.
