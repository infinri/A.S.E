# Set up Syft and Grype

Syft discovers software in trusted local directories and OCI archives.
Grype scans a stored CycloneDX or SPDX 2.3 JSON inventory using a preseeded
local advisory database. A.S.E. passes the original SBOM bytes to Grype.
Verified distribution remediation still requires CycloneDX deployment evidence.
Configure each provider once and reuse the settings across targets.

On memory-constrained workers, setting `syft_memory_limit_mib = 512` under
`[providers]` gives configured local Syft discovery a soft Go runtime memory
target. Use a container or service cgroup for hard resource limits and
qualify representative inputs. [Deployment benchmark](deployment-feasibility-2026-12.md#syft-memory-tuning)

## Install a pinned release

Use an operator-controlled installation directory. The installer selects the
official archive for the operating system and architecture of the running
A.S.E. executable.

```sh
ase provider install syft --directory "$HOME/.ase/providers" --allow-download
ase provider install grype --directory "$HOME/.ase/providers" --allow-download
```

On Windows, use an operator-controlled directory such as
`"$env:LOCALAPPDATA/Ase/providers"` in PowerShell. For an offline
installation, replace `--allow-download` with `--archive` and the matching
official release archive path.

```sh
ase provider install syft --directory "$HOME/.ase/providers" \
  --archive /media/releases/syft_1.57.2_linux_amd64.tar.gz
```

The compiled pins use the publisher's release checksum manifests. The archive
must match the embedded SHA-256 before A.S.E. reads any archive entries.
Download mode restricts redirects to GitHub and its official asset host over
HTTPS. A.S.E. caps transfer and expansion sizes, reads only the expected
executable into the destination, and publishes it with a versioned filename.
An existing file at that path is preserved. The command makes no provider
version calls and runs no provider code. The [publisher verification procedure](provider-provenance.md) checks
the signed release manifest, pinned workflow identity and archive bytes.

The output contains `provider_config.executable` and
`provider_config.sha256` for the matching configuration section below. Retain
your previous version and configuration pin until the new version passes
`provider verify`. Grype additionally requires a verified local database
cache before scanning.

| Host | Pinned official assets |
| --- | --- |
| Linux x86-64 and ARM64 | Syft 1.57.2 and Grype 0.122.0 |
| macOS x86-64 and ARM64 | Syft 1.57.2 and Grype 0.122.0 |
| Windows x86-64 | Syft 1.57.2 and Grype 0.122.0 |
| Windows ARM64 | Syft 1.57.2 |

Host combinations without a pinned archive can follow the manual procedure
below. To advance a built-in version, update the reviewed checksum pins and
qualify the new archives before distribution.
[Syft release](https://github.com/anchore/syft/releases/tag/v1.57.2) ·
[Grype release](https://github.com/anchore/grype/releases/tag/v0.122.0)

### Installer validation

The Linux x86-64 installer downloaded and installed both pinned releases from
GitHub. It also installed the same two archives from local files. The online
and offline executables matched each other and the separately checksum-verified
release binaries byte for byte. All 11 embedded archive digests matched the
publisher manifests.

```sh
cargo test --locked provider_install
```

The default suite exercises both archive readers, digest mismatch, link and
path rejection, destination collision, and rejected redirect authorities.
Native macOS and Windows installer and provider smoke tests remain open, as
do ARM64 execution and provider cache bootstrap qualification.

## Manual installation

1. Select a release for your operating system and architecture. Verify the
   release archive against the publisher's checksum and signature material
   before extracting it. Use the releases and fixture versions in the
   [validation record](validation.md) to reproduce the qualified Linux setup.
   [Syft releases](https://github.com/anchore/syft/releases) ·
   [Grype releases](https://github.com/anchore/grype/releases)
2. Put the executable in an operator-controlled directory and record the
   SHA-256 of the **extracted executable**. Use `sha256sum` on Linux,
   `shasum -a 256` on macOS, or `Get-FileHash -Algorithm SHA256` in PowerShell.
3. For Grype, provision a trusted schema 6 cache with the verified Grype
   binary before scanning. Follow the [Anchore database instructions](https://oss.anchore.com/docs/guides/vulnerability/database/)
   and make the cache root available to A.S.E. The scan reads
   `6/vulnerability.db` under that root.
4. Add the provider configuration to `ase.toml`. Replace each digest
   placeholder with the executable's 64-character hexadecimal digest.
   Include the sections for the providers you use.

```toml
[providers.syft]
executable = "/opt/ase/providers/syft"
sha256 = "REPLACE_WITH_SYFT_EXECUTABLE_SHA256"

[providers.grype]
executable = "/opt/ase/providers/grype"
sha256 = "REPLACE_WITH_GRYPE_EXECUTABLE_SHA256"
db_cache = "/var/lib/ase/grype-cache"
```

Use absolute paths. On Windows, use TOML literal strings such as
`'C:\Ase\Providers\syft.exe'`.

```sh
ase --config ase.toml provider list
ase --config ase.toml provider verify syft
ase --config ase.toml provider verify grype
```

`provider list` reports which provider settings are present. `provider verify`
checks pinned executable bytes and, for Grype, the cache file layout and
containment. Both commands operate without opening the database or launching
the providers. A discovery or scan stages and verifies its own executable
copy before launching it. Grype additionally verifies its database integrity
and freshness during a scan.

```sh
ase --config ase.toml discover /srv/app --target 1 --trusted-source
ase --config ase.toml scan --target 1 --provider grype --trusted-provider-data
```

Discovery stores exact CycloneDX bytes in the selected SQLite, PostgreSQL,
MySQL, or MariaDB profile. Use `--source-kind oci-archive` for a trusted local
OCI archive. Discovered inventory records `syft` as its origin and
`unknown` as its deployment context.

Each invocation still requires the applicable trust flag. The providers run
with the invoking account's OS permissions. For a one-off override, pass
`--syft` with `--syft-sha256` or `--grype` with `--grype-sha256`. Use
`--grype-db-cache` to select a different trusted cache for one scan. For regular
upgrades, verify the new release, replace the configured path and pin together,
and rerun `provider verify`.

## Prepare and qualify a native preview archive

Build with the pinned Rust toolchain. Packaging produces a host-specific
ZIP on Windows or tar.gz on Unix and a companion SHA-256 file. Keep the
checksum with the build evidence. Distribution signatures and trusted
provenance require the release signing process.

```sh
cargo build --release --locked
python3 qualification/package.py target/release/ase dist
python3 qualification/native_install.py target/release/ase
```

On Windows pass target/release/ase.exe. The qualification command builds
a temporary archive, verifies its checksum, unpacks it, provisions pinned
providers and a current catalog, registers a local project, verifies the
persisted component, runs its first assessment, and checks that an idle
restart leaves it alone. It also verifies that setup refuses to replace
an existing profile. The Linux offline variant accepts
`--offline-fixture DIR` containing syft.tgz, grype.tgz and cache/.

### Upgrade and restore rehearsal

Keep both executables and a database recovery point. Stop writers, take
a SQLite online backup or verified native server backup, and retain the
previous configuration, provider pins and catalog. Exercise the candidate
against a restored copy before directing a worker to the production data.
A rollback to the recovery point discards later writes on the copy. Plan
how to reconcile any deliveries already accepted by external receivers.

```sh
python3 qualification/upgrade.py /path/to/prior/ase /path/to/candidate/ase
```

On Linux amd64, the release executable from 2b5455b initialized a database
and registered an owned declared inventory. The candidate read the same
target, component and provenance and added a new target. The prior
executable then reopened an integrity-checked pre-upgrade restore point.
This covers the Rust preview-to-preview path. The historical PHP product,
signed update channel and native server recovery retain separate gates.

### Verify an archive before unpacking

The packager normalizes entry order, permissions and timestamps. Repacking
the same Linux executable and documentation produced byte-identical
archives. This checks archive reproducibility; compiler reproducibility
requires a separate controlled build.

For an operator-managed Ed25519 signing key, run the following on the
signing host with OpenSSL 3. Keep the private key there. Deliver the
trusted verification key to the operator independently of the archive.

```sh
openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY" -in "$ARCHIVE" -out "$ARCHIVE.sig"
```

On the installation host, verify before unpacking either the candidate
or the retained prior archive. Stop if verification fails.

```sh
openssl pkeyutl -verify -rawin -pubin -inkey "$TRUSTED_PUBLIC_KEY" -in "$ARCHIVE" -sigfile "$ARCHIVE.sig"
```

A local rehearsal used an ephemeral qualification key for a prior binary
and a candidate archive. Both signatures verified and a modified archive
was rejected. Production distribution still needs an authorized publisher
identity, key custody and rotation procedure. The rehearsal published
nothing.

For the production candidate build, build inventory, owner signature and
verified upgrade procedure, see [native releases](release.md).
