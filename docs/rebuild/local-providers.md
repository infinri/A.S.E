# Set up Syft and Grype

Syft discovers software in trusted local directories and OCI archives.
Grype scans a stored CycloneDX inventory using a preseeded local advisory
database. Configure each provider once and reuse the settings across targets.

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
