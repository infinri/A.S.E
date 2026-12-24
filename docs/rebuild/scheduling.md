# Scheduled inventory refresh and provider work

Each target has one persisted schedule. Select the steps and cadence together. The worker claims due jobs using the database lease. A successful job advances its due time. A failed job uses bounded backoff. Pausing or replacing the schedule invalidates its active lease.

## Local monitoring

Configure the pinned Syft executable for refresh and the pinned Grype executable and trusted catalog for scanning. Register a directory or OCI archive, then schedule its target ID. A new registered target can start without a saved inventory.

```sh
ase add /srv/application
ase schedule set --target 1 --every-seconds 3600 --refresh-inventory --scan-grype
ase run-due --trusted-local-providers
ase schedule show --target 1
ase findings --target 1 --provider grype
ase lifecycle --target 1
```

The first step captures the registered source using Syft. The resulting observation has Syft origin and unknown deployment context. Existing declared or deployed assertions stay with their originating observations. A refresh that differs only in the top-level CycloneDX serial number or metadata timestamp retains the previous immutable Syft snapshot and updates its refresh time. Other document changes select a new snapshot. Scheduled refresh requires the registered path to still resolve to its approved location.

Grype scans the selected CycloneDX or SPDX 2.3 JSON inventory and evaluates its saved report. The worker reuses a scheduled scan only for the same selection generation, verified executable pin and validated catalog build and schema. Grype's offline catalog status command checks the current cache before reuse. Reselecting a previously observed deployment advances the generation and triggers a fresh scan. If execution stopped after saving a scan but before evaluation, the next attempt can evaluate the saved report. The receipt includes the snapshot, scan and evaluation IDs for completed steps.

Grype checks the local catalog's age and integrity on each scan. For a worker
authorized to reach Anchore, start it with `--refresh-grype-catalog` and a writable
profile. The worker checks on startup and every six hours, retries a failed check
after 15 minutes, and validates a replacement in a separate cache before changing
the profile. It continues processing jobs while the check runs. Failed checks
leave the current cache in place and scans still enforce the existing age limit.
The updater sends no project inventory. Workers started without this flag use the
operator-provided catalog and require a separate refresh procedure.
[Anchore database maintenance](https://oss.anchore.com/docs/guides/vulnerability/database/)

Select just `--refresh-inventory` for inventory-only monitoring, or just `--scan-grype` for a target with an independently captured inventory. The worker leaves local jobs unclaimed until authorized with `--trusted-local-providers`. A foreground worker started with `ase start` also accepts the local authority explicitly enabled by the setup profile.

## Remote inventory refresh

Use `--refresh-inventory --allow-source-lookup` during schedule setup to select a registered hosted repository or a digest-pinned OCI referrer source. Pass `--refresh-source EXACT_REGISTERED_SOURCE` to `ase run-due` or `ase start`. Jobs with an additional Grype step require local provider authorization as well. The schedule uses the same lease, generation check and raw inventory persistence as local capture. A remote SBOM retains imported origin and declared context. Supply scoped bearer credentials and registry authorization as described in [repository and registry acquisition](discovery-sources.md#private-repository-and-oci-acquisition).

## OSV and combined schedules

```sh
ase schedule set --target 1 --every-seconds 3600 --scan-grype \
  --rematch --allow-provider-upload --allow-advisory-lookup
ase run-due --trusted-local-providers --allow-advisory-lookup --allow-provider-upload
```

OSV rematching requires authorization at schedule setup and worker invocation. Upload consent binds to the selected observation. A changed selection requires another explicit authorization. `--refresh-inventory` and `--rematch` are mutually exclusive because refresh can select a new observation. For existing OSV matches, enable `--allow-advisory-lookup` without `--rematch` to reevaluate the saved data. Each worker claims only schedules for which it has every required permission. Local-only jobs perform no OSV lookups or uploads.

An OSV HTTP 429 response with a valid `Retry-After` header sets a minimum wait for that schedule's next attempt. The worker accepts delta seconds and HTTP dates, with a maximum provider-requested wait of one hour. The normal backoff still applies when it is longer. An unavailable provider leaves the previous evidence in place.

Provider failures, stale evidence and an expired lease leave a failed or superseded attempt in the worker output. Inspect the step receipts, `ase schedule show` and `ase doctor`. To stop future claims, run `ase schedule pause --target 1`.

## Reproduce the storage checks

```sh
cargo test --locked scheduled_local_publication_contract
cargo test --locked repeated_syft_capture
cargo test --locked scheduled_rematch_contract -- --ignored --test-threads=1
cargo test --locked scheduled_local_publication_contract -- --ignored --test-threads=1
```

Set the PostgreSQL, MySQL and MariaDB test profile URL and CA variables for the opt-in server checks. The shared contract exercises permission-scoped claims, bootstrap, same-selection deduplication, competing publication, rollback to earlier bytes, paused leases and stale publication. The existing OSV contracts check upload authorization, newly published advisories and dropped leases.

## December 8 validation

A fresh Linux SQLite setup installed the pinned Syft 1.57.2 and Grype 0.122.0 archives using the offline installer and current v6.1.10 catalog built at 2026-12-08T06:21:43Z. With `ASE_CONFIG` pointing to the generated profile, the operator registered the public Debian root filesystem, scheduled refresh and Grype, then ran `ase start --once`. The OSV-only worker claimed zero local jobs. Reconfiguring the same interval to make the schedule immediately due exercised another refresh. Both worker runs reported the same immutable snapshot, Grype scan and evaluation IDs. The SQLite OCI archive replay also covered replacing the archive at its registered path. For affected, unchanged, patched and rolled-back contents, the worker returned scan IDs 2, 2, 3 and 4.

Each historical server profile passed all six matching binary tests, the inventory CLI contract including atomic monitored registration and declared product discovery, and the published-schema upgrade fixture. The database services ran in disposable containers reachable only on loopback with verified TLS. The control binary came from `b9393f9` and embeds the same published migrations as merged `4fb983b`. Reproduction commands are in the [operational health guide](operational-health.md) and above.

| Historical database image | Official image manifest SHA-256 |
| --- | --- |
| PostgreSQL 17.12 | `97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9` |
| MySQL 8.4.10 | `8dbcf531a03aade657e181b9cf2f1d1803ce621a1d55610cb44cb531ab7d7db6` |
| MariaDB 11.8.9 | `e1d5495f445654134f226f55a41ce0da227116f6f27f283101f405c794d841fc` |

The same seven DB contracts passed on PostgreSQL 18.1, MySQL 8.0.44 and MariaDB 11.4.14. Those profiles also ran the health and upgrade checks recorded in the operational health guide. The local provider tests exercise operator-controlled fixtures. Hosted notification delivery and multi-platform service supervision require their own validation.

Each historical server also ran the public Debian root filesystem through
`ase add PATH --monitor-local` and `ase start --once`. The worker persisted
a Grype evaluation containing CVE-2024-2511. A second due cycle captured the
unchanged source and returned the same snapshot, scan and evaluation IDs.
Use the [public Debian fixture setup](validation.md#offline-distro-advisory-provider),
configure the two verified providers and the server driver in one profile,
and run the following against a disposable database.

```sh
ase --config ase.toml add "$ASE_TEST_ROOTFS" --monitor-local
ase --config ase.toml start --once --trusted-local-providers
ase --config ase.toml lifecycle --target "$target" --limit 500
ase --config ase.toml schedule set --target "$target" --every-seconds 300 --scan-grype --refresh-inventory
ase --config ase.toml start --once --trusted-local-providers
```

Set `target` to the ID returned by registration. Compare
`refreshed_snapshot_id`, `grype_scan_id` and `grype_evaluation_id` from
both worker receipts. The server containers were stopped after validation.
