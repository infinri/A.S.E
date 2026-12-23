# Storage management

[December 23 storage measurements](../audit/storage-2026-12.md) · [Provider configuration](local-providers.md) · [Database backup and recovery](server-backup.md)

## Volume requirements

Provision **16 GiB of usable A.S.E. data volume** for the measured 1 to 100 project mix with one shared catalog, replacement staging, a short rollback window and scanner scratch. Use **24 GiB** when that volume regularly holds raw catalog refresh input or local backups. Budget operating system files, container images and independently retained backups separately. The current shared catalog and pinned executables occupy about 4.37 GB. The measured pins used about 110 MB of scratch per active scan, before adding source checkout and OCI extraction space. A refresh must have room for the active catalog and a full replacement at the same time. Add database engine files, logs and maintenance storage when a server database shares the volume. [Storage measurements and capacity model](../audit/storage-2026-12.md#deployment-budget)

## Runtime and refresh

- Maintain one versioned Grype catalog per compatible schema and trust domain. Point workers at that catalog through `providers.grype.db_cache` and mount it read-only where supported. Keep the executable pins, Grype build, schema and catalog digest with the deployment manifest. Give each project its own inventory and assessment records.
- Give one updater write access. Use a private staging location and budget room for the current catalog, a full replacement, and the archive or raw input if stored locally. Check Grype validity, age, schema, digest and a known local match before publication. Activate a versioned cache by switching the worker profile or mount and drain workers before retiring the previous catalog. Keep a validated rollback copy for the refresh rollback window.
- If an update fails, keep the previous validated catalog active. Check writer state and open handles before reclaiming staging files. Retain any interruption artifacts required by a recovery drill. Use a dedicated scratch location with a deployment-specific limit. Size it for the maximum concurrent scanners and their inputs. Normal exits clean staging files and process-private executable copies. A forced termination can leave scratch directories, which are eligible for cleanup after the owner confirms the job has ended.
- Keep database backups and any customer-specific export on a separate retention schedule. Store copies in protected backup storage with their verified checksums. Budget WAL, binlogs, server undo and online index maintenance independently of application table bytes.

## Database lifecycle

Leave a project paused when the operator needs to resume its history. Use the confirmed purge operation to permanently remove project-owned application records. Stop or drain in-flight work first. Purge retains the audit receipt, the nonreusable project ID and organization-level evidence. Apply retention and deletion policy separately to backups, exported evidence and external destinations.

New data uses lossless packing where worthwhile. Old records remain readable. To reclaim existing space, take and verify a backup, pause writers, and use `migrate-database --to-config` to populate a fresh destination. Run the same command with `--verify-only` before cutover. Keep the source until the new instance passes validation and its backup restores successfully. Plan for the source, destination and backup to coexist through the rollback window. Use a pre-upgrade database backup with the matching older binary if rolling back across the storage migration.

Packed inventory reads enforce the 16 MiB decoded limit and validate the zlib stream and declared length. A corrupt packed record fails the read. Inventory exports and SHA-256 digests use the original bytes. Compare the portable manifests after migration or restoration, and retain the verified recovery point.

Track database allocation, inventory blob bytes, evidence row counts, configured assessment frequency and material changes separately. On SQLite, record the main file, WAL and freelist. On PostgreSQL, measure database and WAL separately. On MySQL and MariaDB, table data plus index statistics are estimates, and file-per-table allocation and server logs are separate measurements. Database engines can reuse released space. Arrange any filesystem compaction during a maintenance window with a verified backup and enough temporary disk.

## Qualification and cleanup

For ordinary read-only qualification, set `ASE_BENCH_SHARED_CATALOG=1` and `ASE_BENCH_CATALOG_SHA256` to the reviewed hash of `$ASE_BENCH_CACHE/6/vulnerability.db` before running `bench/deployment.sh`. The run retains the seed hash and import metadata. Use an immutable seed and pin the provider version. Keep a private writable cache for refresh drills.

Use the default private copy when verifying cold page residency. Set `ASE_BENCH_DISCARD_COLD_CATALOG=1` with the reviewed `ASE_BENCH_CATALOG_SHA256` to retire the trial's generated catalog after success. The launcher rechecks both the seed and private copy first. It keeps the run metadata, checksums and measured residency, and leaves failed runs available for review. To reconstruct a retired private copy, verify the retained seed's recorded hash and copy only the payload into the original run directory. Keep that case's own `import.json`. A writable replay uses an independent copy.

For historical cleanup, establish a before measurement using allocated blocks and record both the source and retained payload path, byte count and digest. Check running jobs, mounts and open handles, and preserve unique artifacts and logs. Remove only approved duplicates or policy-expired artifacts. Measure the result and verify the retained copy. Never hard-link a writable database or a refresh cache to a retained evidence snapshot.

Use a shared local Cargo dependency cache where compatible, one build target per compatible toolchain and profile, and bounded CI cache and artifact retention. Preserve release executables, deployment configuration, migration ledgers, raw evidence, failures and run checksums before retiring intermediate build outputs. Keep replay archives and scanner payloads with explicit ownership and retention rather than relying on the age of a directory.

## Short storage replay

Use the application baseline and candidate built with the same toolchain. Run the script against a fresh output directory with pinned local scanners and a trusted canonical Grype cache.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 bench/storage.py "$ASE" "$NEW_OUTPUT" "$SYFT" "$GRYPE" "$CACHE" > replay.json
```

For a server engine, pass `--profile "$EMPTY_TLS_PROFILE"` and set the same local loopback test URL and CA variables as [database qualification](../../qualification/database_contracts.sh). Run once per engine and build. Record source revision, scanner and catalog checksums, before and after table sizes, counts, saved IDs and artifact hashes. Compare actual package identities and provider findings across builds. Verify exact raw evidence separately using the same saved input, because Syft emits document timestamps and serial numbers on independent runs. Verify native backups in fresh destinations and compare the migration ledger and portable manifest before restarting workers.
