// Dispatch identical operations without erasing the SQLx backend type.
macro_rules! with_store {
    ($backend:expr, $store:ident, $operation:expr $(,)?) => {
        match $backend {
            $crate::store::advisory::AdvisoryStore::Sqlite($store) => $operation,
            $crate::store::advisory::AdvisoryStore::Postgres($store) => $operation,
            $crate::store::advisory::AdvisoryStore::Mysql($store) => $operation,
        }
    };
}

macro_rules! snapshot_columns {
    (sqlite) => {
        snapshot_columns!(
            "lower(hex(snapshot.digest))", "snapshot.created_at", "observation.origin",
            "observation.context", "observation.first_recorded_at"
        )
    };
    (postgres) => {
        snapshot_columns!(
            "encode(snapshot.digest, 'hex')", "snapshot.created_at", "observation.origin",
            "observation.context", "observation.first_recorded_at"
        )
    };
    (mysql) => {
        snapshot_columns!(
            "CAST(LOWER(HEX(snapshot.digest)) AS CHAR CHARACTER SET utf8mb4)",
            "CONCAT(LEFT(DATE_FORMAT(snapshot.created_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z')",
            "CAST(observation.origin AS CHAR CHARACTER SET utf8mb4)",
            "CAST(observation.context AS CHAR CHARACTER SET utf8mb4)",
            "CONCAT(LEFT(DATE_FORMAT(observation.first_recorded_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z')"
        )
    };
    ($digest:literal, $created:literal, $origin:literal, $context:literal, $recorded:literal) => {
        concat!(
            "snapshot.id, snapshot.target_id, ", $digest, " AS digest, snapshot.component_count, ",
            $created, " AS created_at, observation.id AS observation_id, ", $origin, " AS origin, ",
            $context, " AS context, ", $recorded, " AS first_recorded_at "
        )
    };
}

// Keep metadata-only reads from fetching the raw SBOM, which can be many megabytes.
macro_rules! snapshot_reads {
    ($dialect:ident, $row:ty, $bind:literal, $selected_head:literal) => {
        pub(in crate::store) async fn inventory_for_snapshot(
            &self,
            snapshot: i64,
        ) -> Result<Vec<u8>> {
            let stored = sqlx::query_scalar(concat!(
                "SELECT raw FROM inventory_snapshots WHERE id = ",
                $bind
            ))
            .bind(snapshot)
            .fetch_optional(&self.pool)
            .await?
            .with_context(|| format!("inventory snapshot {snapshot} does not exist"))?;
            $crate::store::inventory_blob::decode_owned(stored)
        }

        async fn selected_row(&self, target: i64, sql: &'static str) -> Result<Option<$row>> {
            let row = sqlx::query(sql)
                .bind(target)
                .fetch_optional(&self.pool)
                .await?
                .with_context(|| format!("target {target} does not exist"))?;
            Ok(row.try_get::<Option<i64>, _>("id")?.map(|_| row))
        }

        pub(in crate::store) async fn current_snapshot(
            &self,
            target: i64,
        ) -> Result<Option<Snapshot>> {
            self.selected_row(
                target,
                concat!("SELECT ", snapshot_columns!($dialect), $selected_head),
            )
            .await?
            .map(|row| Ok(Snapshot::from_row(&row)?))
            .transpose()
        }

        pub(super) async fn current_inventory(
            &self,
            target: i64,
        ) -> Result<Option<(Snapshot, Vec<u8>)>> {
            self.selected_row(
                target,
                concat!(
                    "SELECT snapshot.raw, ",
                    snapshot_columns!($dialect),
                    $selected_head
                ),
            )
            .await?
            .map(|row| {
                let raw = $crate::store::inventory_blob::decode_owned(row.try_get("raw")?)?;
                Ok((Snapshot::from_row(&row)?, raw))
            })
            .transpose()
        }
    };
}

macro_rules! record_observation {
    (
        $dialect:ident, $connection:ty, ($first:literal, $second:literal, $third:literal),
        $conflict:literal $(, $error:literal)?
    ) => {
        async fn record_observation(
            connection: &mut $connection,
            snapshot: i64,
            origin: InventoryOrigin,
            context: InventoryContext,
        ) -> Result<Snapshot> {
            sqlx::query(concat!(
                "INSERT INTO inventory_observations (snapshot_id, origin, context) VALUES (",
                $first, ", ", $second, ", ", $third, ") ", $conflict
            ))
            .bind(snapshot)
            .bind(origin.as_str())
            .bind(context.as_str())
            .execute(&mut *connection)
            .await
            $(.context($error))??;

            Ok(sqlx::query_as(concat!(
                "SELECT ", snapshot_columns!($dialect),
                "FROM inventory_snapshots AS snapshot
                 JOIN inventory_observations AS observation ON observation.snapshot_id = snapshot.id
                 WHERE snapshot.id = ", $first, " AND observation.origin = ", $second,
                 " AND observation.context = ", $third
            ))
            .bind(snapshot)
            .bind(origin.as_str())
            .bind(context.as_str())
            .fetch_one(connection)
            .await?)
        }
    };
}

pub mod advisory;
mod api_audit;
pub(crate) mod bulk;
pub mod exceptions;
mod inventory_blob;
pub mod java_reachability;
pub mod lifecycle;
pub mod notifications;
pub mod package_behavior;
pub mod portable;
pub(crate) mod portfolio;
pub(crate) mod project_purge;
pub mod remediation;
pub mod schedule;
mod targets;

pub mod exposure;
pub mod mysql;
pub mod postgres;

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{FromRow, Row, SqlitePool};

pub(crate) static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Target {
    pub id: i64,
    pub name: String,
    pub source: String,
    pub owner: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Copy)]
pub(crate) enum Registration<'a> {
    Target,
    Declaration(&'a [u8]),
    LocalMonitor(i64),
}

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub enum InventoryContext {
    #[default]
    Unknown,
    Declared,
    Deployed,
}

impl InventoryContext {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Declared => "declared",
            Self::Deployed => "deployed",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum InventoryOrigin {
    Import,
    Syft,
}

impl InventoryOrigin {
    pub(crate) fn refresh_context(self) -> InventoryContext {
        match self {
            Self::Import => InventoryContext::Declared,
            Self::Syft => InventoryContext::Unknown,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Syft => "syft",
        }
    }
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Provenance {
    #[sqlx(rename = "observation_id")]
    pub id: i64,
    pub origin: String,
    pub context: String,
    pub first_recorded_at: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Snapshot {
    pub id: i64,
    pub target_id: i64,
    pub digest: String,
    pub component_count: i64,
    pub created_at: String,
    #[sqlx(flatten)]
    pub provenance: Provenance,
}

#[derive(Debug, sqlx::FromRow)]
pub struct StoredScan {
    pub id: i64,
    pub snapshot_id: i64,
    pub provider: String,
    pub report: Vec<u8>,
    pub completed_at: String,
    pub current_inventory: bool,
    pub current_provenance: bool,
    #[sqlx(flatten)]
    pub provenance: Provenance,
}

impl StoredScan {
    pub(crate) fn is_current(&self) -> bool {
        self.current_inventory && self.current_provenance
    }
}

pub struct Store {
    pool: SqlitePool,
}

pub(crate) fn page_cursor<T>(
    rows: &mut Vec<T>,
    limit: usize,
    id: impl FnOnce(&T) -> i64,
) -> Option<i64> {
    if rows.len() <= limit {
        return None;
    }
    rows.truncate(limit);
    rows.last().map(id)
}

impl advisory::AdvisoryStore<'_> {
    pub(crate) async fn register_target(
        &self,
        name: &str,
        source: &str,
        owner: Option<&str>,
        registration: Registration<'_>,
    ) -> Result<Target> {
        with_store!(
            self,
            store,
            store
                .register_target(name, source, owner, registration)
                .await
        )
    }

    pub(crate) async fn assign_owner(&self, target: i64, owner: &str) -> Result<bool> {
        ensure!(!owner.trim().is_empty(), "target owner cannot be blank");
        with_store!(self, store, store.assign_owner(target, owner).await)
    }

    pub(crate) async fn list_targets(&self) -> Result<Vec<Target>> {
        with_store!(self, store, store.list_targets().await)
    }

    pub(crate) async fn target_source(&self, target: i64) -> Result<String> {
        with_store!(self, store, store.target_source(target).await)
    }

    pub(crate) async fn import_inventory(
        &self,
        target: i64,
        raw: &[u8],
        count: usize,
        origin: InventoryOrigin,
        context: InventoryContext,
    ) -> Result<Snapshot> {
        with_store!(
            self,
            store,
            store
                .import_inventory(target, raw, count, origin, context)
                .await
        )
    }
}

impl Store {
    pub async fn open(path: &Path) -> Result<Self> {
        let creation = private_open_options().create_new(true).open(path);
        if let Err(error) = creation
            && error.kind() != ErrorKind::AlreadyExists
        {
            return Err(error)
                .with_context(|| format!("could not create database {}", path.display()));
        }
        let path = path
            .canonicalize()
            .with_context(|| format!("could not resolve database {}", path.display()))?;
        ensure!(path.is_file(), "database path must be a regular file");

        let options = SqliteConnectOptions::new().filename(&path);
        Self::connect(options)
            .await
            .with_context(|| format!("could not open database {}", path.display()))
    }

    pub(crate) async fn open_read_only(path: &Path) -> Result<Self> {
        let options = SqliteConnectOptions::new().filename(path).read_only(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }

    async fn connect(options: SqliteConnectOptions) -> Result<Self> {
        let options = options
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;

        // SQLx does not serialize SQLite migrators. Take the database's write
        // lock before reading migration history. SQLx applies each migration
        // in a savepoint within this transaction.
        let mut connection = pool.acquire().await?;
        sqlx::query("PRAGMA busy_timeout = 15000")
            .execute(&mut *connection)
            .await?;
        {
            use sqlx::Connection;
            let mut migration = connection
                .begin_with("BEGIN IMMEDIATE")
                .await
                .context("could not begin SQLite schema migration")?;
            MIGRATOR.run_direct(None, &mut *migration, false).await?;
            migration.commit().await?;
        }
        sqlx::query("PRAGMA busy_timeout = 5000")
            .execute(&mut *connection)
            .await?;
        drop(connection);
        Ok(Self { pool })
    }

    crate::store::targets::target_operations!("created_at");

    async fn insert_target_in(
        connection: &mut sqlx::SqliteConnection,
        name: &str,
        source: &str,
        owner: Option<&str>,
    ) -> Result<Target> {
        sqlx::query_as::<_, Target>(
            "INSERT INTO targets (id, name, source, owner)
             SELECT id + 1, ?, ?, ? FROM target_id_floor
             RETURNING id, name, source, owner, created_at",
        )
        .bind(name)
        .bind(source)
        .bind(owner)
        .fetch_one(connection)
        .await
        .context("could not register target")
    }

    async fn import_inventory_in(
        connection: &mut sqlx::SqliteConnection,
        target_id: i64,
        raw: &[u8],
        component_count: usize,
        origin: InventoryOrigin,
        context: InventoryContext,
    ) -> Result<Snapshot> {
        let digest = Sha256::digest(raw);
        let digest_bytes = &digest[..];
        let component_count =
            i64::try_from(component_count).context("component count exceeds database range")?;

        sqlx::query(
            "INSERT INTO inventory_snapshots (target_id, digest, raw, component_count)
             SELECT id, ?, ?, ? FROM targets WHERE id = ?
             ON CONFLICT(target_id, digest) DO NOTHING",
        )
        .bind(digest_bytes)
        .bind(inventory_blob::encode(raw)?.as_ref())
        .bind(component_count)
        .bind(target_id)
        .execute(&mut *connection)
        .await
        .context("could not store inventory snapshot")?;

        let snapshot_id = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM inventory_snapshots WHERE target_id = ? AND digest = ?",
        )
        .bind(target_id)
        .bind(digest_bytes)
        .fetch_optional(&mut *connection)
        .await?
        .with_context(|| format!("target {target_id} does not exist"))?;

        let snapshot = Self::record_observation(connection, snapshot_id, origin, context).await?;

        sqlx::query(
            "INSERT INTO inventory_heads (target_id, digest, observation_id, refreshed_at) VALUES (?, ?, ?, unixepoch())
             ON CONFLICT(target_id) DO UPDATE
             SET digest = excluded.digest, selection_generation = inventory_heads.selection_generation +
                    CASE WHEN inventory_heads.observation_id = excluded.observation_id THEN 0 ELSE 1 END,
                 observation_id = excluded.observation_id, refreshed_at = excluded.refreshed_at",
        )
        .bind(target_id)
        .bind(digest_bytes)
        .bind(snapshot.provenance.id)
        .execute(&mut *connection)
        .await
        .context("could not mark inventory snapshot as current")?;

        Ok(snapshot)
    }

    record_observation!(
        sqlite,
        sqlx::SqliteConnection,
        ("?", "?", "?"),
        "ON CONFLICT (snapshot_id, origin, context) DO NOTHING",
        "could not record inventory provenance"
    );

    snapshot_reads!(
        sqlite,
        sqlx::sqlite::SqliteRow,
        "?",
        "FROM targets
             LEFT JOIN inventory_heads AS heads ON heads.target_id = targets.id
             LEFT JOIN inventory_snapshots AS snapshot
                 ON snapshot.target_id = heads.target_id AND snapshot.digest = heads.digest
             LEFT JOIN inventory_observations AS observation
                 ON observation.id = heads.observation_id AND observation.snapshot_id = snapshot.id
             WHERE targets.id = ?"
    );

    pub async fn record_scan(
        &self,
        snapshot: &Snapshot,
        provider: &str,
        report: &[u8],
    ) -> Result<i64> {
        ensure!(
            !provider.trim().is_empty(),
            "scan provider must not be empty"
        );

        sqlx::query_scalar::<_, i64>(
            "INSERT INTO provider_scans (snapshot_id, provider, report, observation_id)
             SELECT snapshot_id, ?, ?, id FROM inventory_observations
             WHERE id = ? AND snapshot_id = ?
             RETURNING id",
        )
        .bind(provider)
        .bind(report)
        .bind(snapshot.provenance.id)
        .bind(snapshot.id)
        .fetch_optional(&self.pool)
        .await?
        .with_context(|| {
            format!(
                "inventory provenance does not belong to snapshot {}",
                snapshot.id
            )
        })
    }

    async fn latest_scan(
        &self,
        target_id: i64,
        provider: Option<&str>,
    ) -> Result<Option<StoredScan>> {
        let row = sqlx::query(
            "SELECT scans.id, scans.snapshot_id, scans.provider, scans.report, scans.completed_at,
                    EXISTS (
                        SELECT 1 FROM inventory_heads AS heads
                        JOIN inventory_snapshots AS current
                          ON current.target_id = heads.target_id AND current.digest = heads.digest
                        WHERE heads.target_id = targets.id AND current.id = scans.snapshot_id
                    ) AS current_inventory,
                    EXISTS (
                        SELECT 1 FROM inventory_heads AS heads
                        WHERE heads.target_id = targets.id AND heads.observation_id = scans.observation_id
                    ) AS current_provenance,
                    observation.id AS observation_id, observation.origin, observation.context,
                    observation.first_recorded_at
             FROM targets
             LEFT JOIN provider_scans AS scans ON scans.id = (
                 SELECT candidate.id FROM inventory_snapshots AS snapshots
                 JOIN provider_scans AS candidate ON candidate.snapshot_id = snapshots.id
                 LEFT JOIN inventory_heads AS selected ON selected.target_id = snapshots.target_id
                 WHERE snapshots.target_id = targets.id AND (? IS NULL OR candidate.provider = ?)
                 ORDER BY (candidate.observation_id = selected.observation_id) DESC, candidate.id DESC
                 LIMIT 1
             )
             LEFT JOIN inventory_observations AS observation
                 ON observation.id = scans.observation_id AND observation.snapshot_id = scans.snapshot_id
             WHERE targets.id = ?",
        )
        .bind(provider)
        .bind(provider)
        .bind(target_id)
        .fetch_optional(&self.pool)
        .await?;
        advisory::decode_latest_scan(row, target_id)
    }
}

pub(crate) fn private_open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn validate_server_url(dsn: &str, schemes: &[&str], invalid: &'static str) -> Result<reqwest::Url> {
    ensure!(dsn.len() <= 4096, invalid);
    let url = reqwest::Url::parse(dsn).map_err(|_| anyhow::anyhow!(invalid))?;
    ensure!(
        schemes.contains(&url.scheme())
            && url.host_str().is_some_and(|host| !host.contains('%'))
            && !url.username().is_empty()
            && url.password().is_some_and(|password| !password.is_empty())
            && !url.path().trim_start_matches('/').is_empty()
            && url.query().is_none()
            && url.fragment().is_none(),
        invalid
    );
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn memory_store() -> Result<Store> {
        Store::connect(SqliteConnectOptions::new().in_memory(true)).await
    }

    #[tokio::test]
    async fn concurrent_schema_openers_ignore_legacy_sidecar_lock() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("inventory.db");
        // An older process may still have the sidecar open. SQLite owns the
        // migration lock now, including when several openers race on a new DB.
        let sidecar = private_open_options()
            .create_new(true)
            .open(directory.path().join("inventory.db.migrate.lock"))?;
        sidecar.try_lock()?;

        let (first, second, third) =
            tokio::try_join!(Store::open(&path), Store::open(&path), Store::open(&path))?;
        for store in [first, second, third] {
            assert!(store.list_targets().await?.is_empty());
            let applied: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
                .fetch_one(&store.pool)
                .await?;
            assert_eq!(usize::try_from(applied)?, MIGRATOR.iter().count());
            store.pool.close().await;
        }
        sidecar.unlock()?;
        Ok(())
    }

    #[tokio::test]
    async fn failed_schema_upgrade_rolls_back_schema_and_history() -> Result<()> {
        use sqlx::{Connection, SqliteConnection};

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("inventory.db");
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true);
        let mut connection = SqliteConnection::connect_with(&options).await?;

        // Force migration 2 to fail after migration 1 has completed.
        sqlx::query("CREATE TABLE provider_scans (sentinel INTEGER)")
            .execute(&mut connection)
            .await?;
        let error = Store::open(&path)
            .await
            .err()
            .context("upgrade should fail")?;
        assert!(format!("{error:#}").contains("table provider_scans already exists"));
        let tables: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
                .fetch_all(&mut connection)
                .await?;
        assert_eq!(tables, ["provider_scans"]);

        sqlx::query("DROP TABLE provider_scans")
            .execute(&mut connection)
            .await?;
        assert!(Store::open(&path).await?.list_targets().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn stores_and_lists_registered_targets() -> Result<()> {
        let store = memory_store().await?;
        let first = store
            .add_target("Team's application", "/srv/app", Some("platform"))
            .await?;
        let second = store.add_target("Library", "/srv/library", None).await?;
        let targets = store.list_targets().await?;

        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].id, first.id);
        assert_eq!(targets[0].name, "Team's application");
        assert_eq!(targets[0].source, "/srv/app");
        assert_eq!(targets[0].owner.as_deref(), Some("platform"));
        assert_eq!(targets[1].id, second.id);
        assert_eq!(targets[1].owner, None);
        assert!(store.add_target("\n", "/srv/app", None).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn failed_monitor_schedule_rolls_back_target_registration() -> Result<()> {
        let store = memory_store().await?;
        sqlx::query(
            "CREATE TRIGGER fail_monitor BEFORE INSERT ON evaluation_schedules
            BEGIN SELECT RAISE(ABORT, 'fixture'); END",
        )
        .execute(&store.pool)
        .await?;
        assert!(
            store
                .register_target("local", "fixture", None, Registration::LocalMonitor(1))
                .await
                .is_err()
        );
        assert!(store.list_targets().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn reimporting_previous_bytes_restores_current_inventory() -> Result<()> {
        let store = memory_store().await?;
        let target = store.add_target("Application", "/srv/app", None).await?;
        let other = store.add_target("Library", "/srv/library", None).await?;

        let original = store
            .import_inventory(
                target.id,
                b"original",
                2,
                InventoryOrigin::Import,
                InventoryContext::Unknown,
            )
            .await?;
        let replacement = store
            .import_inventory(
                target.id,
                b"updated",
                3,
                InventoryOrigin::Import,
                InventoryContext::Unknown,
            )
            .await?;
        assert_ne!(original.id, replacement.id);
        let (selected, raw) = store.current_inventory(target.id).await?.unwrap();
        assert_eq!(selected.id, replacement.id);
        assert_eq!(selected.provenance.id, replacement.provenance.id);
        assert_eq!(raw, b"updated");

        let restored = store
            .import_inventory(
                target.id,
                b"original",
                2,
                InventoryOrigin::Import,
                InventoryContext::Unknown,
            )
            .await?;
        let separate = store
            .import_inventory(
                other.id,
                b"original",
                2,
                InventoryOrigin::Import,
                InventoryContext::Unknown,
            )
            .await?;
        assert_eq!(restored.id, original.id);
        assert_eq!(restored.created_at, original.created_at);
        assert_eq!(restored.component_count, 2);
        assert_eq!(restored.digest, separate.digest);
        assert_ne!(restored.id, separate.id);
        let (selected, raw) = store.current_inventory(target.id).await?.unwrap();
        assert_eq!(selected.id, restored.id);
        assert_eq!(selected.provenance.id, restored.provenance.id);
        assert_eq!(raw, b"original");
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_imports_deduplicate_in_a_reopened_database() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("ase.sqlite");
        let writer = Store::open(&path).await?;
        let other_writer = Store::open(&path).await?;
        let target = writer.add_target("Application", "/srv/app", None).await?;

        let (first, second) = tokio::join!(
            writer.import_inventory(
                target.id,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Unknown
            ),
            other_writer.import_inventory(
                target.id,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Unknown
            ),
        );
        let (first, second) = (first?, second?);
        assert_eq!(first.id, second.id);
        assert_eq!(first.provenance.id, second.provenance.id);
        writer.pool.close().await;
        other_writer.pool.close().await;

        let reopened = Store::open(&path).await?;
        assert_eq!(
            reopened
                .inventory_for_snapshot(reopened.current_snapshot(target.id).await?.unwrap().id)
                .await?,
            b"inventory"
        );
        reopened.pool.close().await;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o077, 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn distinguishes_a_missing_target_from_a_target_without_inventory() -> Result<()> {
        let store = memory_store().await?;
        let target = store.add_target("Application", "/srv/app", None).await?;
        let missing_id = target.id + 1;

        assert!(store.current_snapshot(target.id).await?.is_none());
        assert!(store.current_inventory(target.id).await?.is_none());
        let read_error = store.current_snapshot(missing_id).await.unwrap_err();
        assert_eq!(
            read_error.to_string(),
            format!("target {missing_id} does not exist")
        );
        assert_eq!(
            store
                .current_inventory(missing_id)
                .await
                .unwrap_err()
                .to_string(),
            read_error.to_string()
        );
        let import_error = store
            .import_inventory(
                missing_id,
                b"scan",
                0,
                InventoryOrigin::Import,
                InventoryContext::Unknown,
            )
            .await
            .unwrap_err();
        assert_eq!(import_error.to_string(), read_error.to_string());
        assert!(store.current_snapshot(target.id).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn scan_reports_keep_their_snapshot_when_current_inventory_changes() -> Result<()> {
        let store = memory_store().await?;
        let target = store.add_target("Application", "/srv/app", None).await?;
        let other = store.add_target("Other", "/srv/other", None).await?;
        assert!(store.current_snapshot(target.id).await?.is_none());
        assert!(store.latest_scan(target.id, None).await?.is_none());

        let first = store
            .import_inventory(
                target.id,
                b"original",
                2,
                InventoryOrigin::Import,
                InventoryContext::Unknown,
            )
            .await?;
        let pending_scan = store.current_snapshot(target.id).await?.unwrap();
        assert_eq!(pending_scan.id, first.id);
        let current = store
            .import_inventory(
                target.id,
                b"replacement",
                3,
                InventoryOrigin::Import,
                InventoryContext::Unknown,
            )
            .await?;
        assert_eq!(
            store.inventory_for_snapshot(pending_scan.id).await?,
            b"original"
        );

        let completed = store
            .record_scan(&pending_scan, "first-provider", b"report")
            .await?;
        let latest = store.latest_scan(target.id, None).await?.unwrap();
        assert_eq!(latest.id, completed);
        assert_eq!(latest.snapshot_id, pending_scan.id);
        assert_ne!(latest.snapshot_id, current.id);
        assert_eq!(latest.provider, "first-provider");
        assert_eq!(latest.report, b"report");
        assert!(!latest.completed_at.is_empty());
        assert!(store.latest_scan(other.id, None).await?.is_none());

        let follow_up = store
            .record_scan(&current, "second-provider", b"fresh")
            .await?;
        let latest = store.latest_scan(target.id, None).await?.unwrap();
        assert_eq!(latest.id, follow_up);
        assert_eq!(latest.snapshot_id, current.id);
        assert_eq!(latest.report, b"fresh");
        let count = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM provider_scans")
            .fetch_one(&store.pool)
            .await?;
        assert_eq!(count, 2);
        Ok(())
    }

    #[tokio::test]
    async fn same_bytes_support_distinct_provenance_and_keep_old_scan_context() -> Result<()> {
        let store = memory_store().await?;
        let target = store.add_target("App", "/srv/app", None).await?;
        let declared = store
            .import_inventory(
                target.id,
                b"unchanged",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let deployed = store
            .import_inventory(
                target.id,
                b"unchanged",
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        assert_eq!(declared.id, deployed.id);
        assert_ne!(declared.provenance.id, deployed.provenance.id);

        store.record_scan(&declared, "test", b"report").await?;
        let result = store.latest_scan(target.id, None).await?.unwrap();
        assert_eq!(result.provenance.context, "declared");
        assert!(result.current_inventory);
        assert!(!result.current_provenance);

        let restored = store
            .import_inventory(
                target.id,
                b"unchanged",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        assert_eq!(declared.provenance.id, restored.provenance.id);
        assert!(
            store
                .latest_scan(target.id, None)
                .await?
                .unwrap()
                .current_provenance
        );
        Ok(())
    }

    #[tokio::test]
    async fn migrates_existing_snapshot_heads_and_scans_to_unknown_context() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("legacy.db");
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await?;
        let migrations = tempfile::tempdir()?;
        std::fs::write(
            migrations.path().join("0001_inventory.sql"),
            include_str!("../migrations/0001_inventory.sql"),
        )?;
        std::fs::write(
            migrations.path().join("0002_provider_scans.sql"),
            include_str!("../migrations/0002_provider_scans.sql"),
        )?;
        sqlx::migrate::Migrator::new(migrations.path())
            .await?
            .run(&pool)
            .await?;
        let raw = b"existing inventory";
        let digest = Sha256::digest(raw);
        sqlx::query("INSERT INTO targets (id, name, source) VALUES (7, 'Existing', 'legacy')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO inventory_snapshots (id, target_id, digest, raw, component_count, created_at)
             VALUES (42, 7, ?, ?, 1, '2026-01-01T00:00:00Z')"
        ).bind(&digest[..]).bind(raw.as_slice()).execute(&pool).await?;
        sqlx::query("INSERT INTO inventory_heads (target_id, digest) VALUES (7, ?)")
            .bind(&digest[..])
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO provider_scans (id, snapshot_id, provider, report) VALUES (10, 42, 'OSV', ?)"
        ).bind(b"historical report".as_slice()).execute(&pool).await?;
        pool.close().await;

        let upgraded = Store::open(&path).await?;
        let snapshot = upgraded.current_snapshot(7).await?.unwrap();
        assert_eq!(snapshot.id, 42);
        assert_eq!(snapshot.created_at, "2026-01-01T00:00:00Z");
        assert_eq!(snapshot.provenance.origin, "legacy");
        assert_eq!(snapshot.provenance.context, "unknown");
        assert_eq!(upgraded.inventory_for_snapshot(42).await?, raw);
        let result = upgraded.latest_scan(7, None).await?.unwrap();
        assert_eq!(result.id, 10);
        assert_eq!(result.report, b"historical report");
        assert_eq!(result.provenance.id, snapshot.provenance.id);
        assert!(result.current_provenance);
        let new = upgraded
            .import_inventory(
                7,
                raw,
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        assert_eq!(new.id, 42);
        assert_ne!(new.provenance.id, snapshot.provenance.id);
        assert!(
            sqlx::query("PRAGMA foreign_key_check")
                .fetch_all(&upgraded.pool)
                .await?
                .is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn report_cannot_attach_to_missing_snapshot() -> Result<()> {
        let store = memory_store().await?;
        let target = store.add_target("Application", "/srv/app", None).await?;

        let mut other = store
            .import_inventory(
                target.id,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Unknown,
            )
            .await?;
        other.id += 1;
        let error = store
            .record_scan(&other, "provider", b"report")
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("inventory provenance does not belong")
        );
        assert!(store.latest_scan(target.id, None).await?.is_none());
        assert!(store.latest_scan(target.id + 1, None).await.is_err());
        Ok(())
    }
}
