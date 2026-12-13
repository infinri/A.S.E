pub mod advisory;
pub mod api_audit;
pub(crate) mod bulk;
pub mod exceptions;
pub mod java_reachability;
pub mod lifecycle;
pub mod notifications;
pub mod package_behavior;
pub mod portable;
pub mod remediation;
pub mod schedule;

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

pub struct Store {
    pool: SqlitePool,
}

pub(crate) async fn read_inventory(
    config: &crate::Config,
    path: Option<&Path>,
    target: i64,
) -> Result<(Snapshot, crate::inventory::Inventory)> {
    use crate::runtime::Database;
    let db = if let Some((_, settings)) = config.mysql() {
        Database::Mysql(mysql::MysqlInventory {
            pool: mysql::MysqlInventory::connect(&settings.url_env, settings.tls_ca.as_deref())
                .await?,
        })
    } else if let Some(settings) = config.postgres() {
        Database::Postgres(postgres::PostgresInventory {
            pool: postgres::PostgresInventory::connect(
                &settings.url_env,
                settings.tls_ca.as_deref(),
            )
            .await?,
        })
    } else {
        let options = SqliteConnectOptions::new()
            .filename(path.unwrap_or(config.database_path()))
            .read_only(true);
        Database::Sqlite(Store {
            pool: SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await?,
        })
    };
    let store = db.advisory();
    let snapshot = crate::scan::require_snapshot(store, target).await?;
    let raw = store.inventory_for_snapshot(snapshot.id).await?;
    Ok((snapshot, crate::parse_inventory(&raw)?))
}

impl advisory::AdvisoryStore<'_> {
    pub(crate) async fn register_target(
        &self,
        name: &str,
        source: &str,
        owner: Option<&str>,
        registration: Registration<'_>,
    ) -> Result<Target> {
        match self {
            Self::Sqlite(store) => {
                store
                    .register_target(name, source, owner, registration)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .register_target(name, source, owner, registration)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .register_target(name, source, owner, registration)
                    .await
            }
        }
    }

    pub(crate) async fn assign_owner(&self, target: i64, owner: &str) -> Result<bool> {
        ensure!(!owner.trim().is_empty(), "target owner cannot be blank");
        match self {
            Self::Sqlite(store) => store.assign_owner(target, owner).await,
            Self::Postgres(store) => store.assign_owner(target, owner).await,
            Self::Mysql(store) => store.assign_owner(target, owner).await,
        }
    }

    pub(crate) async fn list_targets(&self) -> Result<Vec<Target>> {
        match self {
            Self::Sqlite(store) => store.list_targets().await,
            Self::Postgres(store) => store.list_targets().await,
            Self::Mysql(store) => store.list_targets().await,
        }
    }

    pub(crate) async fn target_source(&self, target: i64) -> Result<String> {
        match self {
            Self::Sqlite(store) => store.target_source(target).await,
            Self::Postgres(store) => store.target_source(target).await,
            Self::Mysql(store) => store.target_source(target).await,
        }
    }

    pub(crate) async fn import_inventory(
        &self,
        target: i64,
        raw: &[u8],
        count: usize,
        origin: InventoryOrigin,
        context: InventoryContext,
    ) -> Result<Snapshot> {
        match self {
            Self::Sqlite(store) => {
                store
                    .import_inventory(target, raw, count, origin, context)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .import_inventory(target, raw, count, origin, context)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .import_inventory(target, raw, count, origin, context)
                    .await
            }
        }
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

    #[cfg(test)]
    pub async fn add_target(
        &self,
        name: &str,
        source: &str,
        owner: Option<&str>,
    ) -> Result<Target> {
        self.register_target(name, source, owner, crate::store::Registration::Target)
            .await
    }

    pub async fn register_target(
        &self,
        name: &str,
        source: &str,
        owner: Option<&str>,
        registration: crate::store::Registration<'_>,
    ) -> Result<Target> {
        ensure!(!name.trim().is_empty(), "target name must not be empty");
        ensure!(!source.trim().is_empty(), "target source must not be empty");

        let mut transaction = self.pool.begin().await?;
        let target = sqlx::query_as::<_, Target>(
            "INSERT INTO targets (name, source, owner) VALUES (?, ?, ?)
             RETURNING id, name, source, owner, created_at",
        )
        .bind(name)
        .bind(source)
        .bind(owner)
        .fetch_one(&mut *transaction)
        .await
        .context("could not register target")?;
        match registration {
            crate::store::Registration::Target => {}
            crate::store::Registration::Declaration(raw) => {
                Self::import_inventory_in(
                    &mut transaction,
                    target.id,
                    raw,
                    1,
                    InventoryOrigin::Import,
                    InventoryContext::Declared,
                )
                .await?;
            }
            crate::store::Registration::LocalMonitor(now) => {
                Self::set_schedule_in(
                    &mut transaction,
                    target.id,
                    crate::store::schedule::LOCAL_MONITOR_INTERVAL,
                    now,
                    None,
                    crate::store::schedule::ScheduledActions::LOCAL_MONITOR,
                )
                .await?;
            }
        }
        transaction.commit().await?;
        Ok(target)
    }

    pub async fn assign_owner(&self, target: i64, owner: &str) -> Result<bool> {
        let result = sqlx::query("UPDATE targets SET owner = ? WHERE id = ?")
            .bind(owner)
            .bind(target)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn list_targets(&self) -> Result<Vec<Target>> {
        sqlx::query_as::<_, Target>(
            "SELECT id, name, source, owner, created_at FROM targets ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .context("could not list targets")
    }

    pub async fn target_source(&self, target: i64) -> Result<String> {
        sqlx::query_scalar("SELECT source FROM targets WHERE id = ?")
            .bind(target)
            .fetch_optional(&self.pool)
            .await?
            .with_context(|| format!("target {target} does not exist"))
    }

    pub async fn import_inventory(
        &self,
        target_id: i64,
        raw: &[u8],
        component_count: usize,
        origin: InventoryOrigin,
        context: InventoryContext,
    ) -> Result<Snapshot> {
        let mut transaction = self.pool.begin().await?;
        let snapshot = Self::import_inventory_in(
            &mut transaction,
            target_id,
            raw,
            component_count,
            origin,
            context,
        )
        .await?;
        transaction.commit().await?;
        Ok(snapshot)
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
        .bind(raw)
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

        sqlx::query(
            "INSERT INTO inventory_observations (snapshot_id, origin, context) VALUES (?, ?, ?)
             ON CONFLICT (snapshot_id, origin, context) DO NOTHING",
        )
        .bind(snapshot_id)
        .bind(origin.as_str())
        .bind(context.as_str())
        .execute(&mut *connection)
        .await
        .context("could not record inventory provenance")?;

        let snapshot = sqlx::query_as::<_, Snapshot>(
            "SELECT snapshot.id, snapshot.target_id, lower(hex(snapshot.digest)) AS digest,
                    snapshot.component_count, snapshot.created_at, observation.id AS observation_id,
                    observation.origin, observation.context, observation.first_recorded_at
             FROM inventory_snapshots AS snapshot
             JOIN inventory_observations AS observation ON observation.snapshot_id = snapshot.id
             WHERE snapshot.id = ? AND observation.origin = ? AND observation.context = ?",
        )
        .bind(snapshot_id)
        .bind(origin.as_str())
        .bind(context.as_str())
        .fetch_one(&mut *connection)
        .await?;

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

    pub async fn current_snapshot(&self, target_id: i64) -> Result<Option<Snapshot>> {
        let row = sqlx::query(
            "SELECT snapshots.id, snapshots.target_id, lower(hex(snapshots.digest)) AS digest,
                    snapshots.component_count, snapshots.created_at, observation.id AS observation_id,
                    observation.origin, observation.context, observation.first_recorded_at
             FROM targets
             LEFT JOIN inventory_heads AS heads ON heads.target_id = targets.id
             LEFT JOIN inventory_snapshots AS snapshots
                 ON snapshots.target_id = heads.target_id AND snapshots.digest = heads.digest
             LEFT JOIN inventory_observations AS observation
                 ON observation.id = heads.observation_id AND observation.snapshot_id = snapshots.id
             WHERE targets.id = ?",
        )
        .bind(target_id)
        .fetch_optional(&self.pool)
        .await?
        .with_context(|| format!("target {target_id} does not exist"))?;

        if row.try_get::<Option<i64>, _>("id")?.is_none() {
            return Ok(None);
        }
        Ok(Some(Snapshot::from_row(&row)?))
    }

    pub async fn inventory_for_snapshot(&self, snapshot_id: i64) -> Result<Vec<u8>> {
        sqlx::query_scalar::<_, Vec<u8>>("SELECT raw FROM inventory_snapshots WHERE id = ?")
            .bind(snapshot_id)
            .fetch_optional(&self.pool)
            .await?
            .with_context(|| format!("inventory snapshot {snapshot_id} does not exist"))
    }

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

    pub async fn latest_scan(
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
        .await?
        .with_context(|| format!("target {target_id} does not exist"))?;

        if row.try_get::<Option<i64>, _>("id")?.is_none() {
            return Ok(None);
        }
        Ok(Some(StoredScan::from_row(&row)?))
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
        assert_eq!(
            store
                .inventory_for_snapshot(store.current_snapshot(target.id).await?.unwrap().id)
                .await?,
            b"updated"
        );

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
        assert_eq!(
            store
                .inventory_for_snapshot(store.current_snapshot(target.id).await?.unwrap().id)
                .await?,
            b"original"
        );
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
        let read_error = store.current_snapshot(missing_id).await.unwrap_err();
        assert_eq!(
            read_error.to_string(),
            format!("target {missing_id} does not exist")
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
