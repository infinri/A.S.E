use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{FromRow, Row, SqlitePool};

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Target {
    pub id: i64,
    pub name: String,
    pub source: String,
    pub owner: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Snapshot {
    pub id: i64,
    pub target_id: i64,
    pub digest: String,
    pub component_count: i64,
    pub created_at: String,
}

#[derive(Debug, sqlx::FromRow)]
pub struct StoredScan {
    pub id: i64,
    pub snapshot_id: i64,
    pub provider: String,
    pub report: Vec<u8>,
    pub completed_at: String,
    pub current_inventory: bool,
}

pub struct Store {
    pool: SqlitePool,
}

impl Store {
    pub async fn open(path: &Path) -> Result<Self> {
        // Canonicalize after creating the file so alternative paths to the same
        // database use the same migration lock.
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

        // SQLx's SQLite migrator does not lock competing processes by itself.
        // Keep the file handle alive until SQLite completely applies migrations.
        let _lock = lock_migrations(&path).await?;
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

        sqlx::migrate!("./rust/migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    pub async fn add_target(
        &self,
        name: &str,
        source: &str,
        owner: Option<&str>,
    ) -> Result<Target> {
        ensure!(!name.trim().is_empty(), "target name must not be empty");
        ensure!(!source.trim().is_empty(), "target source must not be empty");

        sqlx::query_as::<_, Target>(
            "INSERT INTO targets (name, source, owner) VALUES (?, ?, ?)
             RETURNING id, name, source, owner, created_at",
        )
        .bind(name)
        .bind(source)
        .bind(owner)
        .fetch_one(&self.pool)
        .await
        .context("could not register target")
    }

    pub async fn list_targets(&self) -> Result<Vec<Target>> {
        sqlx::query_as::<_, Target>(
            "SELECT id, name, source, owner, created_at FROM targets ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .context("could not list targets")
    }

    pub async fn import_inventory(
        &self,
        target_id: i64,
        raw: &[u8],
        component_count: usize,
    ) -> Result<Snapshot> {
        let digest = Sha256::digest(raw);
        let digest_bytes = &digest[..];
        let component_count =
            i64::try_from(component_count).context("component count exceeds database range")?;
        let mut transaction = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO inventory_snapshots (target_id, digest, raw, component_count)
             SELECT id, ?, ?, ? FROM targets WHERE id = ?
             ON CONFLICT(target_id, digest) DO NOTHING",
        )
        .bind(digest_bytes)
        .bind(raw)
        .bind(component_count)
        .bind(target_id)
        .execute(&mut *transaction)
        .await
        .context("could not store inventory snapshot")?;

        let snapshot = sqlx::query_as::<_, Snapshot>(
            "SELECT id, target_id, lower(hex(digest)) AS digest, component_count, created_at
             FROM inventory_snapshots WHERE target_id = ? AND digest = ?",
        )
        .bind(target_id)
        .bind(digest_bytes)
        .fetch_optional(&mut *transaction)
        .await?
        .with_context(|| format!("target {target_id} does not exist"))?;

        sqlx::query(
            "INSERT INTO inventory_heads (target_id, digest) VALUES (?, ?)
             ON CONFLICT(target_id) DO UPDATE SET digest = excluded.digest",
        )
        .bind(target_id)
        .bind(digest_bytes)
        .execute(&mut *transaction)
        .await
        .context("could not mark inventory snapshot as current")?;

        transaction.commit().await?;
        Ok(snapshot)
    }

    pub async fn latest_inventory(&self, target_id: i64) -> Result<Option<Vec<u8>>> {
        sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT snapshots.raw FROM targets
             LEFT JOIN inventory_heads AS heads ON heads.target_id = targets.id
             LEFT JOIN inventory_snapshots AS snapshots
                 ON snapshots.target_id = heads.target_id AND snapshots.digest = heads.digest
             WHERE targets.id = ?",
        )
        .bind(target_id)
        .fetch_optional(&self.pool)
        .await?
        .with_context(|| format!("target {target_id} does not exist"))
    }

    pub async fn current_snapshot(&self, target_id: i64) -> Result<Option<Snapshot>> {
        let row = sqlx::query(
            "SELECT snapshots.id, snapshots.target_id, lower(hex(snapshots.digest)) AS digest,
                    snapshots.component_count, snapshots.created_at
             FROM targets
             LEFT JOIN inventory_heads AS heads ON heads.target_id = targets.id
             LEFT JOIN inventory_snapshots AS snapshots
                 ON snapshots.target_id = heads.target_id AND snapshots.digest = heads.digest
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
        snapshot_id: i64,
        provider: &str,
        report: &[u8],
    ) -> Result<i64> {
        ensure!(
            !provider.trim().is_empty(),
            "scan provider must not be empty"
        );

        sqlx::query_scalar::<_, i64>(
            "INSERT INTO provider_scans (snapshot_id, provider, report)
             SELECT id, ?, ? FROM inventory_snapshots WHERE id = ?
             RETURNING id",
        )
        .bind(provider)
        .bind(report)
        .bind(snapshot_id)
        .fetch_optional(&self.pool)
        .await?
        .with_context(|| format!("inventory snapshot {snapshot_id} does not exist"))
    }

    pub async fn latest_scan(&self, target_id: i64) -> Result<Option<StoredScan>> {
        let row = sqlx::query(
            "SELECT scans.id, scans.snapshot_id, scans.provider, scans.report, scans.completed_at,
                    EXISTS (
                        SELECT 1 FROM inventory_heads AS heads
                        JOIN inventory_snapshots AS current
                          ON current.target_id = heads.target_id AND current.digest = heads.digest
                        WHERE heads.target_id = targets.id AND current.id = scans.snapshot_id
                    ) AS current_inventory
             FROM targets
             LEFT JOIN provider_scans AS scans ON scans.id = (
                 SELECT candidate.id FROM inventory_snapshots AS snapshots
                 JOIN provider_scans AS candidate ON candidate.snapshot_id = snapshots.id
                 WHERE snapshots.target_id = targets.id
                 ORDER BY candidate.id DESC LIMIT 1
             )
             WHERE targets.id = ?",
        )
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

fn private_open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

async fn lock_migrations(path: &Path) -> Result<File> {
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".migrate.lock");
    let lock = private_open_options()
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .context("could not open the SQLite migration lock")?;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(lock),
                Err(TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(TryLockError::Error(error)) => {
                    return Err(error).context("could not acquire the SQLite migration lock");
                }
            }
        }
    })
    .await
    .context("timed out waiting for the SQLite migration lock")?
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn memory_store() -> Result<Store> {
        Store::connect(SqliteConnectOptions::new().in_memory(true)).await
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
    async fn reimporting_previous_bytes_restores_current_inventory() -> Result<()> {
        let store = memory_store().await?;
        let target = store.add_target("Application", "/srv/app", None).await?;
        let other = store.add_target("Library", "/srv/library", None).await?;

        let original = store.import_inventory(target.id, b"original", 2).await?;
        let replacement = store.import_inventory(target.id, b"updated", 3).await?;
        assert_ne!(original.id, replacement.id);
        assert_eq!(
            store.latest_inventory(target.id).await?,
            Some(b"updated".to_vec())
        );

        let restored = store.import_inventory(target.id, b"original", 2).await?;
        let separate = store.import_inventory(other.id, b"original", 2).await?;
        assert_eq!(restored.id, original.id);
        assert_eq!(restored.created_at, original.created_at);
        assert_eq!(restored.component_count, 2);
        assert_eq!(restored.digest, separate.digest);
        assert_ne!(restored.id, separate.id);
        assert_eq!(
            store.latest_inventory(target.id).await?,
            Some(b"original".to_vec())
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
            writer.import_inventory(target.id, b"inventory", 1),
            other_writer.import_inventory(target.id, b"inventory", 1),
        );
        assert_eq!(first?.id, second?.id);
        writer.pool.close().await;
        other_writer.pool.close().await;

        let reopened = Store::open(&path).await?;
        assert_eq!(
            reopened.latest_inventory(target.id).await?,
            Some(b"inventory".to_vec())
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

        assert_eq!(store.latest_inventory(target.id).await?, None);
        let read_error = store.latest_inventory(missing_id).await.unwrap_err();
        assert_eq!(
            read_error.to_string(),
            format!("target {missing_id} does not exist")
        );
        let import_error = store
            .import_inventory(missing_id, b"scan", 0)
            .await
            .unwrap_err();
        assert_eq!(import_error.to_string(), read_error.to_string());
        assert_eq!(store.latest_inventory(target.id).await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn scan_reports_keep_their_snapshot_when_current_inventory_changes() -> Result<()> {
        let store = memory_store().await?;
        let target = store.add_target("Application", "/srv/app", None).await?;
        let other = store.add_target("Other", "/srv/other", None).await?;
        assert!(store.current_snapshot(target.id).await?.is_none());
        assert!(store.latest_scan(target.id).await?.is_none());

        let first = store.import_inventory(target.id, b"original", 2).await?;
        let pending_scan = store.current_snapshot(target.id).await?.unwrap();
        assert_eq!(pending_scan.id, first.id);
        let current = store.import_inventory(target.id, b"replacement", 3).await?;
        assert_eq!(
            store.inventory_for_snapshot(pending_scan.id).await?,
            b"original"
        );

        let completed = store
            .record_scan(pending_scan.id, "first-provider", b"report")
            .await?;
        let latest = store.latest_scan(target.id).await?.unwrap();
        assert_eq!(latest.id, completed);
        assert_eq!(latest.snapshot_id, pending_scan.id);
        assert_ne!(latest.snapshot_id, current.id);
        assert_eq!(latest.provider, "first-provider");
        assert_eq!(latest.report, b"report");
        assert!(!latest.completed_at.is_empty());
        assert!(store.latest_scan(other.id).await?.is_none());

        let follow_up = store
            .record_scan(current.id, "second-provider", b"fresh")
            .await?;
        let latest = store.latest_scan(target.id).await?.unwrap();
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
    async fn report_cannot_attach_to_missing_snapshot() -> Result<()> {
        let store = memory_store().await?;
        let target = store.add_target("Application", "/srv/app", None).await?;

        let error = store
            .record_scan(1, "provider", b"report")
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "inventory snapshot 1 does not exist");
        assert!(store.latest_scan(target.id).await?.is_none());
        assert!(store.latest_scan(target.id + 1).await.is_err());
        Ok(())
    }
}
