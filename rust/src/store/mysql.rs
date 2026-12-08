// MariaDB and MySQL share this SQLx protocol adapter and InnoDB schema.
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode};
use sqlx::{FromRow, MySqlConnection, MySqlPool, Row};

mod advisory;
mod exceptions;
mod notifications;
mod remediation;
mod schedule;

use super::{InventoryContext, InventoryOrigin, Snapshot, Target, validate_server_url};

pub(crate) fn migrator() -> sqlx::migrate::Migrator {
    sqlx::migrate!("./rust/migrations/mysql")
}

pub struct MysqlInventory {
    pub(super) pool: MySqlPool,
}

impl MysqlInventory {
    pub(crate) async fn connect(url_env: &str, tls_ca: Option<&Path>) -> Result<MySqlPool> {
        let dsn =
            std::env::var(url_env).context("MySQL URL environment variable is unavailable")?;
        const INVALID: &str = "MySQL URL must include a TCP host, database, username and password without query or fragment";
        validate_server_url(&dsn, &["mysql"], INVALID)?;
        let mut options = dsn
            .parse::<MySqlConnectOptions>()
            .map_err(|_| anyhow!(INVALID))?
            .ssl_mode(MySqlSslMode::VerifyIdentity)
            .timezone(Some("+00:00".into()));
        if let Some(tls_ca) = tls_ca {
            options = options.ssl_ca(tls_ca);
        }
        MySqlPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(8))
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SET SESSION innodb_lock_wait_timeout = 5")
                        .execute(&mut *connection)
                        .await?;
                    sqlx::query("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .map_err(|_| anyhow!("could not connect to MySQL or MariaDB over verified TLS"))
    }

    pub async fn open(url_env: &str, tls_ca: Option<&Path>) -> Result<Self> {
        let pool = Self::connect(url_env, tls_ca).await?;
        let mut migration = pool
            .acquire()
            .await
            .context("could not open MySQL migration connection")?;
        // A timeout or failed migration must release SQLx's session lock,
        // including when MySQL has already committed part of the DDL.
        migration.close_on_drop();
        tokio::time::timeout(Duration::from_secs(20), async {
            // SQLx 0.8 requests a negative GET_LOCK timeout and ignores the
            // return value. Require a successful bounded lock on both engines.
            let locked: Option<i64> = sqlx::query_scalar(
                "SELECT GET_LOCK(CONCAT('ase:', LEFT(SHA2(LOWER(DATABASE()), 256), 60)), 10)",
            )
            .fetch_one(&mut *migration)
            .await
            .map_err(|_| anyhow!("could not acquire MySQL inventory migration lock"))?;
            ensure!(
                locked == Some(1),
                "could not acquire MySQL inventory migration lock"
            );

            let mut migrator = migrator();
            migrator.set_locking(false);
            migrator
                .run_direct(None, &mut *migration, false)
                .await
                .map_err(|_| anyhow!("could not apply MySQL inventory migrations"))?;
            Ok(())
        })
        .await
        .context("timed out applying MySQL inventory migrations")??;
        drop(migration);
        Ok(Self { pool })
    }

    pub(super) async fn latest_evaluation_report(
        &self,
        scan: i64,
    ) -> Result<Option<(i64, Vec<u8>)>> {
        Ok(sqlx::query_as(
            "SELECT id, report FROM advisory_evaluations WHERE scan_id = ? ORDER BY id DESC LIMIT 1",
        )
        .bind(scan)
        .fetch_optional(&self.pool)
        .await?)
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
        let mut transaction = self.pool.begin().await?;
        let result = sqlx::query("INSERT INTO targets (name, source, owner) VALUES (?, ?, ?)")
            .bind(name)
            .bind(source)
            .bind(owner)
            .execute(&mut *transaction)
            .await
            .context("could not register target")?;
        let id =
            i64::try_from(result.last_insert_id()).context("target ID exceeds database range")?;
        let target = sqlx::query_as::<_, Target>(
            "SELECT id, name, source, owner,
                    CONCAT(LEFT(DATE_FORMAT(created_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS created_at
             FROM targets WHERE id = ?",
        )
        .bind(id)
        .fetch_one(&mut *transaction)
        .await?;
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
        sqlx::query_as(
            "SELECT id, name, source, owner,
                    CONCAT(LEFT(DATE_FORMAT(created_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS created_at
             FROM targets ORDER BY id",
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
        target: i64,
        raw: &[u8],
        component_count: usize,
        origin: InventoryOrigin,
        context: InventoryContext,
    ) -> Result<Snapshot> {
        let mut transaction = self.pool.begin().await?;
        let snapshot = Self::import_inventory_in(
            &mut transaction,
            target,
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
        connection: &mut MySqlConnection,
        target: i64,
        raw: &[u8],
        component_count: usize,
        origin: InventoryOrigin,
        context: InventoryContext,
    ) -> Result<Snapshot> {
        let digest = Sha256::digest(raw);
        let component_count =
            i64::try_from(component_count).context("component count exceeds database range")?;
        lock_target(connection, target).await?;

        sqlx::query(
            "INSERT INTO inventory_snapshots (target_id, digest, raw, component_count)
             VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE id = id",
        )
        .bind(target)
        .bind(&digest[..])
        .bind(raw)
        .bind(component_count)
        .execute(&mut *connection)
        .await?;
        let snapshot_id: i64 = sqlx::query_scalar(
            "SELECT id FROM inventory_snapshots WHERE target_id = ? AND digest = ?",
        )
        .bind(target)
        .bind(&digest[..])
        .fetch_one(&mut *connection)
        .await?;

        sqlx::query(
            "INSERT INTO inventory_observations (snapshot_id, origin, context)
             VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE id = id",
        )
        .bind(snapshot_id)
        .bind(origin.as_str())
        .bind(context.as_str())
        .execute(&mut *connection)
        .await?;
        let snapshot: Snapshot = sqlx::query_as(
            "SELECT snapshot.id, snapshot.target_id,
                    CAST(LOWER(HEX(snapshot.digest)) AS CHAR CHARACTER SET utf8mb4) AS digest,
                    snapshot.component_count,
                    CONCAT(LEFT(DATE_FORMAT(snapshot.created_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS created_at,
                    observation.id AS observation_id,
                    CAST(observation.origin AS CHAR CHARACTER SET utf8mb4) AS origin,
                    CAST(observation.context AS CHAR CHARACTER SET utf8mb4) AS context,
                    CONCAT(LEFT(DATE_FORMAT(observation.first_recorded_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS first_recorded_at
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
            "INSERT INTO inventory_heads (target_id, snapshot_id, observation_id, refreshed_at) VALUES (?, ?, ?, UNIX_TIMESTAMP())
             ON DUPLICATE KEY UPDATE selection_generation = selection_generation +
                 CASE WHEN observation_id = ? THEN 0 ELSE 1 END, snapshot_id = ?, observation_id = ?, refreshed_at = UNIX_TIMESTAMP()",
        )
        .bind(target)
        .bind(snapshot.id)
        .bind(snapshot.provenance.id)
        .bind(snapshot.provenance.id)
        .bind(snapshot.id)
        .bind(snapshot.provenance.id)
        .execute(&mut *connection)
        .await?;
        Ok(snapshot)
    }

    pub async fn current_snapshot(&self, target: i64) -> Result<Option<Snapshot>> {
        let row = sqlx::query(
            "SELECT snapshot.id, snapshot.target_id,
                    CAST(LOWER(HEX(snapshot.digest)) AS CHAR CHARACTER SET utf8mb4) AS digest,
                    snapshot.component_count,
                    CONCAT(LEFT(DATE_FORMAT(snapshot.created_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS created_at,
                    observation.id AS observation_id,
                    CAST(observation.origin AS CHAR CHARACTER SET utf8mb4) AS origin,
                    CAST(observation.context AS CHAR CHARACTER SET utf8mb4) AS context,
                    CONCAT(LEFT(DATE_FORMAT(observation.first_recorded_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS first_recorded_at
             FROM targets
             LEFT JOIN inventory_heads AS head ON head.target_id = targets.id
             LEFT JOIN inventory_snapshots AS snapshot
               ON snapshot.target_id = head.target_id AND snapshot.id = head.snapshot_id
             LEFT JOIN inventory_observations AS observation
               ON observation.id = head.observation_id AND observation.snapshot_id = snapshot.id
             WHERE targets.id = ?",
        )
        .bind(target)
        .fetch_optional(&self.pool)
        .await?
        .with_context(|| format!("target {target} does not exist"))?;
        if row.try_get::<Option<i64>, _>("id")?.is_some() {
            Ok(Some(Snapshot::from_row(&row)?))
        } else {
            Ok(None)
        }
    }

    pub async fn inventory_for_snapshot(&self, snapshot: i64) -> Result<Vec<u8>> {
        sqlx::query_scalar("SELECT raw FROM inventory_snapshots WHERE id = ?")
            .bind(snapshot)
            .fetch_optional(&self.pool)
            .await?
            .with_context(|| format!("inventory snapshot {snapshot} does not exist"))
    }
}

async fn lock_target(connection: &mut MySqlConnection, target: i64) -> Result<()> {
    sqlx::query_scalar::<_, i64>("SELECT id FROM targets WHERE id = ? FOR UPDATE")
        .bind(target)
        .fetch_optional(connection)
        .await?
        .with_context(|| format!("target {target} does not exist"))?;
    Ok(())
}
