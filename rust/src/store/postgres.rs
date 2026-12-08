use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{FromRow, PgConnection, PgPool, Row};

mod advisory;
mod exceptions;
mod notifications;
pub(super) mod remediation;
mod schedule;

use super::{InventoryContext, InventoryOrigin, Snapshot, Target, validate_server_url};

pub(crate) static MIGRATOR: sqlx::migrate::Migrator =
    sqlx::migrate!("./rust/migrations/postgresql");

pub struct PostgresInventory {
    pub(super) pool: PgPool,
}

impl PostgresInventory {
    pub(crate) async fn connect(url_env: &str, tls_ca: Option<&Path>) -> Result<PgPool> {
        let url =
            std::env::var(url_env).context("PostgreSQL URL environment variable is unavailable")?;
        let mut options = connection_options(&url)?;
        if let Some(tls_ca) = tls_ca {
            options = options.ssl_root_cert(tls_ca);
        }
        // The DSN contains credentials. Keep driver-provided connection errors
        // out of CLI output, including errors returned by a remote server.
        PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(8))
            .connect_with(options)
            .await
            .map_err(|_| anyhow!("could not connect to PostgreSQL over verified TLS"))
    }

    pub async fn open(url_env: &str, tls_ca: Option<&Path>) -> Result<Self> {
        let pool = Self::connect(url_env, tls_ca).await?;
        MIGRATOR
            .run(&pool)
            .await
            .map_err(|_| anyhow!("could not apply PostgreSQL inventory migrations"))?;
        Ok(Self { pool })
    }

    pub(super) async fn latest_evaluation_report(
        &self,
        scan: i64,
    ) -> Result<Option<(i64, Vec<u8>)>> {
        Ok(sqlx::query_as(
            "SELECT id, report FROM advisory_evaluations WHERE scan_id = $1 ORDER BY id DESC LIMIT 1",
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
        let target = sqlx::query_as::<_, Target>(
            "INSERT INTO targets (name, source, owner) VALUES ($1, $2, $3)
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
        let result = sqlx::query("UPDATE targets SET owner = $1 WHERE id = $2")
            .bind(owner)
            .bind(target)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn list_targets(&self) -> Result<Vec<Target>> {
        sqlx::query_as("SELECT id, name, source, owner, created_at FROM targets ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .context("could not list targets")
    }

    pub async fn target_source(&self, target: i64) -> Result<String> {
        sqlx::query_scalar("SELECT source FROM targets WHERE id = $1")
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
        connection: &mut PgConnection,
        target_id: i64,
        raw: &[u8],
        component_count: usize,
        origin: InventoryOrigin,
        context: InventoryContext,
    ) -> Result<Snapshot> {
        let digest = Sha256::digest(raw);
        let component_count =
            i64::try_from(component_count).context("component count exceeds database range")?;

        // The target row lock orders same-target writes, including retries with
        // different observations of identical bytes. Other targets can proceed.
        lock_target(connection, target_id).await?;

        sqlx::query(
            "INSERT INTO inventory_snapshots (target_id, digest, raw, component_count)
             VALUES ($1, $2, $3, $4) ON CONFLICT (target_id, digest) DO NOTHING",
        )
        .bind(target_id)
        .bind(&digest[..])
        .bind(raw)
        .bind(component_count)
        .execute(&mut *connection)
        .await?;
        let snapshot_id: i64 = sqlx::query_scalar(
            "SELECT id FROM inventory_snapshots WHERE target_id = $1 AND digest = $2",
        )
        .bind(target_id)
        .bind(&digest[..])
        .fetch_one(&mut *connection)
        .await?;

        sqlx::query(
            "INSERT INTO inventory_observations (snapshot_id, origin, context)
             VALUES ($1, $2, $3) ON CONFLICT (snapshot_id, origin, context) DO NOTHING",
        )
        .bind(snapshot_id)
        .bind(origin.as_str())
        .bind(context.as_str())
        .execute(&mut *connection)
        .await?;
        let snapshot: Snapshot = sqlx::query_as(
            "SELECT snapshot.id, snapshot.target_id, encode(snapshot.digest, 'hex') AS digest,
                    snapshot.component_count, snapshot.created_at, observation.id AS observation_id,
                    observation.origin, observation.context, observation.first_recorded_at
             FROM inventory_snapshots AS snapshot
             JOIN inventory_observations AS observation ON observation.snapshot_id = snapshot.id
             WHERE snapshot.id = $1 AND observation.origin = $2 AND observation.context = $3",
        )
        .bind(snapshot_id)
        .bind(origin.as_str())
        .bind(context.as_str())
        .fetch_one(&mut *connection)
        .await?;

        sqlx::query(
            "INSERT INTO inventory_heads (target_id, snapshot_id, observation_id, refreshed_at) VALUES ($1, $2, $3, FLOOR(EXTRACT(EPOCH FROM clock_timestamp()))::BIGINT)
             ON CONFLICT (target_id) DO UPDATE
             SET snapshot_id = excluded.snapshot_id, selection_generation = inventory_heads.selection_generation +
                    CASE WHEN inventory_heads.observation_id = excluded.observation_id THEN 0 ELSE 1 END,
                 observation_id = excluded.observation_id, refreshed_at = excluded.refreshed_at",
        )
        .bind(target_id)
        .bind(snapshot.id)
        .bind(snapshot.provenance.id)
        .execute(&mut *connection)
        .await?;
        Ok(snapshot)
    }

    pub async fn current_snapshot(&self, target_id: i64) -> Result<Option<Snapshot>> {
        let row = sqlx::query(
            "SELECT snapshot.id, snapshot.target_id, encode(snapshot.digest, 'hex') AS digest,
                    snapshot.component_count, snapshot.created_at, observation.id AS observation_id,
                    observation.origin, observation.context, observation.first_recorded_at
             FROM targets
             LEFT JOIN inventory_heads AS head ON head.target_id = targets.id
             LEFT JOIN inventory_snapshots AS snapshot
               ON snapshot.target_id = head.target_id AND snapshot.id = head.snapshot_id
             LEFT JOIN inventory_observations AS observation
               ON observation.id = head.observation_id AND observation.snapshot_id = snapshot.id
             WHERE targets.id = $1",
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
        sqlx::query_scalar("SELECT raw FROM inventory_snapshots WHERE id = $1")
            .bind(snapshot_id)
            .fetch_optional(&self.pool)
            .await?
            .with_context(|| format!("inventory snapshot {snapshot_id} does not exist"))
    }
}

async fn lock_target(connection: &mut PgConnection, target: i64) -> Result<()> {
    // A writer waiting on the target row must see the preceding writer's
    // snapshot and advisory updates, even with a stricter server default.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *connection)
        .await?;
    sqlx::query_scalar::<_, i64>("SELECT id FROM targets WHERE id = $1 FOR UPDATE")
        .bind(target)
        .fetch_optional(connection)
        .await?
        .with_context(|| format!("target {target} does not exist"))?;
    Ok(())
}

fn connection_options(dsn: &str) -> Result<PgConnectOptions> {
    const INVALID: &str = "PostgreSQL URL must include a TCP host, database, username and password without query or fragment";
    let url = validate_server_url(dsn, &["postgresql", "postgres"], INVALID)?;
    let options = dsn
        .parse::<PgConnectOptions>()
        .map_err(|_| anyhow!(INVALID))?;
    Ok(options
        .port(url.port().unwrap_or(5432))
        .ssl_mode(PgSslMode::VerifyFull)
        .application_name("ase")
        .options([
            ("search_path", "public"),
            ("statement_timeout", "15s"),
            ("lock_timeout", "5s"),
        ]))
}
