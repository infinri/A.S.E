use anyhow::{Context, Result, ensure};
use sqlx::PgConnection;

use super::PostgresInventory;
use crate::store::schedule::{
    EvaluationLease, EvaluationSchedule, LEASE_SECONDS, REMATCH_LEASE_SECONDS, ScheduledActions,
    WorkerPermissions, validate_schedule, validate_timestamp,
};

impl PostgresInventory {
    pub async fn set_schedule(
        &self,
        target: i64,
        interval_seconds: u32,
        now: i64,
        rematch_observation_id: Option<i64>,
        actions: ScheduledActions,
    ) -> Result<EvaluationSchedule> {
        let mut tx = self.pool.begin().await?;
        let schedule = Self::set_schedule_in(
            &mut tx,
            target,
            interval_seconds,
            now,
            rematch_observation_id,
            actions,
        )
        .await?;
        tx.commit().await?;
        Ok(schedule)
    }

    pub(super) async fn set_schedule_in(
        connection: &mut PgConnection,
        target: i64,
        interval_seconds: u32,
        now: i64,
        rematch_observation_id: Option<i64>,
        actions: ScheduledActions,
    ) -> Result<EvaluationSchedule> {
        validate_schedule(now, interval_seconds)?;
        super::lock_target(connection, target).await?;
        let schedule = sqlx::query_as::<_, EvaluationSchedule>(
            "INSERT INTO evaluation_schedules
                (target_id, interval_seconds, next_due_at, rematch_observation_id, evaluate_osv, scan_grype, refresh_inventory)
             SELECT id, $1, $2, $3, $5, $6, $7 FROM targets
             WHERE id = $4 AND ($3 IS NULL OR EXISTS (
                 SELECT 1 FROM inventory_heads AS heads
                 JOIN inventory_snapshots AS snapshots
                   ON snapshots.target_id = heads.target_id AND snapshots.id = heads.snapshot_id
                 JOIN inventory_observations AS observations
                   ON observations.id = heads.observation_id AND observations.snapshot_id = snapshots.id
                 WHERE heads.target_id = targets.id AND heads.observation_id = $3
             ))
             ON CONFLICT(target_id) DO UPDATE SET
                interval_seconds = excluded.interval_seconds,
                enabled = true,
                next_due_at = excluded.next_due_at,
                rematch_observation_id = excluded.rematch_observation_id,
                evaluate_osv = excluded.evaluate_osv, scan_grype = excluded.scan_grype,
                refresh_inventory = excluded.refresh_inventory,
                lease_expires_at = NULL,
                generation = evaluation_schedules.generation + 1
             RETURNING *",
        )
        .bind(i64::from(interval_seconds))
        .bind(now)
        .bind(rematch_observation_id)
        .bind(target)
        .bind(actions.evaluate_osv).bind(actions.scan_grype).bind(actions.refresh_inventory)
        .fetch_optional(&mut *connection)
        .await?
        .with_context(|| match rematch_observation_id {
            Some(_) => format!("target {target} has no matching current inventory observation"),
            None => format!("target {target} does not exist"),
        })?;
        Ok(schedule)
    }

    pub(crate) async fn selection_generation(&self, target: i64) -> Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT selection_generation FROM inventory_heads WHERE target_id = $1",
        )
        .bind(target)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub(crate) async fn publish_refresh(
        &self,
        lease: &EvaluationLease,
        expected: Option<i64>,
        raw: &[u8],
        count: usize,
        origin: crate::store::InventoryOrigin,
    ) -> Result<crate::store::Snapshot> {
        let mut tx = self.pool.begin().await?;
        super::lock_target(&mut tx, lease.target_id).await?;
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT selection_generation FROM inventory_heads WHERE target_id = $1",
        )
        .bind(lease.target_id)
        .fetch_optional(&mut *tx)
        .await?;
        ensure!(
            lease.actions.refresh_inventory && current == expected,
            "inventory selection changed during scheduled refresh"
        );
        let snapshot = Self::import_inventory_in(
            &mut tx,
            lease.target_id,
            raw,
            count,
            origin,
            origin.refresh_context(),
        )
        .await?;
        require_active_lease(&mut tx, lease.target_id, lease).await?;
        tx.commit().await?;
        Ok(snapshot)
    }

    pub async fn pause_evaluation_schedule(&self, target: i64) -> Result<bool> {
        let changed = sqlx::query(
            "UPDATE evaluation_schedules
             SET enabled = false, lease_expires_at = NULL, generation = generation + 1
             WHERE target_id = $1 AND enabled = true",
        )
        .bind(target)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() == 1)
    }

    pub async fn evaluation_schedule(&self, target: i64) -> Result<Option<EvaluationSchedule>> {
        Ok(sqlx::query_as::<_, EvaluationSchedule>(
            "SELECT * FROM evaluation_schedules WHERE target_id = $1",
        )
        .bind(target)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn claim_schedule(
        &self,
        now: i64,
        permissions: WorkerPermissions<'_>,
    ) -> Result<Option<EvaluationLease>> {
        validate_timestamp(now)?;
        // Lock the selected row before its lease is reassigned.
        Ok(sqlx::query_as::<_, EvaluationLease>(
            "UPDATE evaluation_schedules
             SET lease_expires_at = $1 + CASE WHEN rematch_observation_id IS NULL AND NOT scan_grype AND NOT refresh_inventory
                    THEN $2 ELSE $3 END,
                 last_started_at = $1, generation = generation + 1
             WHERE target_id = (
                 SELECT target_id FROM evaluation_schedules
                 WHERE enabled = true AND next_due_at <= $1
                   AND (lease_expires_at IS NULL OR lease_expires_at <= $1)
                   AND ($4 OR rematch_observation_id IS NULL)
                   AND ($5 OR NOT evaluate_osv)
                   AND ($6 OR NOT scan_grype)
                   AND (NOT refresh_inventory OR EXISTS (
                       SELECT 1 FROM targets WHERE id = evaluation_schedules.target_id AND
                       (CASE WHEN source LIKE 'github:%' OR source LIKE 'container:%' OR source LIKE 'git+%' THEN source = $7 ELSE $6 END)
                   ))
                 ORDER BY next_due_at, target_id LIMIT 1 FOR UPDATE SKIP LOCKED
             )
             RETURNING target_id, generation, lease_expires_at AS expires_at, rematch_observation_id, evaluate_osv, scan_grype, refresh_inventory",
        )
        .bind(now)
        .bind(LEASE_SECONDS)
        .bind(REMATCH_LEASE_SECONDS)
        .bind(permissions.allow_provider_upload)
        .bind(permissions.allow_advisory_lookup).bind(permissions.trusted_local_providers).bind(permissions.refresh_source)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn finish_evaluation(
        &self,
        lease: &EvaluationLease,
        now: i64,
        succeeded: bool,
    ) -> Result<bool> {
        validate_timestamp(now)?;
        // All expressions use the row before the update. On failure the
        // previous count is the exponent for the retry starting at 60s.
        let changed = sqlx::query(
            "UPDATE evaluation_schedules
             SET next_due_at = $1 + CASE WHEN $2 THEN interval_seconds
                    ELSE least(interval_seconds, 3600, 60 << least(consecutive_failures, 6)::integer) END,
                 last_finished_at = $1,
                 last_succeeded_at = CASE WHEN $2 THEN $1 ELSE last_succeeded_at END,
                 last_failed_at = CASE WHEN $2 THEN last_failed_at ELSE $1 END,
                 consecutive_failures = CASE WHEN $2 THEN 0
                    ELSE least(consecutive_failures, 9223372036854775806) + 1 END,
                 lease_expires_at = NULL
             WHERE target_id = $3 AND generation = $4 AND enabled = true
               AND lease_expires_at = $5 AND lease_expires_at > $1 AND last_started_at <= $1",
        )
        .bind(now)
        .bind(succeeded)
        .bind(lease.target_id)
        .bind(lease.generation)
        .bind(lease.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() == 1)
    }
}

/// Lock the schedule after the target so pause and reclamation serialize with writes.
pub(super) async fn require_active_lease(
    connection: &mut PgConnection,
    target: i64,
    lease: &EvaluationLease,
) -> Result<()> {
    ensure!(
        lease.target_id == target,
        "evaluation lease belongs to another target"
    );
    sqlx::query_scalar::<_, i64>(
        "WITH locked AS MATERIALIZED (
            SELECT * FROM evaluation_schedules WHERE target_id = $1 FOR UPDATE
         )
         SELECT target_id FROM locked
         WHERE enabled AND generation = $2 AND lease_expires_at = $3
           AND lease_expires_at > floor(extract(epoch FROM clock_timestamp()))::bigint
           AND last_started_at <= floor(extract(epoch FROM clock_timestamp()))::bigint
           AND rematch_observation_id IS NOT DISTINCT FROM $4",
    )
    .bind(target)
    .bind(lease.generation)
    .bind(lease.expires_at)
    .bind(lease.rematch_observation_id)
    .fetch_optional(connection)
    .await?
    .context("evaluation schedule changed or lease expired")?;
    Ok(())
}
