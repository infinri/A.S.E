use anyhow::{Context, Result, ensure};
use sqlx::PgConnection;

use super::PostgresInventory;
use crate::store::schedule::{
    EvaluationLease, EvaluationSchedule, LEASE_SECONDS, REMATCH_LEASE_SECONDS, validate_schedule,
    validate_timestamp,
};

impl PostgresInventory {
    pub async fn schedule_evaluation(
        &self,
        target: i64,
        interval_seconds: u32,
        now: i64,
        rematch_observation_id: Option<i64>,
    ) -> Result<EvaluationSchedule> {
        validate_schedule(now, interval_seconds)?;
        let mut transaction = self.pool.begin().await?;
        super::lock_target(&mut transaction, target).await?;
        let schedule = sqlx::query_as::<_, EvaluationSchedule>(
            "INSERT INTO evaluation_schedules
                (target_id, interval_seconds, next_due_at, rematch_observation_id)
             SELECT id, $1, $2, $3 FROM targets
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
                lease_expires_at = NULL,
                generation = evaluation_schedules.generation + 1
             RETURNING *",
        )
        .bind(i64::from(interval_seconds))
        .bind(now)
        .bind(rematch_observation_id)
        .bind(target)
        .fetch_optional(&mut *transaction)
        .await?
        .with_context(|| match rematch_observation_id {
            Some(_) => format!("target {target} has no matching current inventory observation"),
            None => format!("target {target} does not exist"),
        })?;
        transaction.commit().await?;
        Ok(schedule)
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

    pub async fn claim_due_evaluation(
        &self,
        now: i64,
        allow_rematch: bool,
    ) -> Result<Option<EvaluationLease>> {
        validate_timestamp(now)?;
        // Lock the selected row before its lease is reassigned.
        Ok(sqlx::query_as::<_, EvaluationLease>(
            "UPDATE evaluation_schedules
             SET lease_expires_at = $1 + CASE WHEN rematch_observation_id IS NULL
                    THEN $2 ELSE $3 END,
                 last_started_at = $1, generation = generation + 1
             WHERE target_id = (
                 SELECT target_id FROM evaluation_schedules
                 WHERE enabled = true AND next_due_at <= $1
                   AND (lease_expires_at IS NULL OR lease_expires_at <= $1)
                   AND ($4 OR rematch_observation_id IS NULL)
                 ORDER BY next_due_at, target_id LIMIT 1 FOR UPDATE SKIP LOCKED
             )
             RETURNING target_id, generation, lease_expires_at AS expires_at, rematch_observation_id",
        )
        .bind(now)
        .bind(LEASE_SECONDS)
        .bind(REMATCH_LEASE_SECONDS)
        .bind(allow_rematch)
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
