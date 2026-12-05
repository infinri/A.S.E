use anyhow::{Context, Result, ensure};
use sqlx::MySqlConnection;

use super::{MysqlInventory, lock_target};
use crate::store::schedule::{
    EvaluationLease, EvaluationSchedule, LEASE_SECONDS, REMATCH_LEASE_SECONDS, validate_schedule,
    validate_timestamp,
};

impl MysqlInventory {
    pub async fn schedule_evaluation(
        &self,
        target: i64,
        interval_seconds: u32,
        now: i64,
        rematch_observation_id: Option<i64>,
    ) -> Result<EvaluationSchedule> {
        validate_schedule(now, interval_seconds)?;
        let mut transaction = self.pool.begin().await?;
        lock_target(&mut transaction, target).await?;
        if let Some(observation) = rematch_observation_id {
            sqlx::query_scalar::<_, i64>(
                "SELECT observation_id FROM inventory_heads WHERE target_id = ? AND observation_id = ?",
            ).bind(target).bind(observation).fetch_optional(&mut *transaction).await?
             .with_context(|| format!("target {target} has no matching current inventory observation"))?;
        }
        sqlx::query(
            "INSERT INTO evaluation_schedules
                (target_id, interval_seconds, next_due_at, rematch_observation_id)
             VALUES (?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE interval_seconds = ?, enabled = true, next_due_at = ?,
                 rematch_observation_id = ?, lease_expires_at = NULL, generation = generation + 1",
        )
        .bind(target)
        .bind(i64::from(interval_seconds))
        .bind(now)
        .bind(rematch_observation_id)
        .bind(i64::from(interval_seconds))
        .bind(now)
        .bind(rematch_observation_id)
        .execute(&mut *transaction)
        .await?;
        let schedule = sqlx::query_as("SELECT * FROM evaluation_schedules WHERE target_id = ?")
            .bind(target)
            .fetch_one(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(schedule)
    }

    pub async fn pause_evaluation_schedule(&self, target: i64) -> Result<bool> {
        let changed = sqlx::query(
            "UPDATE evaluation_schedules SET enabled = false, lease_expires_at = NULL,
                 generation = generation + 1 WHERE target_id = ? AND enabled = true",
        )
        .bind(target)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() == 1)
    }

    pub async fn evaluation_schedule(&self, target: i64) -> Result<Option<EvaluationSchedule>> {
        Ok(
            sqlx::query_as("SELECT * FROM evaluation_schedules WHERE target_id = ?")
                .bind(target)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn claim_due_evaluation(
        &self,
        now: i64,
        allow_rematch: bool,
    ) -> Result<Option<EvaluationLease>> {
        validate_timestamp(now)?;
        let mut transaction = self.pool.begin().await?;
        let selected = sqlx::query_scalar::<_, i64>(
            "SELECT target_id FROM evaluation_schedules
             WHERE enabled = true AND next_due_at <= ?
               AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
               AND (? OR rematch_observation_id IS NULL)
             ORDER BY next_due_at, target_id LIMIT 1 FOR UPDATE SKIP LOCKED",
        )
        .bind(now)
        .bind(now)
        .bind(allow_rematch)
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(target) = selected else {
            transaction.commit().await?;
            return Ok(None);
        };
        sqlx::query(
            "UPDATE evaluation_schedules
             SET lease_expires_at = ? + CASE WHEN rematch_observation_id IS NULL THEN ? ELSE ? END,
                 last_started_at = ?, generation = generation + 1 WHERE target_id = ?",
        )
        .bind(now)
        .bind(LEASE_SECONDS)
        .bind(REMATCH_LEASE_SECONDS)
        .bind(now)
        .bind(target)
        .execute(&mut *transaction)
        .await?;
        let lease = sqlx::query_as(
            "SELECT target_id, generation, lease_expires_at AS expires_at, rematch_observation_id
             FROM evaluation_schedules WHERE target_id = ?",
        )
        .bind(target)
        .fetch_one(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(Some(lease))
    }

    pub async fn finish_evaluation(
        &self,
        lease: &EvaluationLease,
        now: i64,
        succeeded: bool,
    ) -> Result<bool> {
        validate_timestamp(now)?;
        // InnoDB applies these assignments in order. Derive the backoff
        // from the old failure count before updating that count.
        let changed = sqlx::query(
            "UPDATE evaluation_schedules
             SET next_due_at = ? + CASE WHEN ? THEN interval_seconds
                    ELSE least(interval_seconds, 3600, 60 << least(consecutive_failures, 6)) END,
                 last_finished_at = ?,
                 last_succeeded_at = CASE WHEN ? THEN ? ELSE last_succeeded_at END,
                 last_failed_at = CASE WHEN ? THEN last_failed_at ELSE ? END,
                 consecutive_failures = CASE WHEN ? THEN 0
                    ELSE least(consecutive_failures, 9223372036854775806) + 1 END,
                 lease_expires_at = NULL
             WHERE target_id = ? AND generation = ? AND enabled = true
               AND lease_expires_at = ? AND lease_expires_at > ? AND last_started_at <= ?",
        )
        .bind(now)
        .bind(succeeded)
        .bind(now)
        .bind(succeeded)
        .bind(now)
        .bind(succeeded)
        .bind(now)
        .bind(succeeded)
        .bind(lease.target_id)
        .bind(lease.generation)
        .bind(lease.expires_at)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() == 1)
    }
}

pub(super) async fn require_active_lease(
    connection: &mut MySqlConnection,
    target: i64,
    lease: &EvaluationLease,
) -> Result<()> {
    ensure!(
        lease.target_id == target,
        "evaluation lease belongs to another target"
    );
    sqlx::query_scalar::<_, i64>(
        "SELECT target_id FROM evaluation_schedules WHERE target_id = ? FOR UPDATE",
    )
    .bind(target)
    .fetch_optional(&mut *connection)
    .await?
    .context("evaluation schedule changed or lease expired")?;
    // Check the clock in a second statement, after any wait for the row lock.
    sqlx::query_scalar::<_, i64>(
        "SELECT target_id FROM evaluation_schedules
         WHERE target_id = ? AND enabled = true AND generation = ? AND lease_expires_at = ?
           AND lease_expires_at > UNIX_TIMESTAMP() AND last_started_at <= UNIX_TIMESTAMP()
           AND rematch_observation_id <=> ?
         FOR UPDATE",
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
