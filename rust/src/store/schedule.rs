use anyhow::{Context, Result, ensure};
use serde::Serialize;

use super::Store;

const MIN_INTERVAL_SECONDS: u32 = 300;
const MAX_INTERVAL_SECONDS: u32 = 604_800;
const LEASE_SECONDS: i64 = 300;

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct EvaluationSchedule {
    pub target_id: i64,
    pub interval_seconds: u32,
    pub enabled: bool,
    pub next_due_at: i64,
    pub lease_expires_at: Option<i64>,
    pub last_started_at: Option<i64>,
    pub last_finished_at: Option<i64>,
    pub last_succeeded_at: Option<i64>,
    pub last_failed_at: Option<i64>,
    pub consecutive_failures: i64,
    pub generation: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct EvaluationLease {
    pub target_id: i64,
    pub generation: i64,
    pub expires_at: i64,
}

impl Store {
    pub async fn schedule_evaluation(
        &self,
        target: i64,
        interval_seconds: u32,
        now: i64,
    ) -> Result<EvaluationSchedule> {
        validate_timestamp(now)?;
        ensure!(
            (MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&interval_seconds),
            "evaluation interval must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS} seconds"
        );
        sqlx::query_as::<_, EvaluationSchedule>(
            "INSERT INTO evaluation_schedules (target_id, interval_seconds, next_due_at)
             SELECT id, ?, ? FROM targets WHERE id = ?
             ON CONFLICT(target_id) DO UPDATE SET
                interval_seconds = excluded.interval_seconds,
                enabled = 1,
                next_due_at = excluded.next_due_at,
                lease_expires_at = NULL,
                generation = evaluation_schedules.generation + 1
             RETURNING *",
        )
        .bind(interval_seconds)
        .bind(now)
        .bind(target)
        .fetch_optional(&self.pool)
        .await?
        .with_context(|| format!("target {target} does not exist"))
    }

    pub async fn pause_evaluation_schedule(&self, target: i64) -> Result<bool> {
        let changed = sqlx::query(
            "UPDATE evaluation_schedules
             SET enabled = 0, lease_expires_at = NULL, generation = generation + 1
             WHERE target_id = ? AND enabled = 1",
        )
        .bind(target)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() == 1)
    }

    pub async fn evaluation_schedule(&self, target: i64) -> Result<Option<EvaluationSchedule>> {
        Ok(sqlx::query_as::<_, EvaluationSchedule>(
            "SELECT * FROM evaluation_schedules WHERE target_id = ?",
        )
        .bind(target)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn claim_due_evaluation(&self, now: i64) -> Result<Option<EvaluationLease>> {
        validate_timestamp(now)?;
        // Select and claim under the same SQLite write lock. A second process
        // observes the lease or claims a different due target.
        Ok(sqlx::query_as::<_, EvaluationLease>(
            "UPDATE evaluation_schedules
             SET lease_expires_at = ?1, last_started_at = ?2, generation = generation + 1
             WHERE target_id = (
                 SELECT target_id FROM evaluation_schedules
                 WHERE enabled = 1 AND next_due_at <= ?2
                   AND (lease_expires_at IS NULL OR lease_expires_at <= ?2)
                 ORDER BY next_due_at, target_id LIMIT 1
             )
             RETURNING target_id, generation, lease_expires_at AS expires_at",
        )
        .bind(now + LEASE_SECONDS)
        .bind(now)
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
             SET next_due_at = ?1 + CASE WHEN ?2 THEN interval_seconds
                    ELSE min(interval_seconds, 3600, 60 << min(consecutive_failures, 6)) END,
                 last_finished_at = ?1,
                 last_succeeded_at = CASE WHEN ?2 THEN ?1 ELSE last_succeeded_at END,
                 last_failed_at = CASE WHEN ?2 THEN last_failed_at ELSE ?1 END,
                 consecutive_failures = CASE WHEN ?2 THEN 0
                    ELSE min(consecutive_failures, 9223372036854775806) + 1 END,
                 lease_expires_at = NULL
             WHERE target_id = ?3 AND generation = ?4 AND enabled = 1
               AND lease_expires_at = ?5 AND lease_expires_at > ?1 AND last_started_at <= ?1",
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

fn validate_timestamp(now: i64) -> Result<()> {
    ensure!(
        (0..=i64::MAX - i64::from(MAX_INTERVAL_SECONDS)).contains(&now),
        "evaluation schedule time is outside the supported Unix timestamp range"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn competing_connections_claim_a_due_target_once() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("schedule.db");
        let first = Store::open(&path).await?;
        let second = Store::open(&path).await?;
        let target = first.add_target("Example app", "test", None).await?.id;
        first.schedule_evaluation(target, 900, 1_000).await?;
        assert!(first.claim_due_evaluation(999).await?.is_none());

        let (left, right) = tokio::join!(
            first.claim_due_evaluation(1_000),
            second.claim_due_evaluation(1_000),
        );
        let (left, right) = (left?, right?);
        assert_ne!(left.is_some(), right.is_some());
        let original = left.or(right).unwrap();
        assert_eq!(original.target_id, target);
        assert_eq!(original.expires_at, 1_300);
        assert!(second.claim_due_evaluation(1_299).await?.is_none());
        assert!(!first.finish_evaluation(&original, 1_300, true).await?);

        let reclaimed = second.claim_due_evaluation(1_300).await?.unwrap();
        assert!(reclaimed.generation > original.generation);
        assert!(!first.finish_evaluation(&original, 1_301, true).await?);
        assert!(first.finish_evaluation(&reclaimed, 1_301, true).await?);
        assert!(!second.finish_evaluation(&reclaimed, 1_302, true).await?);
        Ok(())
    }

    #[tokio::test]
    async fn pause_and_reschedule_invalidate_existing_leases() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("schedule.db")).await?;
        let target = store.add_target("Example app", "test", None).await?.id;
        assert!(store.evaluation_schedule(target).await?.is_none());
        assert!(!store.pause_evaluation_schedule(target).await?);
        store.schedule_evaluation(target, 300, 100).await?;
        let original = store.claim_due_evaluation(101).await?.unwrap();
        assert!(store.finish_evaluation(&original, 102, false).await?);

        let prior = store.claim_due_evaluation(162).await?.unwrap();
        assert!(store.pause_evaluation_schedule(target).await?);
        assert!(!store.pause_evaluation_schedule(target).await?);
        assert!(!store.finish_evaluation(&prior, 164, false).await?);
        assert!(store.claim_due_evaluation(165).await?.is_none());

        let schedule = store.schedule_evaluation(target, 600, 166).await?;
        assert!(schedule.enabled);
        assert_eq!(schedule.next_due_at, 166);
        assert_eq!(schedule.last_failed_at, Some(102));
        let previously_current = store.claim_due_evaluation(166).await?.unwrap();
        store.schedule_evaluation(target, 900, 167).await?;
        assert!(
            !store
                .finish_evaluation(&previously_current, 168, true)
                .await?
        );
        assert!(store.claim_due_evaluation(168).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn retries_back_off_and_outcomes_survive_reopening() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("schedule.db");
        let store = Store::open(&path).await?;
        let target = store.add_target("Example app", "test", None).await?.id;
        assert!(store.schedule_evaluation(target, 299, 100).await.is_err());
        assert!(
            store
                .schedule_evaluation(target, 604_801, 100)
                .await
                .is_err()
        );
        assert!(
            store
                .schedule_evaluation(target + 1, 300, 100)
                .await
                .is_err()
        );
        assert!(store.claim_due_evaluation(-1).await.is_err());
        store.schedule_evaluation(target, 300, 100).await?;

        let mut due = 100;
        for delay in [60, 120, 240, 300, 300] {
            let lease = store.claim_due_evaluation(due).await?.unwrap();
            assert!(store.finish_evaluation(&lease, due + 1, false).await?);
            due += 1 + delay;
            assert!(store.claim_due_evaluation(due - 1).await?.is_none());
        }

        store.pool.close().await;
        let store = Store::open(&path).await?;
        let schedule = store.evaluation_schedule(target).await?.unwrap();
        assert_eq!(schedule.consecutive_failures, 5);
        assert_eq!(schedule.last_failed_at, Some(due - 300));
        assert_eq!(schedule.next_due_at, due);
        let lease = store.claim_due_evaluation(due).await?.unwrap();
        assert!(store.finish_evaluation(&lease, due + 1, true).await?);

        let schedule = store.evaluation_schedule(target).await?.unwrap();
        assert_eq!(schedule.consecutive_failures, 0);
        assert_eq!(schedule.next_due_at, due + 301);
        assert_eq!(schedule.last_succeeded_at, Some(due + 1));
        assert_eq!(schedule.last_failed_at, Some(due - 300));
        assert!(schedule.lease_expires_at.is_none());
        Ok(())
    }
}
