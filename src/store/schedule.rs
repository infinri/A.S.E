use anyhow::{Context, Result, ensure};
use serde::Serialize;

use super::{Snapshot, Store};

const MIN_INTERVAL_SECONDS: u32 = 300;
const MAX_INTERVAL_SECONDS: u32 = 604_800;
pub(super) const LEASE_SECONDS: i64 = 300;
pub(super) const REMATCH_LEASE_SECONDS: i64 = 600;

#[derive(Debug, Clone, Copy, Serialize, sqlx::FromRow)]
pub struct ScheduledActions {
    pub evaluate_osv: bool,
    pub scan_grype: bool,
    pub refresh_inventory: bool,
}

pub(super) const LOCAL_MONITOR_INTERVAL: u32 = 3600;

impl ScheduledActions {
    pub(super) const LOCAL_MONITOR: Self = Self {
        evaluate_osv: false,
        scan_grype: true,
        refresh_inventory: true,
    };

    #[cfg(test)]
    const OSV: Self = Self {
        evaluate_osv: true,
        scan_grype: false,
        refresh_inventory: false,
    };
}

#[derive(Debug, Clone, Copy)]
pub struct WorkerPermissions<'a> {
    pub refresh_source: Option<&'a str>,
    pub allow_advisory_lookup: bool,
    pub allow_provider_upload: bool,
    pub trusted_local_providers: bool,
}

impl WorkerPermissions<'_> {
    #[cfg(test)]
    fn osv(upload: bool) -> Self {
        Self {
            allow_advisory_lookup: true,
            allow_provider_upload: upload,
            trusted_local_providers: false,
            refresh_source: None,
        }
    }
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct EvaluationSchedule {
    pub target_id: i64,
    pub interval_seconds: i64,
    pub enabled: bool,
    pub next_due_at: i64,
    pub lease_expires_at: Option<i64>,
    pub last_started_at: Option<i64>,
    pub last_finished_at: Option<i64>,
    pub last_succeeded_at: Option<i64>,
    pub last_failed_at: Option<i64>,
    pub consecutive_failures: i64,
    pub generation: i64,
    pub rematch_observation_id: Option<i64>,
    #[sqlx(flatten)]
    #[serde(flatten)]
    pub actions: ScheduledActions,
}

#[derive(Default, sqlx::FromRow)]
pub(crate) struct ScheduleFacts {
    pub enabled: Option<bool>,
    pub interval_seconds: Option<i64>,
    pub next_due_at: Option<i64>,
    pub lease_expires_at: Option<i64>,
    pub last_succeeded_at: Option<i64>,
    pub last_failed_at: Option<i64>,
    pub consecutive_failures: Option<i64>,
    pub rematch_observation_id: Option<i64>,
    pub scan_grype: Option<bool>,
    pub refresh_inventory: Option<bool>,
    pub evaluate_osv: Option<bool>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EvaluationLease {
    #[sqlx(skip)]
    pub grype_selection_generation: Option<i64>,
    #[sqlx(skip)]
    pub(crate) finish_on_publish: bool,
    pub target_id: i64,
    pub generation: i64,
    pub expires_at: i64,
    pub rematch_observation_id: Option<i64>,
    #[sqlx(flatten)]
    pub actions: ScheduledActions,
}

impl EvaluationLease {
    pub(super) fn authorize_provider(&self, provider: &str, observation: i64) -> Result<()> {
        ensure!(
            (provider == "OSV" && self.rematch_observation_id == Some(observation))
                || (provider == crate::grype::NAME && self.actions.scan_grype),
            "provider scan is outside the schedule authorization"
        );
        Ok(())
    }
}

macro_rules! schedule_operations {
    ($bind:literal) => {
        pub(in crate::store) async fn selection_generation(
            &self,
            target: i64,
        ) -> Result<Option<i64>> {
            Ok(sqlx::query_scalar(concat!(
                "SELECT selection_generation FROM inventory_heads WHERE target_id = ",
                $bind
            ))
            .bind(target)
            .fetch_optional(&self.pool)
            .await?)
        }

        pub(in crate::store) async fn pause_evaluation_schedule(
            &self,
            target: i64,
        ) -> Result<bool> {
            let changed = sqlx::query(concat!(
                "UPDATE evaluation_schedules SET enabled = false, lease_expires_at = NULL,
                     generation = generation + 1 WHERE target_id = ",
                $bind,
                " AND enabled = true"
            ))
            .bind(target)
            .execute(&self.pool)
            .await?;
            Ok(changed.rows_affected() == 1)
        }

        pub async fn evaluation_schedule(&self, target: i64) -> Result<Option<EvaluationSchedule>> {
            Ok(sqlx::query_as::<_, EvaluationSchedule>(concat!(
                "SELECT * FROM evaluation_schedules WHERE target_id = ",
                $bind
            ))
            .bind(target)
            .fetch_optional(&self.pool)
            .await?)
        }
    };
}
pub(super) use schedule_operations;

// Server adapters lock the target row. SQLite uses BEGIN IMMEDIATE instead.
// Keep the generation check, inventory write and final lease check in one transaction.
macro_rules! server_schedule {
    ($bind:literal) => {
        crate::store::schedule::schedule_operations!($bind);

        pub(in crate::store) async fn set_schedule(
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

        pub(in crate::store) async fn publish_refresh(
            &self,
            lease: &EvaluationLease,
            expected: Option<i64>,
            raw: &[u8],
            count: usize,
            origin: crate::store::InventoryOrigin,
        ) -> Result<crate::store::Snapshot> {
            let mut tx = self.pool.begin().await?;
            super::lock_target(&mut tx, lease.target_id).await?;
            let current: Option<i64> = sqlx::query_scalar(concat!(
                "SELECT selection_generation FROM inventory_heads WHERE target_id = ",
                $bind
            ))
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
    };
}
pub(super) use server_schedule;

impl Store {
    schedule_operations!("?");

    #[cfg(test)]
    pub async fn schedule_evaluation(
        &self,
        target: i64,
        interval_seconds: u32,
        now: i64,
        rematch_observation_id: Option<i64>,
    ) -> Result<EvaluationSchedule> {
        self.set_schedule(
            target,
            interval_seconds,
            now,
            rematch_observation_id,
            ScheduledActions::OSV,
        )
        .await
    }

    pub(super) async fn set_schedule(
        &self,
        target: i64,
        interval_seconds: u32,
        now: i64,
        rematch_observation_id: Option<i64>,
        actions: ScheduledActions,
    ) -> Result<EvaluationSchedule> {
        let mut connection = self.pool.acquire().await?;
        Self::set_schedule_in(
            &mut connection,
            target,
            interval_seconds,
            now,
            rematch_observation_id,
            actions,
        )
        .await
    }

    pub(super) async fn set_schedule_in(
        connection: &mut sqlx::SqliteConnection,
        target: i64,
        interval_seconds: u32,
        now: i64,
        rematch_observation_id: Option<i64>,
        actions: ScheduledActions,
    ) -> Result<EvaluationSchedule> {
        validate_schedule(now, interval_seconds)?;
        sqlx::query_as::<_, EvaluationSchedule>(
            "INSERT INTO evaluation_schedules
                (target_id, interval_seconds, next_due_at, rematch_observation_id, evaluate_osv, scan_grype, refresh_inventory)
             SELECT id, ?1, ?2, ?3, ?5, ?6, ?7 FROM targets
             WHERE id = ?4 AND (?3 IS NULL OR EXISTS (
                 SELECT 1 FROM inventory_heads AS heads
                 JOIN inventory_snapshots AS snapshots
                   ON snapshots.target_id = heads.target_id AND snapshots.digest = heads.digest
                 JOIN inventory_observations AS observations
                   ON observations.id = heads.observation_id AND observations.snapshot_id = snapshots.id
                 WHERE heads.target_id = targets.id AND heads.observation_id = ?3
             ))
             ON CONFLICT(target_id) DO UPDATE SET
                interval_seconds = excluded.interval_seconds,
                enabled = 1,
                next_due_at = excluded.next_due_at,
                rematch_observation_id = excluded.rematch_observation_id,
                evaluate_osv = excluded.evaluate_osv, scan_grype = excluded.scan_grype,
                refresh_inventory = excluded.refresh_inventory,
                lease_expires_at = NULL,
                generation = evaluation_schedules.generation + 1
             RETURNING *",
        )
        .bind(interval_seconds)
        .bind(now)
        .bind(rematch_observation_id)
        .bind(target)
        .bind(actions.evaluate_osv).bind(actions.scan_grype).bind(actions.refresh_inventory)
        .fetch_optional(connection)
        .await?
        .with_context(|| match rematch_observation_id {
            Some(_) => format!("target {target} has no matching current inventory observation"),
            None => format!("target {target} does not exist"),
        })
    }

    pub(super) async fn publish_refresh(
        &self,
        lease: &EvaluationLease,
        expected: Option<i64>,
        raw: &[u8],
        count: usize,
        origin: crate::store::InventoryOrigin,
    ) -> Result<crate::store::Snapshot> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT selection_generation FROM inventory_heads WHERE target_id = ?",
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
        sqlx::query_scalar::<_, i64>(
            "SELECT target_id FROM evaluation_schedules
            WHERE target_id = ? AND enabled AND generation = ? AND lease_expires_at = ?
            AND last_started_at <= unixepoch() AND lease_expires_at > unixepoch()",
        )
        .bind(lease.target_id)
        .bind(lease.generation)
        .bind(lease.expires_at)
        .fetch_optional(&mut *tx)
        .await?
        .context("refresh lease changed or expired")?;
        tx.commit().await?;
        Ok(snapshot)
    }

    #[cfg(test)]
    pub async fn claim_due_evaluation(
        &self,
        now: i64,
        allow_rematch: bool,
    ) -> Result<Option<EvaluationLease>> {
        self.claim_schedule(now, WorkerPermissions::osv(allow_rematch))
            .await
    }

    pub(super) async fn claim_schedule(
        &self,
        now: i64,
        permissions: WorkerPermissions<'_>,
    ) -> Result<Option<EvaluationLease>> {
        validate_timestamp(now)?;
        // Select and claim under the same SQLite write lock. A second process
        // observes the lease or claims a different due target.
        Ok(sqlx::query_as::<_, EvaluationLease>(
            "UPDATE evaluation_schedules
             SET lease_expires_at = ?1 + CASE WHEN rematch_observation_id IS NULL AND NOT scan_grype AND NOT refresh_inventory
                    THEN ?2 ELSE ?3 END,
                 last_started_at = ?1, generation = generation + 1
             WHERE target_id = (
                 SELECT target_id FROM evaluation_schedules
                 WHERE enabled = 1 AND next_due_at <= ?1
                   AND (lease_expires_at IS NULL OR lease_expires_at <= ?1)
                   AND (?4 OR rematch_observation_id IS NULL)
                   AND (?5 OR NOT evaluate_osv)
                   AND (?6 OR NOT scan_grype)
                   AND (NOT refresh_inventory OR EXISTS (
                       SELECT 1 FROM targets WHERE id = evaluation_schedules.target_id AND
                       (CASE WHEN source LIKE 'github:%' OR source LIKE 'container:%' OR source LIKE 'git+%' THEN source = ?7 ELSE ?6 END)
                   ))
                 ORDER BY next_due_at, target_id LIMIT 1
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

    /// Publish a completed OSV scan only if the selection and last OSV scan
    /// still agree with what the worker read before calling OSV.
    pub(super) async fn record_osv_scan(
        &self,
        snapshot: &Snapshot,
        previous_scan_id: Option<i64>,
        report: &[u8],
        lease: Option<&EvaluationLease>,
    ) -> Result<i64> {
        ensure!(
            lease.is_none_or(|lease| {
                lease.target_id == snapshot.target_id
                    && lease.rematch_observation_id == Some(snapshot.provenance.id)
            }),
            "OSV rematch is outside the lease's authorized inventory observation"
        );
        self.record_current_scan(snapshot, "OSV", previous_scan_id, report, lease, None)
            .await
    }

    pub(super) async fn record_current_scan(
        &self,
        snapshot: &Snapshot,
        provider: &str,
        previous_scan_id: Option<i64>,
        report: &[u8],
        lease: Option<&EvaluationLease>,
        selection: Option<i64>,
    ) -> Result<i64> {
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO provider_scans (snapshot_id, provider, report, observation_id)
             SELECT snapshots.id, ?8, ?1, observations.id
             FROM inventory_snapshots AS snapshots
             JOIN inventory_heads AS heads
               ON heads.target_id = snapshots.target_id AND heads.digest = snapshots.digest
             JOIN inventory_observations AS observations
               ON observations.id = heads.observation_id AND observations.snapshot_id = snapshots.id
             WHERE snapshots.id = ?2 AND snapshots.target_id = ?3 AND observations.id = ?4
               AND (?9 IS NULL OR heads.selection_generation = ?9)
               AND ?5 IS (
                   SELECT max(scans.id) FROM provider_scans AS scans
                   WHERE scans.observation_id = observations.id AND scans.provider = ?8
               )
               AND (?6 IS NULL OR EXISTS (
                   SELECT 1 FROM evaluation_schedules AS schedule
                   WHERE schedule.target_id = snapshots.target_id AND schedule.enabled = 1
                     AND ((?8 = 'OSV' AND schedule.rematch_observation_id = observations.id) OR (?8 = 'grype' AND schedule.scan_grype))
                     AND schedule.generation = ?6 AND schedule.lease_expires_at = ?7
                     AND schedule.lease_expires_at > unixepoch()
                     AND schedule.last_started_at <= unixepoch()
               ))
             RETURNING id",
        )
        .bind(report)
        .bind(snapshot.id)
        .bind(snapshot.target_id)
        .bind(snapshot.provenance.id)
        .bind(previous_scan_id)
        .bind(lease.map(|lease| lease.generation))
        .bind(lease.map(|lease| lease.expires_at))
        .bind(provider).bind(selection)
        .fetch_optional(&self.pool)
        .await?
        .context("inventory selection, provider scan or schedule changed during matching")
    }

    pub(super) async fn finish_evaluation(
        &self,
        lease: &EvaluationLease,
        now: i64,
        succeeded: bool,
        minimum_retry_seconds: u32,
    ) -> Result<bool> {
        Self::finish_evaluation_using(&self.pool, lease, now, succeeded, minimum_retry_seconds)
            .await
    }

    pub(super) async fn finish_evaluation_using<'a>(
        executor: impl sqlx::Executor<'a, Database = sqlx::Sqlite>,
        lease: &EvaluationLease,
        now: i64,
        succeeded: bool,
        minimum_retry_seconds: u32,
    ) -> Result<bool> {
        validate_timestamp(now)?;
        // All expressions use the row before the update. On failure the
        // previous count is the exponent for the retry starting at 60s.
        let changed = sqlx::query(
            "UPDATE evaluation_schedules
             SET next_due_at = ?1 + CASE WHEN ?2 THEN interval_seconds
                    ELSE max(min(interval_seconds, 3600, 60 << min(consecutive_failures, 6)), ?6) END,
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
        .bind(i64::from(minimum_retry_seconds))
        .execute(executor)
        .await?;
        Ok(changed.rows_affected() == 1)
    }
}

pub(super) fn validate_schedule(now: i64, interval_seconds: u32) -> Result<()> {
    validate_timestamp(now)?;
    ensure!(
        (MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&interval_seconds),
        "evaluation interval must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS} seconds"
    );
    Ok(())
}

pub(super) fn validate_timestamp(now: i64) -> Result<()> {
    ensure!(
        (0..=i64::MAX - i64::from(MAX_INTERVAL_SECONDS)).contains(&now),
        "evaluation schedule time is outside the supported Unix timestamp range"
    );
    Ok(())
}

impl super::advisory::AdvisoryStore<'_> {
    pub async fn selection_generation(self, target: i64) -> Result<Option<i64>> {
        with_store!(self, store, store.selection_generation(target).await)
    }

    pub(crate) async fn current_grype_evaluation(self, scan: i64, generation: i64) -> Result<i64> {
        macro_rules! lookup {
            ($db:expr, $scan_bind:literal, $generation_bind:literal) => {
                sqlx::query_scalar::<_, i64>(concat!(
                    "SELECT (SELECT coalesce(max(id), 0) FROM advisory_evaluations WHERE scan_id = scan.id)
                     FROM provider_scans AS scan
                     JOIN inventory_heads AS head ON head.observation_id = scan.observation_id
                     WHERE scan.id = ", $scan_bind, " AND head.selection_generation = ", $generation_bind,
                    " AND scan.provider = 'grype' AND NOT EXISTS (
                         SELECT 1 FROM provider_scans AS newer
                         WHERE newer.observation_id = scan.observation_id
                           AND newer.provider = scan.provider AND newer.id > scan.id
                     )"
                ))
                .bind(scan)
                .bind(generation)
                .fetch_optional(&$db.pool)
                .await?
            };
        }
        match self {
            Self::Sqlite(db) => lookup!(db, "?", "?"),
            Self::Postgres(db) => lookup!(db, "$1", "$2"),
            Self::Mysql(db) => lookup!(db, "?", "?"),
        }
        .context("inventory or Grype scan changed during catalog verification")
    }

    pub async fn publish_refresh(
        self,
        lease: &EvaluationLease,
        expected: Option<i64>,
        raw: &[u8],
        count: usize,
        origin: crate::store::InventoryOrigin,
    ) -> Result<Snapshot> {
        with_store!(
            self,
            store,
            store
                .publish_refresh(lease, expected, raw, count, origin)
                .await
        )
    }
    pub async fn publish_grype(
        self,
        snapshot: &Snapshot,
        previous: Option<i64>,
        raw: &[u8],
        lease: &EvaluationLease,
        generation: i64,
    ) -> Result<i64> {
        let provider = crate::grype::NAME;
        ensure!(
            lease.actions.scan_grype && snapshot.target_id == lease.target_id,
            "Grype lease belongs to another job"
        );
        match self {
            Self::Sqlite(store) => {
                store
                    .record_current_scan(
                        snapshot,
                        provider,
                        previous,
                        raw,
                        Some(lease),
                        Some(generation),
                    )
                    .await
            }
            Self::Postgres(store) => {
                store
                    .record_current_scan(
                        snapshot,
                        provider,
                        raw,
                        Some(previous),
                        Some(lease),
                        Some(generation),
                    )
                    .await
            }
            Self::Mysql(store) => {
                store
                    .record_current_scan(
                        snapshot,
                        provider,
                        raw,
                        Some(previous),
                        Some(lease),
                        Some(generation),
                    )
                    .await
            }
        }
    }

    #[cfg(test)]
    pub async fn schedule_evaluation(
        self,
        target: i64,
        interval: u32,
        now: i64,
        rematch: Option<i64>,
    ) -> Result<EvaluationSchedule> {
        self.set_schedule(target, interval, now, rematch, ScheduledActions::OSV)
            .await
    }

    pub async fn set_schedule(
        self,
        target: i64,
        interval: u32,
        now: i64,
        rematch: Option<i64>,
        actions: ScheduledActions,
    ) -> Result<EvaluationSchedule> {
        with_store!(
            self,
            store,
            store
                .set_schedule(target, interval, now, rematch, actions)
                .await
        )
    }

    pub async fn pause_evaluation_schedule(self, target: i64) -> Result<bool> {
        with_store!(self, store, store.pause_evaluation_schedule(target).await)
    }

    pub async fn evaluation_schedule(self, target: i64) -> Result<Option<EvaluationSchedule>> {
        with_store!(self, store, store.evaluation_schedule(target).await)
    }

    #[cfg(test)]
    pub async fn claim_due_evaluation(
        self,
        now: i64,
        allow_rematch: bool,
    ) -> Result<Option<EvaluationLease>> {
        self.claim_schedule(now, WorkerPermissions::osv(allow_rematch))
            .await
    }

    pub async fn claim_schedule(
        self,
        now: i64,
        permissions: WorkerPermissions<'_>,
    ) -> Result<Option<EvaluationLease>> {
        with_store!(self, store, store.claim_schedule(now, permissions).await)
    }

    pub async fn finish_evaluation(
        self,
        lease: &EvaluationLease,
        now: i64,
        succeeded: bool,
        minimum_retry_seconds: u32,
    ) -> Result<bool> {
        with_store!(
            self,
            store,
            store
                .finish_evaluation(lease, now, succeeded, minimum_retry_seconds)
                .await
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin};

    async fn select_inventory(
        store: &Store,
        target: i64,
        context: InventoryContext,
    ) -> Result<Snapshot> {
        store
            .import_inventory(target, b"inventory", 1, InventoryOrigin::Import, context)
            .await
    }

    #[tokio::test]
    async fn competing_connections_claim_a_due_target_once() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("schedule.db");
        let first = Store::open(&path).await?;
        let second = Store::open(&path).await?;
        let target = first.add_target("Example app", "test", None).await?.id;
        first.schedule_evaluation(target, 900, 1_000, None).await?;
        assert!(first.claim_due_evaluation(999, false).await?.is_none());

        let (left, right) = tokio::join!(
            first.claim_due_evaluation(1_000, false),
            second.claim_due_evaluation(1_000, false),
        );
        let (left, right) = (left?, right?);
        assert_ne!(left.is_some(), right.is_some());
        let original = left.or(right).unwrap();
        assert_eq!(original.target_id, target);
        assert_eq!(original.expires_at, 1_300);
        assert!(second.claim_due_evaluation(1_299, false).await?.is_none());
        assert!(!first.finish_evaluation(&original, 1_300, true, 0).await?);

        let reclaimed = second.claim_due_evaluation(1_300, false).await?.unwrap();
        assert!(reclaimed.generation > original.generation);
        assert!(!first.finish_evaluation(&original, 1_301, true, 0).await?);
        assert!(first.finish_evaluation(&reclaimed, 1_301, true, 0).await?);
        assert!(!second.finish_evaluation(&reclaimed, 1_302, true, 0).await?);
        Ok(())
    }

    #[tokio::test]
    async fn pause_and_reschedule_invalidate_existing_leases() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("schedule.db")).await?;
        let target = store.add_target("Example app", "test", None).await?.id;
        assert!(store.evaluation_schedule(target).await?.is_none());
        assert!(!store.pause_evaluation_schedule(target).await?);
        store.schedule_evaluation(target, 300, 100, None).await?;
        let original = store.claim_due_evaluation(101, false).await?.unwrap();
        assert!(store.finish_evaluation(&original, 102, false, 0).await?);

        let prior = store.claim_due_evaluation(162, false).await?.unwrap();
        assert!(store.pause_evaluation_schedule(target).await?);
        assert!(!store.pause_evaluation_schedule(target).await?);
        assert!(!store.finish_evaluation(&prior, 164, false, 0).await?);
        assert!(store.claim_due_evaluation(165, false).await?.is_none());

        let schedule = store.schedule_evaluation(target, 600, 166, None).await?;
        assert!(schedule.enabled);
        assert_eq!(schedule.next_due_at, 166);
        assert_eq!(schedule.last_failed_at, Some(102));
        let previously_current = store.claim_due_evaluation(166, false).await?.unwrap();
        store.schedule_evaluation(target, 900, 167, None).await?;
        assert!(
            !store
                .finish_evaluation(&previously_current, 168, true, 0)
                .await?
        );
        assert!(store.claim_due_evaluation(168, false).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn retries_back_off_and_outcomes_survive_reopening() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("schedule.db");
        let store = Store::open(&path).await?;
        let target = store.add_target("Example app", "test", None).await?.id;
        assert!(
            store
                .schedule_evaluation(target, 299, 100, None)
                .await
                .is_err()
        );
        assert!(
            store
                .schedule_evaluation(target, 604_801, 100, None)
                .await
                .is_err()
        );
        assert!(
            store
                .schedule_evaluation(target + 1, 300, 100, None)
                .await
                .is_err()
        );
        assert!(store.claim_due_evaluation(-1, false).await.is_err());
        store.schedule_evaluation(target, 300, 100, None).await?;

        let mut due = 100;
        for delay in [60, 120, 240, 300, 300] {
            let lease = store.claim_due_evaluation(due, false).await?.unwrap();
            assert!(store.finish_evaluation(&lease, due + 1, false, 0).await?);
            due += 1 + delay;
            assert!(store.claim_due_evaluation(due - 1, false).await?.is_none());
        }

        store.pool.close().await;
        let store = Store::open(&path).await?;
        let schedule = store.evaluation_schedule(target).await?.unwrap();
        assert_eq!(schedule.consecutive_failures, 5);
        assert_eq!(schedule.last_failed_at, Some(due - 300));
        assert_eq!(schedule.next_due_at, due);
        let lease = store.claim_due_evaluation(due, false).await?.unwrap();
        assert!(store.finish_evaluation(&lease, due + 1, true, 0).await?);

        let schedule = store.evaluation_schedule(target).await?.unwrap();
        assert_eq!(schedule.consecutive_failures, 0);
        assert_eq!(schedule.next_due_at, due + 301);
        assert_eq!(schedule.last_succeeded_at, Some(due + 1));
        assert_eq!(schedule.last_failed_at, Some(due - 300));
        assert!(schedule.lease_expires_at.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn rematch_requires_current_observation_and_claim_permission() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("schedule.db");
        let store = Store::open(&path).await?;
        let rematch_target = store.add_target("Rematch", "rematch", None).await?.id;
        let evaluate_target = store.add_target("Evaluate", "evaluate", None).await?.id;
        let old = select_inventory(&store, rematch_target, InventoryContext::Declared).await?;
        let current = select_inventory(&store, rematch_target, InventoryContext::Deployed).await?;
        let other = select_inventory(&store, evaluate_target, InventoryContext::Deployed).await?;

        for invalid in [old.provenance.id, other.provenance.id] {
            assert!(
                store
                    .schedule_evaluation(rematch_target, 300, 100, Some(invalid))
                    .await
                    .is_err()
            );
        }
        store
            .schedule_evaluation(rematch_target, 300, 100, Some(current.provenance.id))
            .await?;
        store
            .schedule_evaluation(evaluate_target, 300, 101, None)
            .await?;
        store.pool.close().await;
        let store = Store::open(&path).await?;

        let evaluator = store.claim_due_evaluation(101, false).await?.unwrap();
        assert_eq!(evaluator.target_id, evaluate_target);
        assert_eq!(evaluator.expires_at, 401);
        assert_eq!(evaluator.rematch_observation_id, None);
        assert!(store.claim_due_evaluation(101, false).await?.is_none());

        let rematch = store.claim_due_evaluation(101, true).await?.unwrap();
        assert_eq!(rematch.target_id, rematch_target);
        assert_eq!(rematch.expires_at, 701);
        assert_eq!(rematch.rematch_observation_id, Some(current.provenance.id));
        rematch.authorize_provider("OSV", current.provenance.id)?;
        assert!(
            rematch
                .authorize_provider("OSV", old.provenance.id)
                .is_err()
        );
        assert!(
            rematch
                .authorize_provider(crate::grype::NAME, current.provenance.id)
                .is_err()
        );

        store
            .schedule_evaluation(rematch_target, 300, 102, None)
            .await?;
        assert!(!store.finish_evaluation(&rematch, 103, true, 0).await?);
        let replaced = store.claim_due_evaluation(103, false).await?.unwrap();
        assert_eq!(replaced.target_id, rematch_target);
        assert_eq!(replaced.rematch_observation_id, None);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_osv_scan_writes_check_current_selection_and_previous_id() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("schedule.db");
        let first = Store::open(&path).await?;
        let second = Store::open(&path).await?;
        let target = first.add_target("Example app", "test", None).await?.id;
        let snapshot = select_inventory(&first, target, InventoryContext::Declared).await?;
        let (left, right) = tokio::join!(
            first.record_osv_scan(&snapshot, None, b"first", None),
            second.record_osv_scan(&snapshot, None, b"second", None),
        );
        assert_ne!(left.is_ok(), right.is_ok());
        let previous = left.or(right)?;

        first.record_scan(&snapshot, "grype", b"other").await?;
        let current = first
            .record_osv_scan(&snapshot, Some(previous), b"newer", None)
            .await?;
        let updated = select_inventory(&first, target, InventoryContext::Deployed).await?;
        assert_eq!(updated.id, snapshot.id);
        assert!(
            first
                .record_osv_scan(&snapshot, Some(current), b"stale", None)
                .await
                .is_err()
        );
        assert!(
            first
                .record_osv_scan(&updated, Some(current), b"stale prior ID", None)
                .await
                .is_err()
        );
        first
            .record_osv_scan(&updated, None, b"updated", None)
            .await?;
        assert_eq!(
            &first
                .latest_scan(target, Some("OSV"))
                .await?
                .unwrap()
                .report,
            b"updated"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rematch_writes_are_fenced_after_expiry_and_pause() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("schedule.db")).await?;
        let target = store.add_target("Example app", "test", None).await?.id;
        let snapshot = select_inventory(&store, target, InventoryContext::Deployed).await?;
        let now = sqlx::query_scalar::<_, i64>("SELECT unixepoch()")
            .fetch_one(&store.pool)
            .await?;
        let expired_start = now - REMATCH_LEASE_SECONDS;
        store
            .schedule_evaluation(target, 300, expired_start, Some(snapshot.provenance.id))
            .await?;
        let expired = store
            .claim_due_evaluation(expired_start, true)
            .await?
            .unwrap();
        assert!(
            store
                .record_osv_scan(&snapshot, None, b"expired", Some(&expired))
                .await
                .is_err()
        );

        let lease = store.claim_due_evaluation(now, true).await?.unwrap();
        let scan_id = store
            .record_osv_scan(&snapshot, None, b"current", Some(&lease))
            .await?;
        assert!(store.pause_evaluation_schedule(target).await?);
        assert!(
            store
                .record_osv_scan(&snapshot, Some(scan_id), b"paused", Some(&lease))
                .await
                .is_err()
        );
        store.schedule_evaluation(target, 300, now, None).await?;
        let evaluate_only = store.claim_due_evaluation(now, true).await?.unwrap();
        assert!(
            store
                .record_osv_scan(
                    &snapshot,
                    Some(scan_id),
                    b"unapproved",
                    Some(&evaluate_only)
                )
                .await
                .is_err()
        );
        assert_eq!(
            store.latest_scan(target, Some("OSV")).await?.unwrap().id,
            scan_id
        );
        Ok(())
    }
}
