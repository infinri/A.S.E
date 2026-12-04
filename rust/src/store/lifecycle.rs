use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::{QueryBuilder, Sqlite};

use super::{Store, StoredScan, schedule::EvaluationLease};

pub struct OccurrenceUpdate<'a> {
    pub purl: &'a str,
    pub advisory_id: &'a str,
    pub withdrawn: bool,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Occurrence {
    pub id: i64,
    provider: String,
    purl: String,
    advisory_id: String,
    state: String,
    first_evaluation_id: i64,
    last_match_evaluation_id: i64,
    state_evaluation_id: i64,
}

#[derive(sqlx::FromRow)]
pub struct EvaluationRecord {
    pub id: i64,
    pub scan_id: i64,
    pub evaluated_at: String,
    pub current: bool,
    pub report: Option<Vec<u8>>,
}

impl Store {
    pub async fn evaluation_generation(&self, scan_id: i64) -> Result<i64> {
        Ok(sqlx::query_scalar::<_, i64>(
            "SELECT coalesce(max(id), 0) FROM advisory_evaluations WHERE scan_id = ?",
        )
        .bind(scan_id)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn record_evaluation(
        &self,
        target: i64,
        scan: &StoredScan,
        expected_generation: i64,
        report: &[u8],
        matches: &[OccurrenceUpdate<'_>],
        lease: Option<&EvaluationLease>,
    ) -> Result<i64> {
        ensure!(
            report.len() <= 16 * 1024 * 1024,
            "evaluation report exceeds 16 MiB"
        );
        ensure!(
            lease.is_none_or(|lease| lease.target_id == target),
            "evaluation lease belongs to another target"
        );
        let lease_generation = lease.map(|lease| lease.generation);
        let lease_expires_at = lease.map(|lease| lease.expires_at);
        let mut transaction = self.pool.begin().await?;
        // Make the selection check the first write. A scan or evaluation that
        // won the race while network lookups ran must retain precedence.
        let id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO advisory_evaluations (scan_id, report)
             SELECT scans.id, ? FROM provider_scans AS scans
             JOIN inventory_snapshots AS snapshots ON snapshots.id = scans.snapshot_id
             JOIN inventory_heads AS heads ON heads.target_id = snapshots.target_id
             WHERE scans.id = ? AND snapshots.target_id = ?
               AND heads.digest = snapshots.digest AND heads.observation_id = scans.observation_id
               AND NOT EXISTS (
                   SELECT 1 FROM provider_scans AS newer
                   JOIN inventory_snapshots AS other ON other.id = newer.snapshot_id
                   WHERE other.target_id = snapshots.target_id
                     AND newer.observation_id = scans.observation_id
                     AND newer.provider = scans.provider AND newer.id > scans.id
               )
               AND ? = (SELECT coalesce(max(id), 0) FROM advisory_evaluations WHERE scan_id = scans.id)
               AND (? IS NULL OR EXISTS (
                   SELECT 1 FROM evaluation_schedules AS schedule
                   WHERE schedule.target_id = snapshots.target_id AND schedule.enabled = 1
                     AND schedule.generation = ? AND schedule.lease_expires_at = ?
                     AND schedule.lease_expires_at > unixepoch()
                     AND schedule.last_started_at <= unixepoch()
               ))
             RETURNING id",
        )
        .bind(report)
        .bind(scan.id)
        .bind(target)
        .bind(expected_generation)
        .bind(lease_generation)
        .bind(lease_generation)
        .bind(lease_expires_at)
        .fetch_optional(&mut *transaction)
        .await?
        .context("inventory, scan, evaluation or schedule changed during lookup; run evaluate again")?;

        for chunk in matches.chunks(500) {
            let mut upsert = QueryBuilder::<Sqlite>::new(
                "INSERT INTO advisory_occurrences
                    (target_id, provider, purl, advisory_id, state, first_evaluation_id,
                     last_match_evaluation_id, state_evaluation_id) ",
            );
            upsert.push_values(chunk, |mut row, evidence| {
                row.push_bind(target)
                    .push_bind(&scan.provider)
                    .push_bind(evidence.purl)
                    .push_bind(evidence.advisory_id)
                    .push_bind(if evidence.withdrawn {
                        "withdrawn"
                    } else {
                        "observed"
                    })
                    .push_bind(id)
                    .push_bind(id)
                    .push_bind(id);
            });
            upsert.push(
                " ON CONFLICT(target_id, provider, purl, advisory_id) DO UPDATE SET
                    state = excluded.state,
                    last_match_evaluation_id = excluded.last_match_evaluation_id,
                    state_evaluation_id = excluded.state_evaluation_id",
            );
            upsert.build().execute(&mut *transaction).await?;
        }
        // Absence in a report may indicate changed coverage or inventory.
        // Store the observation without treating it as verified remediation.
        sqlx::query(
            "UPDATE advisory_occurrences SET state = 'not_observed', state_evaluation_id = ?
             WHERE target_id = ? AND provider = ? AND state = 'observed'
               AND last_match_evaluation_id <> ?",
        )
        .bind(id)
        .bind(target)
        .bind(&scan.provider)
        .bind(id)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(id)
    }

    pub async fn lifecycle(
        &self,
        target: i64,
        after: i64,
        limit: u16,
        include_report: bool,
    ) -> Result<(Option<EvaluationRecord>, Vec<Occurrence>)> {
        ensure!(
            after >= 0 && (1..=500).contains(&limit),
            "invalid lifecycle page"
        );
        let mut transaction = self.pool.begin().await?;
        sqlx::query_scalar::<_, i64>("SELECT id FROM targets WHERE id = ?")
            .bind(target)
            .fetch_optional(&mut *transaction)
            .await?
            .with_context(|| format!("target {target} does not exist"))?;
        let evaluation = sqlx::query_as::<_, EvaluationRecord>(
            "SELECT evaluations.id, evaluations.scan_id, evaluations.evaluated_at,
                    CASE WHEN ? THEN evaluations.report ELSE NULL END AS report,
                    (heads.digest = snapshots.digest AND heads.observation_id = scans.observation_id
                     AND NOT EXISTS (
                        SELECT 1 FROM provider_scans AS newer
                        JOIN inventory_snapshots AS other ON other.id = newer.snapshot_id
                        WHERE other.target_id = snapshots.target_id
                     AND newer.observation_id = scans.observation_id
                     AND newer.provider = scans.provider AND newer.id > scans.id
                     )) AS current
             FROM advisory_evaluations AS evaluations
             JOIN provider_scans AS scans ON scans.id = evaluations.scan_id
             JOIN inventory_snapshots AS snapshots ON snapshots.id = scans.snapshot_id
             JOIN inventory_heads AS heads ON heads.target_id = snapshots.target_id
             WHERE snapshots.target_id = ?
             ORDER BY evaluations.id DESC LIMIT 1",
        )
        .bind(include_report)
        .bind(target)
        .fetch_optional(&mut *transaction)
        .await?;
        let occurrences = sqlx::query_as::<_, Occurrence>(
            "SELECT id, provider, purl, advisory_id, state,
                    first_evaluation_id, last_match_evaluation_id, state_evaluation_id
             FROM advisory_occurrences WHERE target_id = ? AND id > ? ORDER BY id LIMIT ?",
        )
        .bind(target)
        .bind(after)
        .bind(i64::from(limit) + 1)
        .fetch_all(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok((evaluation, occurrences))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin};
    use sqlx::sqlite::SqliteConnectOptions;

    #[tokio::test]
    async fn persists_transitions_and_rejects_stale_evaluations() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let filename = directory.path().join("lifecycle.db");
        let store = Store::open(&filename).await?;
        let target = store.add_target("app", "/srv/app", None).await?.id;
        let second = store.add_target("other", "/srv/other", None).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let original_id = store.record_scan(&snapshot, "OSV", b"original").await?;
        let original = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let mut evidence = OccurrenceUpdate {
            purl: "pkg:npm/example@1.0.0",
            advisory_id: "TEST-1",
            withdrawn: false,
        };
        let first = store
            .record_evaluation(
                target,
                &original,
                0,
                b"first",
                std::slice::from_ref(&evidence),
                None,
            )
            .await?;
        assert_eq!(store.evaluation_generation(original_id).await?, first);
        assert!(
            store
                .record_evaluation(target, &original, 0, b"racing", &[], None)
                .await
                .is_err()
        );
        assert!(
            store
                .record_evaluation(second, &original, first, b"cross-target", &[], None)
                .await
                .is_err()
        );
        assert!(store.lifecycle(second, 0, 2, false).await?.0.is_none());

        store.record_scan(&snapshot, "OSV", b"second").await?;
        assert!(
            store
                .record_evaluation(target, &original, first, b"stale", &[], None)
                .await
                .is_err()
        );
        assert!(
            !store
                .lifecycle(target, 0, 2, true)
                .await?
                .0
                .unwrap()
                .current
        );

        let current = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let absent = store
            .record_evaluation(target, &current, 0, b"absent", &[], None)
            .await?;
        let (latest, history) = store.lifecycle(target, 0, 2, true).await?;
        assert_eq!(latest.unwrap().id, absent);
        assert_eq!(history[0].state, "not_observed");
        let occurrence = history[0].id;

        let reopened = store
            .record_evaluation(
                target,
                &current,
                absent,
                b"reopened",
                std::slice::from_ref(&evidence),
                None,
            )
            .await?;
        evidence.withdrawn = true;
        let withdrawn = store
            .record_evaluation(target, &current, reopened, b"withdrawn", &[evidence], None)
            .await?;
        store.pool.close().await;

        let store = Store::open(&filename).await?;
        let (latest, history) = store.lifecycle(target, 0, 2, true).await?;
        let latest = latest.unwrap();
        assert_eq!(latest.id, withdrawn);
        assert_eq!(latest.report.as_deref(), Some(b"withdrawn".as_slice()));
        assert!(latest.current);
        assert_eq!(history[0].id, occurrence);
        assert_eq!(history[0].first_evaluation_id, first);
        assert_eq!(history[0].last_match_evaluation_id, withdrawn);
        assert_eq!(history[0].state, "withdrawn");
        assert!(
            store
                .lifecycle(target, occurrence, 2, false)
                .await?
                .1
                .is_empty()
        );

        store
            .import_inventory(
                target,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        assert!(
            !store
                .lifecycle(target, 0, 2, true)
                .await?
                .0
                .unwrap()
                .current
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_late_scan_for_another_inventory_cannot_block_the_current_one() -> Result<()> {
        let store = Store::connect(SqliteConnectOptions::new().in_memory(true)).await?;
        let target = store.add_target("app", "test", None).await?.id;
        let previous = store
            .import_inventory(
                target,
                b"previous",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let selected = store
            .import_inventory(
                target,
                b"selected",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let current = store.record_scan(&selected, "OSV", b"current").await?;
        store.record_scan(&previous, "OSV", b"late").await?;
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        assert_eq!(scan.id, current);
        store
            .record_evaluation(target, &scan, 0, b"report", &[], None)
            .await?;
        store.record_scan(&selected, "grype", b"local").await?;
        let selected_osv_scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        assert_eq!(selected_osv_scan.id, current);
        assert_eq!(
            store.latest_scan(target, None).await?.unwrap().provider,
            "grype"
        );
        let evaluation = store.lifecycle(target, 0, 10, false).await?.0.unwrap();
        assert!(evaluation.current);
        assert!(evaluation.report.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn a_paused_schedule_cannot_commit_an_in_flight_evaluation() -> Result<()> {
        use std::time::UNIX_EPOCH;
        let now = i64::try_from(UNIX_EPOCH.elapsed()?.as_secs())?;
        let store = Store::connect(SqliteConnectOptions::new().in_memory(true)).await?;
        let target = store.add_target("app", "test", None).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        store.record_scan(&snapshot, "OSV", b"matched").await?;
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        store.schedule_evaluation(target, 300, now).await?;
        let lease = store.claim_due_evaluation(now).await?.unwrap();
        assert!(store.pause_evaluation_schedule(target).await?);
        assert!(
            store
                .record_evaluation(target, &scan, 0, b"stale", &[], Some(&lease))
                .await
                .is_err()
        );
        assert!(store.lifecycle(target, 0, 100, false).await?.0.is_none());

        store.schedule_evaluation(target, 300, now).await?;
        let lease = store.claim_due_evaluation(now).await?.unwrap();
        let committed = store
            .record_evaluation(target, &scan, 0, b"current", &[], Some(&lease))
            .await?;
        assert_eq!(
            store.lifecycle(target, 0, 100, false).await?.0.unwrap().id,
            committed
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_missing_targets_and_invalid_pages() -> Result<()> {
        let store = Store::connect(SqliteConnectOptions::new().in_memory(true)).await?;
        let target = store.add_target("app", "test", None).await?.id;
        assert!(store.lifecycle(target + 1, 0, 100, false).await.is_err());
        assert!(store.lifecycle(target, -1, 100, false).await.is_err());
        assert!(store.lifecycle(target, 0, 501, false).await.is_err());
        let (report, entries) = store.lifecycle(target, 0, 100, false).await?;
        assert!(report.is_none() && entries.is_empty());
        Ok(())
    }
}
