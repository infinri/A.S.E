use anyhow::{Context, Result, ensure};
use sqlx::{FromRow, MySql, QueryBuilder, Row};

use super::{MysqlInventory, lock_target};
use crate::store::{
    Snapshot, StoredScan,
    lifecycle::{EvaluationEvidence, EvaluationRecord, Occurrence},
    schedule::EvaluationLease,
};

impl MysqlInventory {
    pub async fn latest_scan(
        &self,
        target: i64,
        provider: Option<&str>,
    ) -> Result<Option<StoredScan>> {
        let row = sqlx::query(
            "SELECT scan.id, scan.snapshot_id, CONVERT(scan.provider USING utf8mb4) AS provider,
                    scan.report,
                    CONCAT(LEFT(DATE_FORMAT(scan.completed_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS completed_at,
                    head.snapshot_id = scan.snapshot_id AS current_inventory,
                    head.observation_id = scan.observation_id AS current_provenance,
                    observation.id AS observation_id,
                    CONVERT(observation.origin USING utf8mb4) AS origin,
                    CONVERT(observation.context USING utf8mb4) AS context,
                    CONCAT(LEFT(DATE_FORMAT(observation.first_recorded_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS first_recorded_at
             FROM targets
             LEFT JOIN inventory_heads AS head ON head.target_id = targets.id
             LEFT JOIN provider_scans AS scan ON scan.id = (
                 SELECT candidate.id FROM provider_scans AS candidate
                 JOIN inventory_snapshots AS snapshot ON snapshot.id = candidate.snapshot_id
                 WHERE snapshot.target_id = targets.id AND (? IS NULL OR candidate.provider = ?)
                 ORDER BY (candidate.observation_id = head.observation_id) DESC, candidate.id DESC LIMIT 1
             )
             LEFT JOIN inventory_observations AS observation ON observation.id = scan.observation_id
             WHERE targets.id = ?",
        ).bind(provider.map(str::as_bytes)).bind(provider.map(str::as_bytes)).bind(target)
         .fetch_optional(&self.pool).await?.with_context(|| format!("target {target} does not exist"))?;
        if row.try_get::<Option<i64>, _>("id")?.is_some() {
            Ok(Some(StoredScan::from_row(&row)?))
        } else {
            Ok(None)
        }
    }

    pub async fn latest_osv_scan_id(&self, observation: i64) -> Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT max(id) FROM provider_scans WHERE observation_id = ? AND provider = 'OSV'",
        )
        .bind(observation)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn record_provider_scan(
        &self,
        snapshot: &Snapshot,
        provider: &str,
        report: &[u8],
        expected_previous: Option<Option<i64>>,
        lease: Option<&EvaluationLease>,
    ) -> Result<i64> {
        self.record_current_scan(snapshot, provider, report, expected_previous, lease, None)
            .await
    }

    pub(crate) async fn record_current_scan(
        &self,
        snapshot: &Snapshot,
        provider: &str,
        report: &[u8],
        expected_previous: Option<Option<i64>>,
        lease: Option<&EvaluationLease>,
        selection: Option<i64>,
    ) -> Result<i64> {
        let mut transaction = self.pool.begin().await?;
        lock_target(&mut transaction, snapshot.target_id).await?;
        if let Some(lease) = lease {
            ensure!(
                (provider == "OSV" && lease.rematch_observation_id == Some(snapshot.provenance.id))
                    || (provider == "grype" && lease.actions.scan_grype),
                "provider scan is outside the schedule authorization"
            );
            super::schedule::require_active_lease(&mut transaction, snapshot.target_id, lease)
                .await?;
        }
        let result = sqlx::query(
            "INSERT INTO provider_scans (snapshot_id, observation_id, provider, report)
             SELECT snapshot.id, observation.id, ?, ?
             FROM inventory_snapshots AS snapshot
             JOIN inventory_observations AS observation ON observation.snapshot_id = snapshot.id
             LEFT JOIN inventory_heads AS head ON head.target_id = snapshot.target_id
             WHERE snapshot.target_id = ? AND snapshot.id = ? AND observation.id = ?
               AND (? IS NULL OR head.selection_generation = ?)
               AND (NOT ? OR (
                   head.snapshot_id = snapshot.id AND head.observation_id = observation.id
                   AND ? <=> (
                       SELECT max(id) FROM provider_scans
                       WHERE observation_id = observation.id AND provider = ?
                   )
               ))",
        )
        .bind(provider.as_bytes())
        .bind(report)
        .bind(snapshot.target_id)
        .bind(snapshot.id)
        .bind(snapshot.provenance.id)
        .bind(selection)
        .bind(selection)
        .bind(expected_previous.is_some())
        .bind(expected_previous.flatten())
        .bind(provider.as_bytes())
        .execute(&mut *transaction)
        .await?;
        ensure!(
            result.rows_affected() == 1,
            "inventory selection or provider scan changed during matching"
        );
        let id =
            i64::try_from(result.last_insert_id()).context("scan ID exceeds database range")?;
        transaction.commit().await?;
        Ok(id)
    }

    pub async fn evaluation_generation(&self, scan: i64) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT coalesce(max(id), 0) FROM advisory_evaluations WHERE scan_id = ?",
        )
        .bind(scan)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn record_evaluation(
        &self,
        target: i64,
        scan: &StoredScan,
        previous: i64,
        report: &[u8],
        evidence: EvaluationEvidence<'_>,
        lease: Option<&EvaluationLease>,
    ) -> Result<i64> {
        ensure!(
            report.len() <= 16 * 1024 * 1024,
            "evaluation report exceeds 16 MiB"
        );
        let mut transaction = self.pool.begin().await?;
        lock_target(&mut transaction, target).await?;
        if let Some(lease) = lease {
            super::schedule::require_active_lease(&mut transaction, target, lease).await?;
            if let Some(expected) = lease.grype_selection_generation {
                let selected: i64 = sqlx::query_scalar(
                    "SELECT selection_generation FROM inventory_heads WHERE target_id = ?",
                )
                .bind(target)
                .fetch_one(&mut *transaction)
                .await?;
                ensure!(
                    selected == expected,
                    "inventory selection changed during Grype evaluation"
                );
            }
        }
        let result = sqlx::query(
            "INSERT INTO advisory_evaluations (scan_id, report)
             SELECT scan.id, ? FROM provider_scans AS scan
             JOIN inventory_heads AS head ON head.target_id = ?
             WHERE scan.id = ? AND scan.snapshot_id = head.snapshot_id AND scan.observation_id = head.observation_id
               AND NOT EXISTS (
                 SELECT 1 FROM provider_scans AS newer WHERE newer.observation_id = scan.observation_id
                   AND newer.provider = scan.provider AND newer.id > scan.id
               )
               AND ? = (SELECT coalesce(max(id), 0) FROM advisory_evaluations WHERE scan_id = scan.id)",
        ).bind(report).bind(target).bind(scan.id).bind(previous).execute(&mut *transaction).await?;
        ensure!(
            result.rows_affected() == 1,
            "inventory, scan or evaluation changed during lookup; run evaluate again"
        );
        let id = i64::try_from(result.last_insert_id())
            .context("evaluation ID exceeds database range")?;
        for chunk in evidence.matches.chunks(500) {
            let mut query = QueryBuilder::<MySql>::new(
                "INSERT INTO advisory_occurrences
                   (target_id, provider, purl, advisory_id, state, first_evaluation_id,
                    last_match_evaluation_id, state_evaluation_id) ",
            );
            query.push_values(chunk, |mut row, entry| {
                row.push_bind(target)
                    .push_bind(scan.provider.as_bytes())
                    .push_bind(entry.purl.as_bytes())
                    .push_bind(entry.advisory_id.as_bytes())
                    .push_bind(entry.state())
                    .push_bind(id)
                    .push_bind(id)
                    .push_bind(id);
            });
            query.push(
                " ON DUPLICATE KEY UPDATE state = VALUES(state),
                     last_match_evaluation_id = VALUES(last_match_evaluation_id),
                     state_evaluation_id = VALUES(state_evaluation_id)",
            );
            query.build().execute(&mut *transaction).await?;
        }
        if let Some(selectors) = evidence.queried_purls {
            for chunk in selectors.chunks(500) {
                let mut query = QueryBuilder::<MySql>::new(
                    "UPDATE advisory_occurrences SET state = 'not_observed', state_evaluation_id = ",
                );
                query
                    .push_bind(id)
                    .push(" WHERE target_id = ")
                    .push_bind(target)
                    .push(" AND provider = ")
                    .push_bind(scan.provider.as_bytes())
                    .push(" AND state = 'observed' AND last_match_evaluation_id <> ")
                    .push_bind(id)
                    .push(" AND purl IN (");
                let mut values = query.separated(", ");
                for entry in chunk {
                    values.push_bind(entry.as_bytes());
                }
                values.push_unseparated(")");
                query.build().execute(&mut *transaction).await?;
            }
        }
        super::remediation::reopen(&mut transaction, target, scan, id, &evidence).await?;
        if let Some(routing) = evidence.routing
            && !routing.priorities.is_empty()
            && !routing.routes.is_empty()
        {
            super::notifications::route_evaluation(&mut transaction, target, id, routing).await?;
        }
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
        // The same target row serializes inventory and evidence writes.
        sqlx::query_scalar::<_, i64>("SELECT id FROM targets WHERE id = ? LOCK IN SHARE MODE")
            .bind(target)
            .fetch_optional(&mut *transaction)
            .await?
            .with_context(|| format!("target {target} does not exist"))?;
        let evaluation = sqlx::query_as(
            "SELECT evaluation.id, evaluation.scan_id,
                    CONCAT(LEFT(DATE_FORMAT(evaluation.evaluated_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS evaluated_at,
                    CASE WHEN ? THEN evaluation.report ELSE NULL END AS report,
                    (head.snapshot_id = scan.snapshot_id AND head.observation_id = scan.observation_id
                     AND NOT EXISTS (
                         SELECT 1 FROM provider_scans AS newer WHERE newer.observation_id = scan.observation_id
                           AND newer.provider = scan.provider AND newer.id > scan.id
                     )) AS current
             FROM advisory_evaluations AS evaluation
             JOIN provider_scans AS scan ON scan.id = evaluation.scan_id
             JOIN inventory_snapshots AS snapshot ON snapshot.id = scan.snapshot_id
             JOIN inventory_heads AS head ON head.target_id = snapshot.target_id
             WHERE snapshot.target_id = ? ORDER BY evaluation.id DESC LIMIT 1",
        ).bind(include_report).bind(target).fetch_optional(&mut *transaction).await?;
        let occurrences = sqlx::query_as(
            "SELECT occurrence.id, CONVERT(occurrence.provider USING utf8mb4) AS provider,
                    CONVERT(occurrence.purl USING utf8mb4) AS purl,
                    CONVERT(occurrence.advisory_id USING utf8mb4) AS advisory_id,
                    CONVERT(occurrence.state USING utf8mb4) AS state,
                    occurrence.first_evaluation_id, occurrence.last_match_evaluation_id,
                    occurrence.state_evaluation_id, active.id AS active_exception_id,
                    active.expires_at AS exception_expires_at,
                    remediation.id AS latest_remediation_id,
                    CASE WHEN remediation.reopened_evaluation_id IS NOT NULL THEN 'reopened'
                         WHEN remediation.id IS NOT NULL THEN 'resolved' END AS remediation_status
             FROM advisory_occurrences AS occurrence
             LEFT JOIN advisory_exceptions AS active ON active.id = (
                 SELECT exception.id FROM advisory_exceptions AS exception
                 WHERE exception.occurrence_id = occurrence.id AND exception.revoked_at IS NULL
                   AND exception.expires_at > UNIX_TIMESTAMP()
                 ORDER BY exception.id DESC LIMIT 1
             )
             LEFT JOIN advisory_remediations AS remediation ON remediation.id = (
                 SELECT max(previous.id) FROM advisory_remediations AS previous
                 WHERE previous.occurrence_id = occurrence.id
             )
             WHERE occurrence.target_id = ? AND occurrence.id > ? ORDER BY occurrence.id LIMIT ?",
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
