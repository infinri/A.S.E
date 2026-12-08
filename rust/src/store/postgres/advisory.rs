use anyhow::{Context, Result, ensure};
use sqlx::{FromRow, Row};

use super::{PostgresInventory, lock_target};
use crate::store::{
    Snapshot, StoredScan,
    lifecycle::{EvaluationEvidence, EvaluationRecord, Occurrence},
    schedule::EvaluationLease,
};

impl PostgresInventory {
    pub async fn latest_scan(
        &self,
        target: i64,
        provider: Option<&str>,
    ) -> Result<Option<StoredScan>> {
        let row = sqlx::query(
            "SELECT scan.id, scan.snapshot_id, scan.provider, scan.report, scan.completed_at,
                    head.snapshot_id = scan.snapshot_id AS current_inventory,
                    head.observation_id = scan.observation_id AS current_provenance,
                    observation.id AS observation_id, observation.origin, observation.context,
                    observation.first_recorded_at
             FROM targets
             LEFT JOIN inventory_heads AS head ON head.target_id = targets.id
             LEFT JOIN LATERAL (
                 SELECT candidate.* FROM provider_scans AS candidate
                 JOIN inventory_snapshots AS snapshot ON snapshot.id = candidate.snapshot_id
                 WHERE snapshot.target_id = targets.id AND ($2::text IS NULL OR candidate.provider = $2)
                 ORDER BY (candidate.observation_id = head.observation_id) DESC NULLS LAST,
                          candidate.id DESC LIMIT 1
             ) AS scan ON true
             LEFT JOIN inventory_observations AS observation ON observation.id = scan.observation_id
             WHERE targets.id = $1",
        )
        .bind(target).bind(provider)
        .fetch_optional(&self.pool).await?
        .with_context(|| format!("target {target} does not exist"))?;
        if row.try_get::<Option<i64>, _>("id")?.is_some() {
            Ok(Some(StoredScan::from_row(&row)?))
        } else {
            Ok(None)
        }
    }

    pub async fn latest_osv_scan_id(&self, observation: i64) -> Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT max(id) FROM provider_scans WHERE observation_id = $1 AND provider = 'OSV'",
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
        // OSV writes compare against the current inventory selection and the
        // last report. Local provider reports can describe older snapshots.
        let id = sqlx::query_scalar(
            "INSERT INTO provider_scans (snapshot_id, observation_id, provider, report)
             SELECT snapshot.id, observation.id, $4, $5
             FROM inventory_snapshots AS snapshot
             JOIN inventory_observations AS observation ON observation.snapshot_id = snapshot.id
             LEFT JOIN inventory_heads AS head ON head.target_id = snapshot.target_id
             WHERE snapshot.target_id = $1 AND snapshot.id = $2 AND observation.id = $3
               AND ($8::bigint IS NULL OR head.selection_generation = $8)
               AND (NOT $6 OR (
                   head.snapshot_id = snapshot.id AND head.observation_id = observation.id
                   AND $7 IS NOT DISTINCT FROM (
                       SELECT max(id) FROM provider_scans
                       WHERE observation_id = observation.id AND provider = $4
                   )
               ))
             RETURNING id",
        )
        .bind(snapshot.target_id)
        .bind(snapshot.id)
        .bind(snapshot.provenance.id)
        .bind(provider)
        .bind(report)
        .bind(expected_previous.is_some())
        .bind(expected_previous.flatten())
        .bind(selection)
        .fetch_optional(&mut *transaction)
        .await?
        .context("inventory selection or provider scan changed during matching")?;
        transaction.commit().await?;
        Ok(id)
    }

    pub async fn evaluation_generation(&self, scan: i64) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT coalesce(max(id), 0) FROM advisory_evaluations WHERE scan_id = $1",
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
                    "SELECT selection_generation FROM inventory_heads WHERE target_id = $1",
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
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO advisory_evaluations (scan_id, report)
             SELECT scan.id, $4 FROM provider_scans AS scan
             JOIN inventory_heads AS head ON head.target_id = $1
             WHERE scan.id = $2 AND scan.snapshot_id = head.snapshot_id AND scan.observation_id = head.observation_id
               AND NOT EXISTS (
                   SELECT 1 FROM provider_scans AS newer WHERE newer.observation_id = scan.observation_id
                     AND newer.provider = scan.provider AND newer.id > scan.id
               )
               AND $3 = (SELECT coalesce(max(id), 0) FROM advisory_evaluations WHERE scan_id = scan.id)
             RETURNING id",
        )
        .bind(target).bind(scan.id).bind(previous).bind(report)
        .fetch_optional(&mut *transaction).await?
        .context("inventory, scan or evaluation changed during lookup; run evaluate again")?;
        let mut names = Vec::with_capacity(evidence.matches.len());
        let mut advisories = Vec::with_capacity(evidence.matches.len());
        let mut states = Vec::with_capacity(evidence.matches.len());
        for matched in evidence.matches {
            names.push(matched.purl);
            advisories.push(matched.advisory_id);
            states.push(matched.state());
        }
        if !names.is_empty() {
            sqlx::query(
                "INSERT INTO advisory_occurrences
                    (target_id, provider, purl, advisory_id, state, first_evaluation_id,
                     last_match_evaluation_id, state_evaluation_id)
                 SELECT $1, $2, matched.purl, matched.advisory, matched.state, $3, $3, $3
                 FROM unnest($4::text[], $5::text[], $6::text[]) AS matched(purl, advisory, state)
                 ON CONFLICT (target_id, provider, purl, advisory_id) DO UPDATE SET
                     state = excluded.state, last_match_evaluation_id = excluded.last_match_evaluation_id,
                     state_evaluation_id = excluded.state_evaluation_id",
            )
            .bind(target).bind(&scan.provider).bind(id).bind(names).bind(advisories).bind(states)
            .execute(&mut *transaction).await?;
        }
        if let Some(selectors) = evidence.queried_purls {
            sqlx::query(
                "UPDATE advisory_occurrences SET state = 'not_observed', state_evaluation_id = $1
                 WHERE target_id = $2 AND provider = $3 AND state = 'observed'
                   AND last_match_evaluation_id <> $1 AND purl = ANY($4)",
            )
            .bind(id)
            .bind(target)
            .bind(&scan.provider)
            .bind(selectors)
            .execute(&mut *transaction)
            .await?;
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
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *transaction)
            .await?;
        sqlx::query_scalar::<_, i64>("SELECT id FROM targets WHERE id = $1")
            .bind(target)
            .fetch_optional(&mut *transaction)
            .await?
            .with_context(|| format!("target {target} does not exist"))?;
        let evaluation = sqlx::query_as(
            "SELECT evaluation.id, evaluation.scan_id, evaluation.evaluated_at,
                    CASE WHEN $2 THEN evaluation.report ELSE NULL END AS report,
                    (head.snapshot_id = scan.snapshot_id AND head.observation_id = scan.observation_id
                     AND NOT EXISTS (
                         SELECT 1 FROM provider_scans AS newer WHERE newer.observation_id = scan.observation_id
                           AND newer.provider = scan.provider AND newer.id > scan.id
                     )) AS current
             FROM advisory_evaluations AS evaluation
             JOIN provider_scans AS scan ON scan.id = evaluation.scan_id
             JOIN inventory_snapshots AS snapshot ON snapshot.id = scan.snapshot_id
             JOIN inventory_heads AS head ON head.target_id = snapshot.target_id
             WHERE snapshot.target_id = $1 ORDER BY evaluation.id DESC LIMIT 1",
        ).bind(target).bind(include_report).fetch_optional(&mut *transaction).await?;
        let occurrences = sqlx::query_as(
            "SELECT occurrence.*, active.id AS active_exception_id, active.expires_at AS exception_expires_at,
                    remediation.id AS latest_remediation_id,
                    CASE WHEN remediation.reopened_evaluation_id IS NOT NULL THEN 'reopened'
                         WHEN remediation.id IS NOT NULL THEN 'resolved' END AS remediation_status
             FROM advisory_occurrences AS occurrence
             LEFT JOIN LATERAL (
                 SELECT id, expires_at FROM advisory_exceptions
                 WHERE occurrence_id = occurrence.id AND revoked_at IS NULL
                   AND expires_at > floor(extract(epoch FROM statement_timestamp()))::bigint
                 ORDER BY id DESC LIMIT 1
             ) AS active ON true
             LEFT JOIN LATERAL (
                 SELECT id, reopened_evaluation_id FROM advisory_remediations
                 WHERE occurrence_id = occurrence.id ORDER BY id DESC LIMIT 1
             ) AS remediation ON true
             WHERE occurrence.target_id = $1 AND occurrence.id > $2 ORDER BY occurrence.id LIMIT $3",
        ).bind(target).bind(after).bind(i64::from(limit) + 1).fetch_all(&mut *transaction).await?;
        transaction.commit().await?;
        Ok((evaluation, occurrences))
    }
}
