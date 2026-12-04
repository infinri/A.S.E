use std::collections::BTreeMap;

use anyhow::{Context, Result};
use packageurl::PackageUrl;
use serde::Serialize;
use sqlx::{Sqlite, SqliteConnection, Transaction};

use super::{Store, StoredScan, lifecycle::OccurrenceUpdate};
use crate::remediation::package_key;

#[derive(sqlx::FromRow)]
pub struct RemediationCandidate {
    id: i64,
    pub purl: String,
    pub advisory_id: String,
    affected_evaluation: i64,
    pub affected_observation: i64,
    pub affected_scan: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Remediation {
    pub id: i64,
    pub occurrence_id: i64,
    affected_evaluation_id: i64,
    fixed_scan_id: i64,
    advisory_modified: String,
    #[serde(skip)]
    fixed_purls: Vec<u8>,
    resolved_at: String,
    reopened_evaluation_id: Option<i64>,
}

impl Store {
    pub async fn remediation_candidate(
        &self,
        target: i64,
        occurrence: i64,
    ) -> Result<RemediationCandidate> {
        sqlx::query_as(
            "SELECT occurrence.id, occurrence.purl, occurrence.advisory_id,
                    evaluation.id AS affected_evaluation, observation.id AS affected_observation,
                    scan.id AS affected_scan
             FROM advisory_occurrences AS occurrence
             JOIN advisory_evaluations AS evaluation ON evaluation.id = occurrence.last_match_evaluation_id
             JOIN provider_scans AS scan ON scan.id = evaluation.scan_id
             JOIN inventory_observations AS observation ON observation.id = scan.observation_id
             WHERE occurrence.target_id = ? AND occurrence.id = ?
               AND occurrence.provider = 'OSV' AND occurrence.state <> 'withdrawn'
               AND observation.context = 'deployed'
               AND NOT EXISTS (SELECT 1 FROM advisory_remediations
                               WHERE occurrence_id = occurrence.id AND reopened_evaluation_id IS NULL)",
        )
        .bind(target)
        .bind(occurrence)
        .fetch_optional(&self.pool)
        .await?
        .context("occurrence requires an unresolved OSV match on a deployed inventory")
    }

    pub async fn record_remediation(
        &self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        key: &str,
        advisory_modified: &str,
        fixed_purls: &[u8],
    ) -> Result<i64> {
        // This statement revalidates the affected evidence and selected fixed
        // scan under the write lock after the upstream evidence lookup.
        sqlx::query_scalar(
            "INSERT INTO advisory_remediations
                (occurrence_id, package_key, affected_evaluation_id, fixed_scan_id, advisory_modified, fixed_purls)
             SELECT occurrence.id, ?, occurrence.last_match_evaluation_id, scan.id, ?, ?
             FROM advisory_occurrences AS occurrence
             JOIN inventory_heads AS head ON head.target_id = occurrence.target_id
             JOIN inventory_snapshots AS snapshot
               ON snapshot.target_id = head.target_id AND snapshot.digest = head.digest
             JOIN provider_scans AS scan
               ON scan.snapshot_id = snapshot.id AND scan.observation_id = head.observation_id
             JOIN inventory_observations AS observation ON observation.id = scan.observation_id
             WHERE occurrence.id = ? AND occurrence.last_match_evaluation_id = ?
               AND occurrence.state <> 'withdrawn' AND occurrence.provider = 'OSV'
               AND scan.id = ? AND scan.provider = 'OSV' AND observation.context = 'deployed'
               AND observation.id > ? AND scan.id > ?
               AND NOT EXISTS (SELECT 1 FROM provider_scans AS newer
                   WHERE newer.observation_id = observation.id AND newer.provider = 'OSV' AND newer.id > scan.id)
               AND NOT EXISTS (SELECT 1 FROM advisory_remediations
                   WHERE occurrence_id = occurrence.id AND reopened_evaluation_id IS NULL)
               AND NOT EXISTS (
                   SELECT 1 FROM advisory_remediations AS prior
                   JOIN advisory_evaluations AS reopened ON reopened.id = prior.reopened_evaluation_id
                   WHERE prior.occurrence_id = occurrence.id AND reopened.scan_id >= scan.id
               )
             RETURNING id",
        )
        .bind(key)
        .bind(advisory_modified)
        .bind(fixed_purls)
        .bind(candidate.id)
        .bind(candidate.affected_evaluation)
        .bind(scan.id)
        .bind(candidate.affected_observation)
        .bind(candidate.affected_scan)
        .fetch_optional(&self.pool)
        .await?
        .context("selected scan or affected evidence changed during verification")
    }

    pub async fn remediation_history(
        &self,
        target: i64,
        occurrence: i64,
        after: i64,
    ) -> Result<serde_json::Value> {
        let mut rows = history(&self.pool, target, occurrence, after).await?;
        let next_after = (rows.len() == 101).then(|| rows[99].id);
        rows.truncate(100);
        let rows = rows
            .into_iter()
            .map(|row| {
                let mut object = serde_json::to_value(&row)?;
                object["fixed_purls"] = serde_json::from_slice(&row.fixed_purls)?;
                Ok(object)
            })
            .collect::<Result<Vec<serde_json::Value>>>()?;
        Ok(
            serde_json::json!({ "target": target, "occurrence": occurrence, "remediations": rows, "next_after": next_after }),
        )
    }
}

async fn history(
    pool: &sqlx::SqlitePool,
    target: i64,
    occurrence: i64,
    after: i64,
) -> Result<Vec<Remediation>> {
    Ok(sqlx::query_as(
        "SELECT history.* FROM advisory_remediations AS history
         JOIN advisory_occurrences AS occurrence ON occurrence.id = history.occurrence_id
         WHERE occurrence.target_id = ? AND occurrence.id = ? AND history.id > ?
         ORDER BY history.id LIMIT 101",
    )
    .bind(target)
    .bind(occurrence)
    .bind(after)
    .fetch_all(pool)
    .await?)
}

pub(super) async fn reopen(
    transaction: &mut Transaction<'_, Sqlite>,
    target: i64,
    scan: &StoredScan,
    evaluation: i64,
    matches: &[OccurrenceUpdate<'_>],
) -> Result<()> {
    if matches.is_empty() || scan.provider != "OSV" || scan.provenance.context != "deployed" {
        return Ok(());
    }
    let active = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT history.id, history.package_key, occurrence.advisory_id
         FROM advisory_occurrences AS occurrence
         JOIN advisory_remediations AS history ON history.occurrence_id = occurrence.id
         WHERE occurrence.target_id = ? AND occurrence.provider = 'OSV'
           AND history.reopened_evaluation_id IS NULL AND history.fixed_scan_id < ?",
    )
    .bind(target)
    .bind(scan.id)
    .fetch_all(&mut **transaction)
    .await?;
    if active.is_empty() {
        return Ok(());
    }
    let mut regressed = BTreeMap::<_, Vec<_>>::new();
    for matched in matches.iter().filter(|matched| !matched.withdrawn) {
        if let Ok(purl) = matched.purl.parse::<PackageUrl>() {
            regressed
                .entry((package_key(&purl), matched.advisory_id))
                .or_default()
                .push(matched.purl);
        }
    }
    for (id, key, advisory) in active {
        if let Some(purls) = regressed.get(&(key, advisory.as_str())) {
            reopen_episode(transaction, id, evaluation, purls).await?;
        }
    }
    Ok(())
}

async fn reopen_episode(
    connection: &mut SqliteConnection,
    id: i64,
    evaluation: i64,
    purls: &[&str],
) -> Result<()> {
    sqlx::query("UPDATE advisory_remediations SET reopened_evaluation_id = ? WHERE id = ?")
        .bind(evaluation)
        .bind(id)
        .execute(&mut *connection)
        .await?;
    // Rearm the original occurrence and any current matches for this
    // regression. Previous deliveries remain in the outbox.
    sqlx::query(
        "DELETE FROM notification_watermarks WHERE occurrence_id IN (
            SELECT occurrence_id FROM advisory_remediations WHERE id = ?
            UNION ALL
            SELECT observed.id FROM advisory_occurrences AS observed
            JOIN advisory_remediations AS history ON history.id = ?
            JOIN advisory_occurrences AS previous ON previous.id = history.occurrence_id
            JOIN json_each(?) AS packages ON packages.value = observed.purl
            WHERE observed.target_id = previous.target_id AND observed.provider = previous.provider
              AND observed.advisory_id = previous.advisory_id AND observed.last_match_evaluation_id = ?
        )",
    )
    .bind(id)
    .bind(id)
    .bind(serde_json::to_string(purls)?)
    .bind(evaluation)
    .execute(connection)
    .await?;
    Ok(())
}

#[cfg(test)]
impl RemediationCandidate {
    pub fn fixture() -> Self {
        Self {
            id: 1,
            purl: "pkg:npm/example@1.0.0".into(),
            advisory_id: "FIXTURE-1".into(),
            affected_evaluation: 1,
            affected_observation: 1,
            affected_scan: 1,
        }
    }
}
