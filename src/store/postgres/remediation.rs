use anyhow::{Context, Result};
use sqlx::{PgConnection, Postgres, Transaction};

use super::{PostgresInventory, lock_target};
use crate::store::{
    StoredScan,
    remediation::{
        ACTIVE_SQL, CANDIDATE_SQL, HISTORY_SQL, RemediationCandidate, can_reopen,
        regressed_matches, remediation_insert_sql, render_history,
    },
};

impl PostgresInventory {
    pub(crate) async fn remediation_candidate(
        &self,
        target: i64,
        occurrence: i64,
    ) -> Result<RemediationCandidate> {
        sqlx::query_as(CANDIDATE_SQL)
            .bind(target)
            .bind(occurrence)
            .fetch_optional(&self.pool)
            .await?
            .context("occurrence requires an unresolved provider match on a deployed inventory")
    }

    pub(crate) async fn record_remediation(
        &self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        key: &str,
        advisory_modified: &str,
        fixed_purls: &[u8],
        checked_grype: Option<i64>,
    ) -> Result<i64> {
        let mut transaction = self.pool.begin().await?;
        lock_target(&mut transaction, candidate.target_id).await?;
        let id = sqlx::query_scalar(remediation_insert_sql!(
            "snapshot.target_id = head.target_id AND snapshot.id = head.snapshot_id"
        ))
        .bind(key)
        .bind(advisory_modified)
        .bind(fixed_purls)
        .bind(candidate.id)
        .bind(candidate.affected_evaluation)
        .bind(scan.id)
        .bind(candidate.affected_observation)
        .bind(candidate.affected_scan)
        .bind(candidate.target_id)
        .bind(checked_grype)
        .fetch_optional(&mut *transaction)
        .await?
        .context("selected scans or affected evidence changed during verification")?;
        transaction.commit().await?;
        Ok(id)
    }

    pub(crate) async fn remediation_history(
        &self,
        target: i64,
        occurrence: i64,
        after: i64,
    ) -> Result<serde_json::Value> {
        let rows = sqlx::query_as(HISTORY_SQL)
            .bind(target)
            .bind(occurrence)
            .bind(after)
            .fetch_all(&self.pool)
            .await?;
        render_history(target, occurrence, rows)
    }
}

pub(in crate::store::postgres) async fn reopen(
    transaction: &mut Transaction<'_, Postgres>,
    target: i64,
    scan: &StoredScan,
    evaluation: i64,
    evidence: &crate::store::lifecycle::EvaluationEvidence<'_>,
) -> Result<()> {
    crate::store::remediation::reopen_guarded!(
        transaction,
        target,
        scan,
        evaluation,
        evidence.grype_rollbacks,
        "history.package_key, occurrence.advisory_id",
        "$2",
        "$1",
        "$1"
    );
    let matches = evidence.matches;
    if !can_reopen(scan, matches) {
        return Ok(());
    }
    let active = sqlx::query_as::<_, (i64, String, String)>(ACTIVE_SQL)
        .bind(target)
        .bind(scan.id)
        .bind(&scan.provider)
        .fetch_all(&mut **transaction)
        .await?;
    if active.is_empty() {
        return Ok(());
    }
    let regressed = regressed_matches(&scan.provider, matches);
    for (id, key, advisory) in active {
        if let Some(purls) = regressed.get(&(key, advisory.as_str())) {
            reopen_episode(transaction, id, evaluation, purls).await?;
        }
    }
    Ok(())
}

async fn reopen_episode(
    connection: &mut PgConnection,
    id: i64,
    evaluation: i64,
    purls: &[&str],
) -> Result<()> {
    sqlx::query("UPDATE advisory_remediations SET reopened_evaluation_id = $1 WHERE id = $2")
        .bind(evaluation)
        .bind(id)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "DELETE FROM notification_watermarks WHERE occurrence_id IN (
            SELECT occurrence_id FROM advisory_remediations WHERE id = $1
            UNION ALL
            SELECT observed.id FROM advisory_occurrences AS observed
            JOIN advisory_remediations AS history ON history.id = $1
            JOIN advisory_occurrences AS previous ON previous.id = history.occurrence_id
            WHERE observed.purl = ANY($2::text[])
              AND observed.target_id = previous.target_id AND observed.provider = previous.provider
              AND observed.advisory_id = previous.advisory_id AND observed.last_match_evaluation_id = $3
        )",
    )
    .bind(id)
    .bind(purls)
    .bind(evaluation)
    .execute(connection)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::remediation::exercise_remediation;

    #[tokio::test]
    #[ignore = "requires a dedicated TLS PostgreSQL test database with an integrated outbox"]
    async fn postgres_remediation_fences_stale_scans_and_reopens_on_deployed_matches() -> Result<()>
    {
        let ca = std::env::var_os("ASE_TEST_POSTGRES_CA_FILE").map(std::path::PathBuf::from);
        let store = PostgresInventory::open("ASE_TEST_POSTGRES_URL", ca.as_deref()).await?;
        exercise_remediation!(&store, "$1")
    }
}
