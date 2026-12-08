use anyhow::{Context, Result, ensure};
use sqlx::{MySql, MySqlConnection, QueryBuilder, Transaction};

use super::{MysqlInventory, lock_target};
use crate::store::{
    StoredScan,
    remediation::{
        MYSQL_ACTIVE_SQL, MYSQL_CANDIDATE_SQL, MYSQL_HISTORY_SQL, RemediationCandidate, can_reopen,
        regressed_matches, remediation_insert_sql, render_history,
    },
};

impl MysqlInventory {
    pub(crate) async fn remediation_candidate(
        &self,
        target: i64,
        occurrence: i64,
    ) -> Result<RemediationCandidate> {
        sqlx::query_as(MYSQL_CANDIDATE_SQL)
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
        let written = sqlx::query(remediation_insert_sql!(mysql))
            .bind(key)
            .bind(advisory_modified)
            .bind(fixed_purls)
            .bind(checked_grype)
            .bind(candidate.target_id)
            .bind(candidate.id)
            .bind(candidate.affected_evaluation)
            .bind(scan.id)
            .bind(candidate.affected_observation)
            .bind(candidate.affected_scan)
            .execute(&mut *transaction)
            .await?;
        ensure!(
            written.rows_affected() == 1,
            "selected scans or affected evidence changed during verification"
        );
        let id = i64::try_from(written.last_insert_id())
            .context("remediation ID exceeds database range")?;
        transaction.commit().await?;
        Ok(id)
    }

    pub(crate) async fn remediation_history(
        &self,
        target: i64,
        occurrence: i64,
        after: i64,
    ) -> Result<serde_json::Value> {
        let rows = sqlx::query_as(MYSQL_HISTORY_SQL)
            .bind(target)
            .bind(occurrence)
            .bind(after)
            .fetch_all(&self.pool)
            .await?;
        render_history(target, occurrence, rows)
    }
}

pub(in crate::store::mysql) async fn reopen(
    transaction: &mut Transaction<'_, MySql>,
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
        "CONVERT(occurrence.purl USING utf8mb4), CONVERT(occurrence.advisory_id USING utf8mb4)",
        "?",
        "?",
        "?"
    );
    let matches = evidence.matches;
    if !can_reopen(scan, matches) {
        return Ok(());
    }
    let active = sqlx::query_as::<_, (i64, String, String)>(MYSQL_ACTIVE_SQL)
        .bind(target)
        .bind(scan.id)
        .bind(scan.provider.as_bytes())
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
    connection: &mut MySqlConnection,
    id: i64,
    evaluation: i64,
    purls: &[&str],
) -> Result<()> {
    sqlx::query("UPDATE advisory_remediations SET reopened_evaluation_id = ? WHERE id = ?")
        .bind(evaluation)
        .bind(id)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "DELETE watermark FROM notification_watermarks AS watermark
         JOIN advisory_remediations AS history ON history.occurrence_id = watermark.occurrence_id
         WHERE history.id = ?",
    )
    .bind(id)
    .execute(&mut *connection)
    .await?;
    for chunk in purls.chunks(500) {
        let mut query = QueryBuilder::<MySql>::new(
            "DELETE watermark FROM notification_watermarks AS watermark
             JOIN advisory_occurrences AS observed ON observed.id = watermark.occurrence_id
             JOIN advisory_remediations AS history ON history.id = ",
        );
        query.push_bind(id).push(
            " JOIN advisory_occurrences AS previous ON previous.id = history.occurrence_id
              WHERE observed.target_id = previous.target_id AND observed.provider = previous.provider
                 AND observed.advisory_id = previous.advisory_id AND observed.last_match_evaluation_id = ",
        );
        query.push_bind(evaluation).push(" AND observed.purl IN (");
        let mut args = query.separated(", ");
        for purl in chunk {
            args.push_bind(purl.as_bytes());
        }
        args.push_unseparated(")");
        query.build().execute(&mut *connection).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::remediation::exercise_remediation;

    async fn test_remediation(url_env: &str, ca_env: &str) -> Result<()> {
        let ca = std::env::var_os(ca_env).map(std::path::PathBuf::from);
        let store = MysqlInventory::open(url_env, ca.as_deref()).await?;
        exercise_remediation!(&store, "?")
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MySQL test database"]
    async fn mysql_remediation_fences_stale_scans_and_reopens_on_deployed_matches() -> Result<()> {
        test_remediation("ASE_TEST_MYSQL_URL", "ASE_TEST_MYSQL_CA_FILE").await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MariaDB test database"]
    async fn mariadb_remediation_fences_stale_scans_and_reopens_on_deployed_matches() -> Result<()>
    {
        test_remediation("ASE_TEST_MARIADB_URL", "ASE_TEST_MARIADB_CA_FILE").await
    }
}
