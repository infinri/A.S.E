use anyhow::{Context, Result, ensure};
use sqlx::{MySql, MySqlConnection, QueryBuilder, Transaction};

use crate::config::NotificationRoutes;

use super::{MysqlInventory, lock_target};
use crate::store::{
    StoredScan,
    remediation::{
        MYSQL_ACTIVE_SQL, MYSQL_CANDIDATE_SQL, RemediationCandidate, RemediationProof, can_reopen,
        regressed_matches, remediation_insert_sql,
    },
};

impl MysqlInventory {
    pub(in crate::store) async fn remediation_candidate(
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

    pub(in crate::store) async fn record_remediation(
        &self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        proof: RemediationProof<'_>,
        routes: &NotificationRoutes,
    ) -> Result<i64> {
        let mut transaction = self.pool.begin().await?;
        lock_target(&mut transaction, candidate.target_id).await?;
        let written = sqlx::query(remediation_insert_sql!(mysql))
            .bind(proof.package_key)
            .bind(proof.advisory_modified)
            .bind(proof.fixed_purls)
            .bind(proof.checked_grype)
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
        super::notifications::queue_remediation(&mut transaction, candidate, id, routes).await?;
        transaction.commit().await?;
        Ok(id)
    }
}

crate::store::remediation::reopen_episodes!(
    MySql,
    MYSQL_ACTIVE_SQL,
    as_bytes,
    "CONVERT(occurrence.purl USING utf8mb4), CONVERT(occurrence.advisory_id USING utf8mb4)",
    "?",
    "?"
);

async fn reopen_episode(
    connection: &mut MySqlConnection,
    id: i64,
    evaluation: i64,
    regressions: &[(&str, &str)],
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
    for chunk in regressions.chunks(500) {
        let mut query = QueryBuilder::<MySql>::new(
            "DELETE watermark FROM notification_watermarks AS watermark
             JOIN advisory_occurrences AS observed ON observed.id = watermark.occurrence_id
             JOIN advisory_remediations AS history ON history.id = ",
        );
        query.push_bind(id).push(
            " JOIN advisory_occurrences AS previous ON previous.id = history.occurrence_id
              WHERE observed.target_id = previous.target_id AND observed.provider = previous.provider
                 AND observed.last_match_evaluation_id = ",
        );
        query
            .push_bind(evaluation)
            .push(" AND (observed.advisory_id, observed.purl) IN (");
        let mut args = query.separated(", ");
        for (advisory, purl) in chunk {
            args.push("(")
                .push_bind_unseparated(advisory.as_bytes())
                .push_unseparated(", ")
                .push_bind_unseparated(purl.as_bytes())
                .push_unseparated(")");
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
        exercise_remediation!(&store, "?", MysqlInventory::open(url_env, ca.as_deref()))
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
