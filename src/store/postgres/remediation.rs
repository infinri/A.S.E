use anyhow::{Context, Result};
use sqlx::{PgConnection, Postgres, Transaction};

use crate::config::NotificationRoutes;

use super::{PostgresInventory, lock_target};
use crate::store::{
    StoredScan,
    remediation::{
        ACTIVE_SQL, CANDIDATE_SQL, RemediationCandidate, RemediationProof, can_reopen,
        regressed_matches, remediation_insert_sql,
    },
};

impl PostgresInventory {
    pub(in crate::store) async fn remediation_candidate(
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

    pub(in crate::store) async fn record_remediation(
        &self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        proof: RemediationProof<'_>,
        routes: &NotificationRoutes,
    ) -> Result<i64> {
        let mut transaction = self.pool.begin().await?;
        lock_target(&mut transaction, candidate.target_id).await?;
        let id = sqlx::query_scalar(remediation_insert_sql!(
            "snapshot.target_id = head.target_id AND snapshot.id = head.snapshot_id"
        ))
        .bind(proof.package_key)
        .bind(proof.advisory_modified)
        .bind(proof.fixed_purls)
        .bind(candidate.id)
        .bind(candidate.affected_evaluation)
        .bind(scan.id)
        .bind(candidate.affected_observation)
        .bind(candidate.affected_scan)
        .bind(candidate.target_id)
        .bind(proof.checked_grype)
        .fetch_optional(&mut *transaction)
        .await?
        .context("selected scans or affected evidence changed during verification")?;
        super::notifications::queue_remediation(&mut transaction, candidate, id, routes).await?;
        transaction.commit().await?;
        Ok(id)
    }
}

crate::store::remediation::reopen_episodes!(
    Postgres,
    ACTIVE_SQL,
    as_str,
    "occurrence.purl, occurrence.advisory_id",
    "$2",
    "$1"
);

async fn reopen_episode(
    connection: &mut PgConnection,
    id: i64,
    evaluation: i64,
    regressions: &[(&str, &str)],
) -> Result<()> {
    sqlx::query("UPDATE advisory_remediations SET reopened_evaluation_id = $1 WHERE id = $2")
        .bind(evaluation)
        .bind(id)
        .execute(&mut *connection)
        .await?;
    let (advisories, purls): (Vec<_>, Vec<_>) = regressions.iter().copied().unzip();
    sqlx::query(
        "DELETE FROM notification_watermarks WHERE occurrence_id IN (
            SELECT occurrence_id FROM advisory_remediations WHERE id = $1
            UNION ALL
            SELECT observed.id FROM advisory_occurrences AS observed
            JOIN advisory_remediations AS history ON history.id = $1
            JOIN advisory_occurrences AS previous ON previous.id = history.occurrence_id
            JOIN unnest($2::text[], $3::text[]) AS packages(advisory, purl)
              ON observed.advisory_id = packages.advisory AND observed.purl = packages.purl
            WHERE observed.target_id = previous.target_id AND observed.provider = previous.provider
              AND observed.last_match_evaluation_id = $4
        )",
    )
    .bind(id)
    .bind(advisories)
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
        exercise_remediation!(
            &store,
            "$1",
            PostgresInventory::open("ASE_TEST_POSTGRES_URL", ca.as_deref())
        )
    }
}
