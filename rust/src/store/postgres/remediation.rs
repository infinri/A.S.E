use anyhow::{Context, Result};
use sqlx::{PgConnection, Postgres, Transaction};

use super::{PostgresInventory, lock_target};
use crate::store::{
    StoredScan,
    lifecycle::OccurrenceUpdate,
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
            .context("occurrence requires an unresolved OSV match on a deployed inventory")
    }

    pub(crate) async fn record_remediation(
        &self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        key: &str,
        advisory_modified: &str,
        fixed_purls: &[u8],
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
        .fetch_optional(&mut *transaction)
        .await?
        .context("selected scan or affected evidence changed during verification")?;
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
    matches: &[OccurrenceUpdate<'_>],
) -> Result<()> {
    if !can_reopen(scan, matches) {
        return Ok(());
    }
    let active = sqlx::query_as::<_, (i64, String, String)>(ACTIVE_SQL)
        .bind(target)
        .bind(scan.id)
        .fetch_all(&mut **transaction)
        .await?;
    if active.is_empty() {
        return Ok(());
    }
    let regressed = regressed_matches(matches);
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
    use crate::store::{
        InventoryContext, InventoryOrigin, Snapshot, advisory::AdvisoryStore,
        lifecycle::EvaluationEvidence,
    };

    async fn scan(store: &PostgresInventory, snapshot: &Snapshot) -> Result<StoredScan> {
        let target = snapshot.target_id;
        let previous = store.latest_osv_scan_id(snapshot.provenance.id).await?;
        AdvisoryStore::from(store)
            .record_osv_scan(snapshot, previous, b"{}", None)
            .await?;
        store
            .latest_scan(target, Some("OSV"))
            .await?
            .context("fixture scan was not saved")
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS PostgreSQL test database with an integrated outbox"]
    async fn postgres_remediation_fences_stale_scans_and_reopens_on_deployed_matches() -> Result<()>
    {
        let ca = std::env::var_os("ASE_TEST_POSTGRES_CA_FILE").map(std::path::PathBuf::from);
        let store = PostgresInventory::open("ASE_TEST_POSTGRES_URL", ca.as_deref()).await?;
        let target = store
            .add_target("remediation", "fixture:remediation", None)
            .await?
            .id;
        let create = async |bytes: &[u8], context| {
            store
                .import_inventory(target, bytes, 1, InventoryOrigin::Import, context)
                .await
        };
        let affected = create(b"affected", InventoryContext::Deployed).await?;
        let observed = scan(&store, &affected).await?;
        let matches = [OccurrenceUpdate {
            purl: "pkg:npm/example@1.0.0",
            advisory_id: "FIXTURE-1",
            withdrawn: false,
        }];
        let evaluate = async |report: &StoredScan| {
            AdvisoryStore::from(&store)
                .record_evaluation(
                    target,
                    report,
                    0,
                    b"{}",
                    EvaluationEvidence {
                        matches: &matches,
                        queried_purls: None,
                        routing: None,
                    },
                    None,
                )
                .await
        };
        let initial = evaluate(&observed).await?;
        let occurrence: i64 =
            sqlx::query_scalar("SELECT id FROM advisory_occurrences WHERE target_id = $1")
                .bind(target)
                .fetch_one(&store.pool)
                .await?;
        let candidate = store.remediation_candidate(target, occurrence).await?;
        let fixed = create(b"fixed", InventoryContext::Deployed).await?;
        let stale = scan(&store, &fixed).await?;
        let current = scan(&store, &fixed).await?;
        let key = crate::remediation::package_key(&matches[0].purl.parse()?);
        let proof = br#"["pkg:npm/example@1.1.0"]"#;
        let modified = "2026-12-04T00:00:00Z";
        assert!(
            store
                .record_remediation(&candidate, &stale, &key, modified, proof)
                .await
                .is_err()
        );
        let resolved = store
            .record_remediation(&candidate, &current, &key, modified, proof)
            .await?;
        assert!(
            store
                .record_remediation(&candidate, &current, &key, modified, proof)
                .await
                .is_err()
        );

        sqlx::query("INSERT INTO notification_watermarks (occurrence_id, destination, urgent_priority) VALUES ($1, 'fixture', 1)")
            .bind(occurrence)
            .execute(&store.pool)
            .await?;

        for (bytes, context, should_reopen) in [
            (b"declared".as_slice(), InventoryContext::Declared, false),
            (b"affected".as_slice(), InventoryContext::Deployed, true),
        ] {
            let snapshot = create(bytes, context).await?;
            let report = scan(&store, &snapshot).await?;
            let evaluation = evaluate(&report).await?;
            let history = store.remediation_history(target, occurrence, 0).await?;
            let reopened = &history["remediations"][0]["reopened_evaluation_id"];
            let watermark: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM notification_watermarks WHERE occurrence_id = $1)",
            )
            .bind(occurrence)
            .fetch_one(&store.pool)
            .await?;
            assert_eq!(watermark, !should_reopen);
            if should_reopen {
                assert_eq!(history["remediations"][0]["id"], resolved);
                assert_eq!(
                    history["remediations"][0]["reopened_evaluation_id"],
                    evaluation
                );
                assert_eq!(
                    history["remediations"][0]["affected_evaluation_id"],
                    initial
                );
                assert_eq!(
                    history["remediations"][0]["fixed_purls"],
                    serde_json::json!(["pkg:npm/example@1.1.0"])
                );
            } else {
                assert!(reopened.is_null());
            }
        }
        assert!(
            store.remediation_history(target + 1, occurrence, 0).await?["remediations"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        Ok(())
    }
}
