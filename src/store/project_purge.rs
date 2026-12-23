use anyhow::Result;
use sqlx::QueryBuilder;

use super::advisory::AdvisoryStore;

#[derive(Debug)]
pub(crate) struct ProjectPurgeConflict;

impl std::fmt::Display for ProjectPurgeConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("project has in-flight work; stop workers and wait for their leases to expire")
    }
}

impl std::error::Error for ProjectPurgeConflict {}

impl AdvisoryStore<'_> {
    pub(crate) async fn purge_project(&self, target: i64, principal: &str) -> Result<bool> {
        let resources = serde_json::json!({ "target_id": target }).to_string();
        macro_rules! purge {
            ($transaction:expr, $target_lock:literal, $lease_lock:literal) => {{
                let mut tx = $transaction.await?;
                let exists = QueryBuilder::new("SELECT id FROM targets WHERE id = ")
                    .push_bind(target)
                    .push($target_lock)
                    .build()
                    .fetch_optional(&mut *tx)
                    .await?
                    .is_some();
                if !exists {
                    return Ok(false);
                }

                let now = crate::runtime::unix_seconds()?;
                for (sql, filter) in [
                    ("SELECT d.lease_expires_at FROM evaluation_schedules d WHERE d.target_id = ", ""),
                    ("SELECT d.lease_expires_at FROM package_behavior_deliveries d WHERE d.target_id = ",
                     " AND d.state IN ('pending','retry_wait','leased')"),
                    ("SELECT d.lease_expires_at FROM notification_deliveries d
                      JOIN advisory_evaluations e ON e.id = d.evaluation_id
                      JOIN provider_scans p ON p.id = e.scan_id
                      JOIN inventory_snapshots s ON s.id = p.snapshot_id
                      WHERE s.target_id = ",
                     " AND d.state IN ('pending','retry_wait','leased')"),
                ] {
                    let leases = QueryBuilder::new(sql)
                        .push_bind(target)
                        .push(filter)
                        .push($lease_lock)
                        .build_query_scalar::<Option<i64>>()
                        .fetch_all(&mut *tx)
                        .await?;
                    if leases.into_iter().flatten().any(|expires| expires > now) {
                        return Err(ProjectPurgeConflict.into());
                    }
                }

                // Remove the rows that independently reference project scans or observations
                // before cascading the remaining project data from targets.
                for (sql, suffix) in [
                    ("DELETE FROM evaluation_schedules WHERE target_id = ", ""),
                    ("DELETE FROM advisory_remediations WHERE occurrence_id IN
                      (SELECT id FROM advisory_occurrences WHERE target_id = ", ")"),
                    ("DELETE FROM advisory_occurrences WHERE target_id = ", ""),
                    ("DELETE FROM targets WHERE id = ", ""),
                ] {
                    QueryBuilder::new(sql)
                        .push_bind(target)
                        .push(suffix)
                        .build()
                        .execute(&mut *tx)
                        .await?;
                }
                QueryBuilder::new("INSERT INTO project_purges (target_id) VALUES (")
                    .push_bind(target)
                    .push(")")
                    .build()
                    .execute(&mut *tx)
                    .await?;
                QueryBuilder::new(
                    "INSERT INTO api_audit
                       (started_at,finished_at,principal,request_method,route_template,resource_ids,http_status) ",
                )
                .push_values([()], |mut row, _| {
                    row.push_bind(now)
                        .push_bind(now)
                        .push_bind(principal)
                        .push_bind("DELETE")
                        .push_bind("/projects/purge")
                        .push_bind(&resources)
                        .push_bind(204_i64);
                })
                .build()
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
            }};
        }
        match self {
            Self::Sqlite(db) => purge!(db.pool.begin_with("BEGIN IMMEDIATE"), "", ""),
            Self::Postgres(db) => purge!(db.pool.begin(), " FOR UPDATE", " FOR UPDATE OF d"),
            Self::Mysql(db) => purge!(db.pool.begin(), " FOR UPDATE", " FOR UPDATE"),
        }
        Ok(true)
    }
}
