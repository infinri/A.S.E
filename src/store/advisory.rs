use anyhow::Result;

use super::{
    Snapshot, Store, StoredScan,
    lifecycle::{EvaluationEvidence, EvaluationRecord, Occurrence},
    mysql::MysqlInventory,
    postgres::PostgresInventory,
    schedule::EvaluationLease,
};

#[derive(sqlx::FromRow)]
pub(crate) struct RoutedOccurrence {
    #[sqlx(flatten)]
    pub occurrence: Occurrence,
    pub urgent_priority: i64,
}

#[derive(Clone, Copy)]
pub enum AdvisoryStore<'a> {
    Sqlite(&'a Store),
    Postgres(&'a PostgresInventory),
    Mysql(&'a MysqlInventory),
}

impl<'a> From<&'a Store> for AdvisoryStore<'a> {
    fn from(store: &'a Store) -> Self {
        Self::Sqlite(store)
    }
}

impl<'a> From<&'a PostgresInventory> for AdvisoryStore<'a> {
    fn from(store: &'a PostgresInventory) -> Self {
        Self::Postgres(store)
    }
}

impl<'a> From<&'a MysqlInventory> for AdvisoryStore<'a> {
    fn from(store: &'a MysqlInventory) -> Self {
        Self::Mysql(store)
    }
}

impl AdvisoryStore<'_> {
    pub(crate) async fn notification_scan(
        self,
        target: i64,
        evaluation: i64,
    ) -> Result<Option<(String, Vec<u8>, i64, Vec<u8>)>> {
        macro_rules! query {
            ($store:expr, $provider:literal, $where:literal) => {
                sqlx::query_as(concat!(
                    "SELECT ",
                    $provider,
                    ", s.report, s.snapshot_id, e.report
                     FROM advisory_evaluations e
                     JOIN provider_scans s ON s.id = e.scan_id
                     JOIN inventory_snapshots i ON i.id = s.snapshot_id ",
                    $where
                ))
                .bind(target)
                .bind(evaluation)
                .fetch_optional(&$store.pool)
                .await?
            };
        }
        Ok(match self {
            Self::Sqlite(store) => {
                query!(store, "s.provider", "WHERE i.target_id = ? AND e.id = ?")
            }
            Self::Postgres(store) => {
                query!(store, "s.provider", "WHERE i.target_id = $1 AND e.id = $2")
            }
            Self::Mysql(store) => query!(
                store,
                "CONVERT(s.provider USING utf8mb4)",
                "WHERE i.target_id = ? AND e.id = ?"
            ),
        })
    }

    pub async fn risk_history(self, target: i64, after: i64) -> Result<serde_json::Value> {
        use futures_util::TryStreamExt;
        use serde_json::{Value, json};
        use sqlx::QueryBuilder;

        anyhow::ensure!(
            target > 0 && after >= 0,
            "invalid target or evaluation cursor"
        );
        let mut rows = Vec::new();
        let mut next_after = None;
        macro_rules! history {
            ($db:expr) => {{
                let mut query = QueryBuilder::new(
                    "SELECT e.id,e.report FROM advisory_evaluations e
                     JOIN provider_scans s ON s.id=e.scan_id
                     JOIN inventory_snapshots i ON i.id=s.snapshot_id
                     WHERE s.provider='OSV' AND i.target_id=");
                query.push_bind(target).push(" AND e.id>").push_bind(after).push(" ORDER BY e.id LIMIT 11");
                let mut results = query.build_query_as::<(i64,Vec<u8>)>().fetch(&$db.pool);
                while let Some((id,bytes)) = results.try_next().await? {
                    if rows.len() == 10 { next_after = rows.last().map(|row: &Value| row["evaluation"].clone()); break; }
                    let report: Value = serde_json::from_slice(&bytes)?;
                    let bindings = report["advisories"].as_array().into_iter().flatten()
                        .filter(|entry| entry.get("business_policy").is_some() || entry.get("package_policies").is_some())
                        .map(|entry| json!({"advisory":entry["advisory"]["id"],"assessment":entry["assessment"],
                            "business_policy":entry["business_policy"],"package_policies":entry["package_policies"]}))
                        .collect::<Vec<_>>();
                    rows.push(json!({"evaluation":id,"scan":report["scan_id"],"observation":report["observation_id"],
                        "observed_at_unix_seconds":report["observed_at_unix_seconds"],"reviews":bindings}));
                }
            }};
        }
        match self {
            Self::Sqlite(db) => history!(db),
            Self::Postgres(db) => history!(db),
            Self::Mysql(db) => history!(db),
        }
        Ok(json!({"target":target,"evaluations":rows,"next_after":next_after}))
    }

    pub async fn current_snapshot(self, target: i64) -> Result<Option<Snapshot>> {
        match self {
            Self::Sqlite(store) => store.current_snapshot(target).await,
            Self::Postgres(store) => store.current_snapshot(target).await,
            Self::Mysql(store) => store.current_snapshot(target).await,
        }
    }

    pub async fn inventory_for_snapshot(self, snapshot: i64) -> Result<Vec<u8>> {
        match self {
            Self::Sqlite(store) => store.inventory_for_snapshot(snapshot).await,
            Self::Postgres(store) => store.inventory_for_snapshot(snapshot).await,
            Self::Mysql(store) => store.inventory_for_snapshot(snapshot).await,
        }
    }

    pub async fn latest_scan(
        self,
        target: i64,
        provider: Option<&str>,
    ) -> Result<Option<StoredScan>> {
        match self {
            Self::Sqlite(store) => store.latest_scan(target, provider).await,
            Self::Postgres(store) => store.latest_scan(target, provider).await,
            Self::Mysql(store) => store.latest_scan(target, provider).await,
        }
    }

    pub async fn latest_osv_scan_id(self, observation: i64) -> Result<Option<i64>> {
        match self {
            Self::Sqlite(store) => store.latest_osv_scan_id(observation).await,
            Self::Postgres(store) => store.latest_osv_scan_id(observation).await,
            Self::Mysql(store) => store.latest_osv_scan_id(observation).await,
        }
    }

    pub async fn record_scan(
        self,
        snapshot: &Snapshot,
        provider: &str,
        report: &[u8],
    ) -> Result<i64> {
        match self {
            Self::Sqlite(store) => store.record_scan(snapshot, provider, report).await,
            Self::Postgres(store) => {
                store
                    .record_current_scan(snapshot, provider, report, None, None, None)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .record_current_scan(snapshot, provider, report, None, None, None)
                    .await
            }
        }
    }

    pub async fn record_osv_scan(
        self,
        snapshot: &Snapshot,
        previous: Option<i64>,
        report: &[u8],
        lease: Option<&EvaluationLease>,
    ) -> Result<i64> {
        match self {
            Self::Sqlite(store) => {
                store
                    .record_osv_scan(snapshot, previous, report, lease)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .record_current_scan(snapshot, "OSV", report, Some(previous), lease, None)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .record_current_scan(snapshot, "OSV", report, Some(previous), lease, None)
                    .await
            }
        }
    }

    pub async fn latest_evaluation_report(self, scan: i64) -> Result<Option<(i64, Vec<u8>)>> {
        match self {
            Self::Sqlite(store) => Ok(sqlx::query_as(
                "SELECT id, report FROM advisory_evaluations WHERE scan_id = ? ORDER BY id DESC LIMIT 1",
            )
            .bind(scan)
            .fetch_optional(&store.pool)
            .await?),
            Self::Postgres(store) => store.latest_evaluation_report(scan).await,
            Self::Mysql(store) => store.latest_evaluation_report(scan).await,
        }
    }

    pub async fn evaluation_generation(self, scan: i64) -> Result<i64> {
        match self {
            Self::Sqlite(store) => store.evaluation_generation(scan).await,
            Self::Postgres(store) => store.evaluation_generation(scan).await,
            Self::Mysql(store) => store.evaluation_generation(scan).await,
        }
    }

    pub async fn record_evaluation(
        self,
        target: i64,
        scan: &StoredScan,
        previous: i64,
        report: &[u8],
        evidence: EvaluationEvidence<'_>,
        lease: Option<&EvaluationLease>,
    ) -> Result<i64> {
        match self {
            Self::Sqlite(store) => {
                store
                    .record_evaluation(target, scan, previous, report, evidence, lease)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .record_evaluation(target, scan, previous, report, evidence, lease)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .record_evaluation(target, scan, previous, report, evidence, lease)
                    .await
            }
        }
    }

    pub(crate) async fn routed_occurrences(
        self,
        target: i64,
        destination: &str,
        after: i64,
        limit: u16,
    ) -> Result<Vec<RoutedOccurrence>> {
        macro_rules! routed {
            ($db:expr, $projection:literal, $filter:literal) => {
                sqlx::query_as(concat!(
                    "SELECT w.urgent_priority, ",
                    include_str!($projection),
                    " JOIN notification_watermarks w ON w.occurrence_id = occurrence.id ",
                    $filter
                ))
                .bind(target)
                .bind(destination)
                .bind(after)
                .bind(i64::from(limit))
                .fetch_all(&$db.pool)
                .await?
            };
        }
        Ok(match self {
            Self::Sqlite(db) => routed!(
                db,
                "sqlite_occurrences.sql",
                "WHERE occurrence.target_id = ? AND w.destination = ? AND occurrence.id > ? ORDER BY occurrence.id LIMIT ?"
            ),
            Self::Postgres(db) => routed!(
                db,
                "postgres_occurrences.sql",
                "WHERE occurrence.target_id = $1 AND w.destination = $2 AND occurrence.id > $3 ORDER BY occurrence.id LIMIT $4"
            ),
            Self::Mysql(db) => routed!(
                db,
                "mysql_occurrences.sql",
                "WHERE occurrence.target_id = ? AND w.destination = ? AND occurrence.id > ? ORDER BY occurrence.id LIMIT ?"
            ),
        })
    }

    pub async fn lifecycle(
        self,
        target: i64,
        after: i64,
        limit: u16,
        include_report: bool,
    ) -> Result<(Option<EvaluationRecord>, Vec<Occurrence>)> {
        match self {
            Self::Sqlite(store) => store.lifecycle(target, after, limit, include_report).await,
            Self::Postgres(store) => store.lifecycle(target, after, limit, include_report).await,
            Self::Mysql(store) => store.lifecycle(target, after, limit, include_report).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin, lifecycle::OccurrenceUpdate};

    async fn exercise(store: AdvisoryStore<'_>, snapshot: &Snapshot) -> Result<()> {
        let target = snapshot.target_id;
        let history = store.latest_osv_scan_id(snapshot.provenance.id).await?;
        let (left, right) = tokio::join!(
            store.record_osv_scan(snapshot, history, b"{}", None),
            store.record_osv_scan(snapshot, history, b"{}", None),
        );
        assert_ne!(left.is_ok(), right.is_ok(), "{left:?} {right:?}");
        let first_scan = left.or(right)?;
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        assert_eq!(scan.id, first_scan);
        assert!(scan.current_inventory && scan.current_provenance);
        let purl = "pkg:npm/example@1.0.0";
        let matches = [OccurrenceUpdate {
            purl,
            advisory_id: "FIXTURE-1",
            withdrawn: false,
        }];
        let evidence = || EvaluationEvidence {
            grype_rollbacks: &[],
            matches: &matches,
            queried_purls: None,
            routing: None,
        };
        let (left, right) = tokio::join!(
            store.record_evaluation(target, &scan, 0, b"{}", evidence(), None),
            store.record_evaluation(target, &scan, 0, b"{}", evidence(), None),
        );
        assert_ne!(left.is_ok(), right.is_ok(), "{left:?} {right:?}");
        let first_eval = left.or(right)?;
        let view = crate::evaluation::lifecycle(store, target, 0, 1, true).await?;
        assert_eq!(view["evaluation"]["id"], first_eval);
        assert_eq!(view["occurrences"][0]["state"], "observed");
        assert_eq!(view["occurrences"][0]["first_evaluation_id"], first_eval);
        let occurrence = view["occurrences"][0]["id"].as_i64().unwrap();
        let (left, right) = tokio::join!(
            store.grant_exception(target, occurrence, 3_600, "tester", "fixture hold"),
            store.grant_exception(target, occurrence, 3_600, "tester", "duplicate hold"),
        );
        assert_ne!(left.is_ok(), right.is_ok(), "{left:?} {right:?}");
        let exception = left.or(right)?;
        let view = crate::evaluation::lifecycle(store, target, 0, 1, false).await?;
        assert_eq!(view["occurrences"][0]["active_exception_id"], exception);
        assert!(
            store
                .revoke_exception(0, exception, "tester", "wrong target")
                .await
                .is_err()
        );
        store
            .revoke_exception(target, exception, "tester", "fixture resumed")
            .await?;
        let history = crate::store::exceptions::execute(
            store,
            crate::store::exceptions::ExceptionCommand::List {
                target,
                occurrence,
                after: 0,
                limit: 1,
            },
        )
        .await?;
        assert_eq!(history["exceptions"][0]["status"], "revoked");
        let view = crate::evaluation::lifecycle(store, target, 0, 1, false).await?;
        assert!(view["occurrences"][0].get("active_exception_id").is_none());

        let new_scan = store
            .record_osv_scan(snapshot, Some(first_scan), b"{}", None)
            .await?;
        assert!(
            store
                .record_evaluation(target, &scan, first_eval, b"{}", evidence(), None)
                .await
                .is_err()
        );
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        assert_eq!(scan.id, new_scan);
        let queried = [purl.to_owned()];
        let absent = EvaluationEvidence {
            grype_rollbacks: &[],
            matches: &[],
            queried_purls: Some(&queried),
            routing: None,
        };
        let confirmation = store
            .record_evaluation(target, &scan, 0, b"{}", absent, None)
            .await?;
        let view = crate::evaluation::lifecycle(store, target, 0, 1, false).await?;
        assert_eq!(view["evaluation"]["id"], confirmation);
        assert_eq!(view["evaluation"]["current"], true);
        assert_eq!(view["evaluation"]["report"], serde_json::Value::Null);
        assert_eq!(view["occurrences"][0]["state"], "not_observed");
        assert_eq!(view["occurrences"][0]["first_evaluation_id"], first_eval);
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_advisory_persistence_contract() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let database = Store::open(&directory.path().join("inventory.db")).await?;
        let target = database.add_target("fixture", "test", None).await?;
        let snapshot = database
            .import_inventory(
                target.id,
                b"fixture",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        exercise((&database).into(), &snapshot).await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS PostgreSQL test database"]
    async fn postgres_advisory_persistence_contract() -> Result<()> {
        let ca = std::env::var_os("ASE_TEST_POSTGRES_CA_FILE").map(std::path::PathBuf::from);
        let database = PostgresInventory::open("ASE_TEST_POSTGRES_URL", ca.as_deref()).await?;
        let target = database.add_target("fixture", "test", None).await?;
        let snapshot = database
            .import_inventory(
                target.id,
                b"fixture",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        exercise((&database).into(), &snapshot).await
    }
    #[tokio::test]
    #[ignore = "requires a dedicated TLS MySQL test database"]
    async fn mysql_advisory_persistence_contract() -> Result<()> {
        mysql_contract("ASE_TEST_MYSQL_URL", "ASE_TEST_MYSQL_CA_FILE").await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MariaDB test database"]
    async fn mariadb_advisory_persistence_contract() -> Result<()> {
        mysql_contract("ASE_TEST_MARIADB_URL", "ASE_TEST_MARIADB_CA_FILE").await
    }

    async fn mysql_contract(url_env: &str, ca_env: &str) -> Result<()> {
        let ca = std::env::var_os(ca_env).map(std::path::PathBuf::from);
        let database = MysqlInventory::open(url_env, ca.as_deref()).await?;
        let target = database.add_target("fixture", "test", None).await?;
        let snapshot = database
            .import_inventory(
                target.id,
                b"fixture",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        exercise((&database).into(), &snapshot).await
    }
}
