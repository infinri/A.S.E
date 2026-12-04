use anyhow::{Result, ensure};

use super::{
    Snapshot, Store, StoredScan,
    lifecycle::{EvaluationEvidence, EvaluationRecord, Occurrence},
    postgres::PostgresInventory,
    schedule::EvaluationLease,
};

#[derive(Clone, Copy)]
pub enum AdvisoryStore<'a> {
    Sqlite(&'a Store),
    Postgres(&'a PostgresInventory),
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

impl AdvisoryStore<'_> {
    pub async fn current_snapshot(self, target: i64) -> Result<Option<Snapshot>> {
        match self {
            Self::Sqlite(store) => store.current_snapshot(target).await,
            Self::Postgres(store) => store.current_snapshot(target).await,
        }
    }

    pub async fn inventory_for_snapshot(self, snapshot: i64) -> Result<Vec<u8>> {
        match self {
            Self::Sqlite(store) => store.inventory_for_snapshot(snapshot).await,
            Self::Postgres(store) => store.inventory_for_snapshot(snapshot).await,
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
        }
    }

    pub async fn latest_osv_scan_id(self, observation: i64) -> Result<Option<i64>> {
        match self {
            Self::Sqlite(store) => store.latest_osv_scan_id(observation).await,
            Self::Postgres(store) => store.latest_osv_scan_id(observation).await,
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
                    .record_provider_scan(snapshot, provider, report, None)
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
                ensure!(
                    lease.is_none(),
                    "PostgreSQL scheduled scans are unavailable"
                );
                store
                    .record_provider_scan(snapshot, "OSV", report, Some(previous))
                    .await
            }
        }
    }

    pub async fn evaluation_generation(self, scan: i64) -> Result<i64> {
        match self {
            Self::Sqlite(store) => store.evaluation_generation(scan).await,
            Self::Postgres(store) => store.evaluation_generation(scan).await,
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
                ensure!(
                    lease.is_none() && evidence.routing.is_none(),
                    "PostgreSQL scheduled evaluations are unavailable"
                );
                store
                    .record_evaluation(target, scan, previous, report, evidence)
                    .await
            }
        }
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
}
