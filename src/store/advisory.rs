use anyhow::{Context, Result};
use sqlx::{ColumnIndex, Decode, FromRow, Row, Type};

use super::{
    Snapshot, Store, StoredScan,
    lifecycle::{EvaluationEvidence, EvaluationRecord, Occurrence},
    mysql::MysqlInventory,
    postgres::PostgresInventory,
    schedule::EvaluationLease,
};

pub(super) fn decode_latest_scan<R>(row: Option<R>, target: i64) -> Result<Option<StoredScan>>
where
    R: Row,
    &'static str: ColumnIndex<R>,
    Option<i64>: for<'r> Decode<'r, R::Database> + Type<R::Database>,
    StoredScan: for<'r> FromRow<'r, R>,
{
    let row = row.with_context(|| format!("target {target} does not exist"))?;
    if row.try_get::<Option<i64>, _>("id")?.is_none() {
        return Ok(None);
    }
    Ok(Some(StoredScan::from_row(&row)?))
}

macro_rules! advisory_reads {
    ($bind:literal) => {
        pub(in crate::store) async fn latest_osv_scan_id(
            &self,
            observation: i64,
        ) -> Result<Option<i64>> {
            Ok(sqlx::query_scalar(concat!(
                "SELECT max(id) FROM provider_scans WHERE observation_id = ",
                $bind,
                " AND provider = 'OSV'"
            ))
            .bind(observation)
            .fetch_one(&self.pool)
            .await?)
        }

        pub(in crate::store) async fn evaluation_generation(&self, scan: i64) -> Result<i64> {
            Ok(sqlx::query_scalar(concat!(
                "SELECT coalesce(max(id), 0) FROM advisory_evaluations WHERE scan_id = ",
                $bind
            ))
            .bind(scan)
            .fetch_one(&self.pool)
            .await?)
        }

        pub(in crate::store) async fn latest_evaluation_report(
            &self,
            scan: i64,
        ) -> Result<Option<(i64, Vec<u8>)>> {
            Ok(sqlx::query_as(concat!(
                "SELECT id, report FROM advisory_evaluations WHERE scan_id = ",
                $bind,
                " ORDER BY id DESC LIMIT 1"
            ))
            .bind(scan)
            .fetch_optional(&self.pool)
            .await?)
        }
    };
}
pub(super) use advisory_reads;

impl Store {
    advisory_reads!("?");
}

#[derive(sqlx::FromRow)]
pub(crate) struct RoutedOccurrence {
    #[sqlx(flatten)]
    pub occurrence: Occurrence,
    pub urgent_priority: i64,
}

#[derive(sqlx::FromRow)]
pub(crate) struct GrypeEvidence {
    pub scan_id: i64,
    pub snapshot_id: i64,
    pub observation_id: i64,
    pub context: String,
    pub project: String,
    pub source: String,
    pub report: Vec<u8>,
    pub evaluated_at: i64,
}

#[derive(sqlx::FromRow)]
pub(crate) struct SavedEvaluation {
    pub provider: String,
    pub scan_id: i64,
    pub snapshot_id: i64,
    pub observation_id: i64,
    pub project: String,
    pub source: String,
    pub scan_report: Vec<u8>,
    pub evaluation_report: Vec<u8>,
    pub context: String,
    pub evaluated_at: i64,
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
    pub(crate) async fn grype_evidence(
        self,
        target: i64,
        evaluation: i64,
    ) -> Result<Option<GrypeEvidence>> {
        Ok(self
            .saved_evaluation(target, evaluation)
            .await?
            .filter(|saved| saved.provider == crate::grype::NAME)
            .map(|saved| GrypeEvidence {
                scan_id: saved.scan_id,
                snapshot_id: saved.snapshot_id,
                observation_id: saved.observation_id,
                context: saved.context,
                project: saved.project,
                source: saved.source,
                report: saved.scan_report,
                evaluated_at: saved.evaluated_at,
            }))
    }

    pub(crate) async fn prior_osv_assessment(
        self,
        observation: i64,
        evaluation: i64,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        use sqlx::QueryBuilder;
        Ok(with_store!(self, db, {
            QueryBuilder::new(
                "SELECT s.report, e.report FROM advisory_evaluations e
                 JOIN provider_scans s ON s.id = e.scan_id
                 WHERE s.provider = 'OSV' AND s.observation_id = ",
            )
            .push_bind(observation)
            .push(" AND e.id < ")
            .push_bind(evaluation)
            .push(" ORDER BY e.id DESC LIMIT 1")
            .build_query_as()
            .fetch_optional(&db.pool)
            .await?
        }))
    }

    pub(crate) async fn previous_comparable_evaluation(
        self,
        target: i64,
        evaluation: i64,
    ) -> Result<Option<i64>> {
        use sqlx::QueryBuilder;
        Ok(with_store!(self, db, {
            QueryBuilder::new(
                "SELECT prior.id
                 FROM advisory_evaluations selected
                 JOIN provider_scans selected_scan ON selected_scan.id = selected.scan_id
                 JOIN inventory_observations selected_observation ON selected_observation.id = selected_scan.observation_id
                 JOIN inventory_snapshots selected_inventory ON selected_inventory.id = selected_scan.snapshot_id
                 JOIN inventory_snapshots prior_inventory ON prior_inventory.target_id = selected_inventory.target_id
                 JOIN provider_scans prior_scan ON prior_scan.snapshot_id = prior_inventory.id
                   AND prior_scan.provider = selected_scan.provider
                 JOIN inventory_observations prior_observation ON prior_observation.id = prior_scan.observation_id
                   AND prior_observation.context = selected_observation.context
                   AND prior_observation.origin = selected_observation.origin
                 JOIN advisory_evaluations prior ON prior.scan_id = prior_scan.id AND prior.id < selected.id
                 WHERE selected_inventory.target_id = ",
            )
            .push_bind(target)
            .push(" AND selected.id = ")
            .push_bind(evaluation)
            .push(" ORDER BY prior.id DESC LIMIT 1")
            .build_query_scalar()
            .fetch_optional(&db.pool)
            .await?
        }))
    }

    pub(crate) async fn saved_evaluation(
        self,
        target: i64,
        evaluation: i64,
    ) -> Result<Option<SavedEvaluation>> {
        macro_rules! query {
            ($store:expr, $provider:literal, $at:literal, $where:literal) => {
                sqlx::query_as(concat!(
                    "SELECT ",
                    $provider,
                    " AS provider, s.id AS scan_id, s.snapshot_id, s.observation_id,
                     t.name AS project, t.source, s.report AS scan_report, e.report AS evaluation_report, o.context, ",
                     $at, " AS evaluated_at
                     FROM advisory_evaluations e
                     JOIN provider_scans s ON s.id = e.scan_id
                     JOIN inventory_observations o ON o.id = s.observation_id
                     JOIN inventory_snapshots i ON i.id = s.snapshot_id
                     JOIN targets t ON t.id = i.target_id ",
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
                query!(
                    store,
                    "s.provider",
                    "unixepoch(e.evaluated_at)",
                    "WHERE i.target_id = ? AND e.id = ?"
                )
            }
            Self::Postgres(store) => {
                query!(
                    store,
                    "s.provider",
                    "floor(extract(epoch FROM e.evaluated_at::timestamptz))::bigint",
                    "WHERE i.target_id = $1 AND e.id = $2"
                )
            }
            Self::Mysql(store) => query!(
                store,
                "CONVERT(s.provider USING utf8mb4)",
                "CAST(floor(UNIX_TIMESTAMP(e.evaluated_at)) AS SIGNED)",
                "WHERE i.target_id = ? AND e.id = ?"
            ),
        })
    }

    pub(crate) async fn notification_scan(
        self,
        target: i64,
        evaluation: i64,
    ) -> Result<Option<(String, Vec<u8>, i64, Option<Vec<u8>>, i64)>> {
        Ok(self
            .saved_evaluation(target, evaluation)
            .await?
            .map(|saved| {
                let evaluation = (saved.provider == "OSV").then_some(saved.evaluation_report);
                (
                    saved.provider,
                    saved.scan_report,
                    saved.snapshot_id,
                    evaluation,
                    saved.scan_id,
                )
            }))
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
        with_store!(self, db, {
            let mut query = QueryBuilder::new(
                "SELECT e.id,e.report FROM advisory_evaluations e
                 JOIN provider_scans s ON s.id=e.scan_id
                 JOIN inventory_snapshots i ON i.id=s.snapshot_id
                 WHERE s.provider='OSV' AND i.target_id=",
            );
            query
                .push_bind(target)
                .push(" AND e.id>")
                .push_bind(after)
                .push(" ORDER BY e.id LIMIT 11");
            let mut results = query.build_query_as::<(i64, Vec<u8>)>().fetch(&db.pool);
            while let Some((id, bytes)) = results.try_next().await? {
                if rows.len() == 10 {
                    next_after = rows.last().map(|row: &Value| row["evaluation"].clone());
                    break;
                }
                let report: Value = serde_json::from_slice(&bytes)?;
                let bindings = report["advisories"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|entry| {
                        entry.get("business_policy").is_some()
                            || entry.get("package_policies").is_some()
                    })
                    .map(|entry| {
                        json!({
                            "advisory": entry["advisory"]["id"],
                            "assessment": entry["assessment"],
                            "business_policy": entry["business_policy"],
                            "package_policies": entry["package_policies"]
                        })
                    })
                    .collect::<Vec<_>>();
                rows.push(json!({
                    "evaluation": id, "scan": report["scan_id"], "observation": report["observation_id"],
                    "observed_at_unix_seconds": report["observed_at_unix_seconds"], "reviews": bindings
                }));
            }
        });
        Ok(json!({"target":target,"evaluations":rows,"next_after":next_after}))
    }

    pub async fn current_snapshot(self, target: i64) -> Result<Option<Snapshot>> {
        with_store!(self, store, store.current_snapshot(target).await)
    }

    pub(crate) async fn current_inventory(
        self,
        target: i64,
    ) -> Result<Option<(Snapshot, Vec<u8>)>> {
        with_store!(self, store, store.current_inventory(target).await)
    }

    pub async fn inventory_for_snapshot(self, snapshot: i64) -> Result<Vec<u8>> {
        with_store!(self, store, store.inventory_for_snapshot(snapshot).await)
    }

    pub async fn latest_scan(
        self,
        target: i64,
        provider: Option<&str>,
    ) -> Result<Option<StoredScan>> {
        with_store!(self, store, store.latest_scan(target, provider).await)
    }

    pub async fn latest_osv_scan_id(self, observation: i64) -> Result<Option<i64>> {
        with_store!(self, store, store.latest_osv_scan_id(observation).await)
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
        with_store!(self, store, store.latest_evaluation_report(scan).await)
    }

    pub async fn evaluation_generation(self, scan: i64) -> Result<i64> {
        with_store!(self, store, store.evaluation_generation(scan).await)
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
        with_store!(
            self,
            store,
            store
                .record_evaluation(target, scan, previous, report, evidence, lease)
                .await
        )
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
        with_store!(
            self,
            store,
            store.lifecycle(target, after, limit, include_report).await
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{Advisory, AdvisoryProvider, Finding, ScanReport};
    use crate::store::{InventoryContext, InventoryOrigin, lifecycle::OccurrenceUpdate};

    const INVENTORY: &[u8] = br#"{
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [{"type": "library", "name": "example", "version": "1.0.0",
                         "purl": "pkg:npm/example@1.0.0"}]
    }"#;

    enum Metadata {
        Active,
        Withdrawn,
        Failed,
    }

    impl AdvisoryProvider for Metadata {
        fn name(&self) -> &'static str {
            "OSV"
        }

        fn supports(&self, purl: &str) -> bool {
            crate::osv::Osv.supports(purl)
        }

        async fn scan(&self, purls: &std::collections::BTreeSet<String>) -> Result<ScanReport> {
            Ok(ScanReport {
                provider: self.name(),
                observed_at_unix_seconds: 0,
                queried_packages: purls.len(),
                findings: purls
                    .iter()
                    .map(|purl| Finding {
                        purl: purl.clone(),
                        id: "FIXTURE-1".into(),
                        modified: "2026-01-01T00:00:00Z".into(),
                    })
                    .collect(),
            })
        }

        async fn enrich(&self, findings: &[Finding]) -> Result<Vec<Advisory>> {
            anyhow::ensure!(!matches!(self, Self::Failed), "fixture provider is offline");
            Ok(findings
                .first()
                .map(|finding| Advisory {
                    id: finding.id.clone(),
                    summary: None,
                    aliases: vec![],
                    modified: finding.modified.clone(),
                    published: None,
                    withdrawn: matches!(self, Self::Withdrawn)
                        .then(|| "2026-01-01T00:00:00Z".into()),
                    severity: vec![],
                    package_severity: Default::default(),
                    published_fixes: Default::default(),
                })
                .into_iter()
                .collect())
        }
    }

    async fn exercise(store: AdvisoryStore<'_>, snapshot: &Snapshot) -> Result<()> {
        let target = snapshot.target_id;
        let missing_target = i64::MAX;
        let error = store.latest_scan(missing_target, None).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("target {missing_target} does not exist")
        );
        assert!(store.latest_scan(target, None).await?.is_none());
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
        assert_eq!(
            store.latest_scan(target, None).await?.unwrap().id,
            first_scan
        );
        assert!(store.latest_scan(target, Some("osv")).await?.is_none());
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

        let osv = store.notification_scan(target, first_eval).await?.unwrap();
        assert_eq!(osv.0, "OSV");
        assert_eq!(osv.1.as_slice(), b"{}");
        assert_eq!(osv.2, snapshot.id);
        assert_eq!(osv.3.as_deref(), Some(b"{}".as_slice()));

        store
            .record_scan(snapshot, crate::grype::NAME, b"{}")
            .await?;
        let grype = store
            .latest_scan(target, Some(crate::grype::NAME))
            .await?
            .unwrap();
        let grype_eval = store
            .record_evaluation(target, &grype, 0, b"{}", evidence(), None)
            .await?;
        let grype = store.notification_scan(target, grype_eval).await?.unwrap();
        assert_eq!(grype.0, crate::grype::NAME);
        assert_eq!(grype.1.as_slice(), b"{}");
        assert_eq!(grype.2, snapshot.id);
        assert_eq!(grype.3, None);

        let selectors = [purl.to_owned()].into();
        let mut raw = serde_json::json!({
            "status": "failed",
            "coverage": {"package_queries": 1, "skipped": []},
            "queried_purls": selectors,
            "provider_report": Metadata::Active.scan(&selectors).await?,
        });
        let failed_scan = store
            .record_osv_scan(snapshot, Some(new_scan), &serde_json::to_vec(&raw)?, None)
            .await?;
        let evaluate = |provider| async move {
            crate::evaluation::evaluate(store, target, &provider, None, &[], None).await
        };
        assert!(evaluate(Metadata::Active).await.is_err());
        assert_eq!(store.evaluation_generation(failed_scan).await?, 0);

        raw["status"] = "queried".into();
        let matched_scan = store
            .record_osv_scan(
                snapshot,
                Some(failed_scan),
                &serde_json::to_vec(&raw)?,
                None,
            )
            .await?;
        assert!(evaluate(Metadata::Failed).await.is_err());
        assert_eq!(store.evaluation_generation(matched_scan).await?, 0);
        let original = store.occurrence_history(target, occurrence, 0).await?;
        assert_eq!(original["states"].as_array().unwrap().len(), 2);
        assert_eq!(original["states"][1]["state"], "not_observed");

        let reobserved = evaluate(Metadata::Active).await?.evaluation_id;
        let repeated = evaluate(Metadata::Active).await?.evaluation_id;
        let view = crate::evaluation::lifecycle(store, target, 0, 10, false).await?;
        let rows = view["occurrences"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let osv = &rows[0];
        assert_eq!(osv["id"], occurrence);
        assert_eq!(osv["first_evaluation_id"], first_eval);
        assert_eq!(osv["last_match_evaluation_id"], repeated);
        assert_eq!(osv["state_evaluation_id"], reobserved);
        assert_eq!(rows[1]["provider"], "grype");
        assert_eq!(rows[1]["last_match_evaluation_id"], grype_eval);

        let withdrawn = evaluate(Metadata::Withdrawn).await?.evaluation_id;
        evaluate(Metadata::Withdrawn).await?;
        let restored = evaluate(Metadata::Active).await?.evaluation_id;
        let history = store.occurrence_history(target, occurrence, 0).await?;
        let states = history["states"].as_array().unwrap();
        assert_eq!(states.len(), 5);
        let assessments = store.portfolio_current_assessments(&[target]).await?;
        assert_eq!(assessments.len(), 2);
        assert!(
            assessments
                .iter()
                .any(|record| record.id == restored && record.provider == "OSV")
        );
        assert!(
            assessments
                .iter()
                .any(|record| record.id == grype_eval && record.provider == "grype")
        );
        assert!(store.portfolio_current_assessments(&[]).await?.is_empty());
        let mut grype_alias_context = None;
        store
            .portfolio_evaluations(&[target], Some(grype_eval), true, false, |evaluation| {
                grype_alias_context = Some(evaluation.has_osv_evidence);
                true
            })
            .await?;
        assert_eq!(grype_alias_context, Some(true));
        let last_assessment = store.portfolio_last_assessments(&[target]).await?;
        assert_eq!(
            last_assessment,
            vec![(
                target,
                assessments.iter().map(|row| row.date).max().unwrap()
            )]
        );
        assert!(
            store
                .portfolio_last_assessments(&[missing_target])
                .await?
                .is_empty()
        );
        let selected = store.portfolio_occurrences(&[target], 20, true).await?;
        assert_eq!(selected.len(), 2);
        assert!(selected.iter().all(|record| record.selected_observation));
        let page = store
            .portfolio_occurrence_page(&[target], 1, true, Some(selected[0].id), Some(0))
            .await?;
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, selected[1].id);
        assert_eq!(page[0].active_exception_id, None);
        assert_eq!(store.portfolio_verified_fix_count(&[target]).await?, 0);
        let projects = store
            .portfolio_project_page(Some(&[target]), None, 1)
            .await?;
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].id, target);
        assert!(
            store
                .portfolio_project_page(Some(&[target]), Some(target), 1)
                .await?
                .is_empty()
        );
        assert_eq!(
            store.portfolio_finding_source(occurrence, true).await?,
            Some((target, Some(purl.to_owned())))
        );
        assert_eq!(
            store.portfolio_finding_source(grype_eval, false).await?,
            Some((target, None))
        );
        let mut evaluated_grype = false;
        store
            .portfolio_evaluations(&[target], None, true, true, |evaluation| {
                if evaluation.id == grype_eval {
                    evaluated_grype = evaluation.grype_assessment.is_some();
                }
                true
            })
            .await?;
        assert!(evaluated_grype);
        for (row, (evaluation, state)) in states.iter().zip([
            (first_eval, "observed"),
            (confirmation, "not_observed"),
            (reobserved, "observed"),
            (withdrawn, "withdrawn"),
            (restored, "observed"),
        ]) {
            assert_eq!(row["evaluation_id"], evaluation);
            assert_eq!(row["state"], state);
            assert_eq!(row["baseline"], false);
            let _ = chrono::DateTime::parse_from_rfc3339(row["evaluated_at"].as_str().unwrap())?;
        }
        assert_eq!(
            store
                .portfolio_occurrence_changes(&[target], 0)
                .await?
                .len(),
            4
        );
        assert!(store.portfolio_occurrence_changes(&[], 0).await?.is_empty());
        assert!(
            store
                .portfolio_occurrence_changes(&[target], crate::runtime::unix_seconds()? + 60)
                .await?
                .is_empty()
        );
        assert_eq!(
            store
                .occurrence_history(target, occurrence, withdrawn)
                .await?["states"],
            serde_json::json!([states[4]])
        );
        assert_eq!(
            store.occurrence_history(target + 1, occurrence, 0).await?["states"],
            serde_json::json!([])
        );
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
                INVENTORY,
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
                INVENTORY,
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
                INVENTORY,
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        exercise((&database).into(), &snapshot).await
    }
}
