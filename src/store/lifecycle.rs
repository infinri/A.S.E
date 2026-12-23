use std::collections::BTreeMap;

use crate::config::NotificationRoutes;

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use super::{Store, StoredScan, schedule::EvaluationLease};

macro_rules! record_occurrence_history {
    ($transaction:expr, $evaluation:expr, $parameter:literal) => {
        sqlx::query(concat!(
            "INSERT INTO advisory_occurrence_history (occurrence_id, evaluation_id, state, baseline)
             SELECT id, state_evaluation_id, state, FALSE FROM advisory_occurrences
             WHERE state_evaluation_id = ",
            $parameter
        ))
        .bind($evaluation)
        .execute(&mut **$transaction)
        .await?
    };
}
pub(super) use record_occurrence_history;

macro_rules! finish_scheduled_publication {
    ($transaction:expr, $lease:expr) => {
        if let Some(lease) = $lease.filter(|lease| lease.finish_on_publish) {
            anyhow::ensure!(
                Self::finish_evaluation_using(
                    &mut **$transaction,
                    lease,
                    crate::runtime::unix_seconds()?,
                    true,
                    0,
                )
                .await?,
                "evaluation lease expired before publication completed"
            );
        }
    };
}
pub(super) use finish_scheduled_publication;

pub(super) fn validate_page(after: i64, limit: u16) -> Result<()> {
    ensure!(
        after >= 0 && (1..=500).contains(&limit),
        "invalid lifecycle page"
    );
    Ok(())
}

pub struct OccurrenceUpdate<'a> {
    pub purl: &'a str,
    pub advisory_id: &'a str,
    pub withdrawn: bool,
}

impl OccurrenceUpdate<'_> {
    pub(super) fn state(&self) -> &'static str {
        if self.withdrawn {
            "withdrawn"
        } else {
            "observed"
        }
    }
}

pub struct EvaluationEvidence<'a> {
    pub grype_rollbacks: &'a [(&'a str, &'a str)],
    pub matches: &'a [OccurrenceUpdate<'a>],
    /// Exact PURLs queried by the successful scan, when the report records them.
    pub queried_purls: Option<&'a [String]>,
    pub routing: Option<RoutingEvidence<'a>>,
}

#[derive(Clone, Copy)]
pub struct RoutingEvidence<'a> {
    pub routes: &'a NotificationRoutes,
    /// Priority evidence from OSV. Grype scan summaries have no occurrence priority.
    pub priorities: Option<&'a BTreeMap<&'a str, BTreeMap<&'a str, i64>>>,
}

impl<'a> EvaluationEvidence<'a> {
    pub(super) fn routing(&self) -> Option<RoutingEvidence<'a>> {
        self.routing.filter(|routing| {
            !routing.routes.is_empty()
                && routing
                    .priorities
                    .is_none_or(|priorities| !priorities.is_empty())
        })
    }
}

pub(super) fn validate_report(report: &[u8]) -> Result<()> {
    ensure!(
        report.len() <= 16 * 1024 * 1024,
        "evaluation report exceeds 16 MiB"
    );
    Ok(())
}

// PostgreSQL binds arrays directly. The other adapters use bounded VALUES and IN lists.
macro_rules! occurrence_updates {
    ($driver:ty, $connection:ty, $text:path, $upsert:literal) => {
        async fn update_occurrences(
            connection: &mut $connection,
            target: i64,
            provider: &str,
            evaluation: i64,
            evidence: &EvaluationEvidence<'_>,
        ) -> Result<()> {
            for chunk in evidence.matches.chunks(500) {
                let mut upsert = sqlx::QueryBuilder::<$driver>::new(
                    "INSERT INTO advisory_occurrences
                        (target_id, provider, purl, advisory_id, state, first_evaluation_id,
                         last_match_evaluation_id, state_evaluation_id) ",
                );
                upsert.push_values(chunk, |mut row, entry| {
                    row.push_bind(target)
                        .push_bind($text(provider))
                        .push_bind($text(entry.purl))
                        .push_bind($text(entry.advisory_id))
                        .push_bind(entry.state())
                        .push_bind(evaluation)
                        .push_bind(evaluation)
                        .push_bind(evaluation);
                });
                upsert.push($upsert).build().execute(&mut *connection).await?;
            }
            // Only exact packages queried by the selected scan provide evidence
            // of absence. This observation does not establish remediation.
            if let Some(selectors) = evidence.queried_purls {
                for chunk in selectors.chunks(500) {
                    let mut update = sqlx::QueryBuilder::<$driver>::new(
                        "UPDATE advisory_occurrences SET state = 'not_observed', state_evaluation_id = ",
                    );
                    update
                        .push_bind(evaluation)
                        .push(" WHERE target_id = ")
                        .push_bind(target)
                        .push(" AND provider = ")
                        .push_bind($text(provider))
                        .push(" AND state = 'observed' AND last_match_evaluation_id <> ")
                        .push_bind(evaluation)
                        .push(" AND purl IN (");
                    let mut purls = update.separated(", ");
                    for purl in chunk {
                        purls.push_bind($text(purl.as_str()));
                    }
                    purls.push_unseparated(")");
                    update.build().execute(&mut *connection).await?;
                }
            }
            Ok(())
        }
    };
}
pub(super) use occurrence_updates;

#[derive(Serialize, sqlx::FromRow)]
pub struct Occurrence {
    pub id: i64,
    pub(crate) provider: String,
    pub(crate) purl: String,
    pub(crate) advisory_id: String,
    state: String,
    first_evaluation_id: i64,
    last_match_evaluation_id: i64,
    state_evaluation_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_exception_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exception_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) latest_remediation_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) remediation_status: Option<String>,
}

#[derive(sqlx::FromRow)]
pub struct EvaluationRecord {
    pub id: i64,
    pub scan_id: i64,
    pub evaluated_at: String,
    pub current: bool,
    pub report: Option<Vec<u8>>,
}

#[derive(Serialize, sqlx::FromRow)]
struct OccurrenceState {
    evaluation_id: i64,
    evaluated_at: String,
    state: String,
    baseline: bool,
}

impl super::advisory::AdvisoryStore<'_> {
    pub(crate) async fn occurrence_history(
        self,
        target: i64,
        occurrence: i64,
        after: i64,
    ) -> Result<serde_json::Value> {
        use sqlx::QueryBuilder;

        macro_rules! read {
            ($db:expr, $evaluated_at:literal) => {{
                QueryBuilder::new(concat!(
                    "SELECT h.evaluation_id, h.state, h.baseline, ",
                    $evaluated_at,
                    " AS evaluated_at FROM advisory_occurrence_history h
                     JOIN advisory_occurrences o ON o.id = h.occurrence_id
                     JOIN advisory_evaluations e ON e.id = h.evaluation_id
                     WHERE o.target_id = ",
                ))
                .push_bind(target)
                .push(" AND h.occurrence_id = ")
                .push_bind(occurrence)
                .push(" AND h.evaluation_id > ")
                .push_bind(after)
                .push(" ORDER BY h.evaluation_id LIMIT 101")
                .build_query_as::<OccurrenceState>()
                .fetch_all(&$db.pool)
                .await?
            }};
        }
        let mut rows = match self {
            Self::Sqlite(db) => read!(db, "e.evaluated_at"),
            Self::Postgres(db) => read!(db, "e.evaluated_at"),
            Self::Mysql(db) => read!(
                db,
                "CONCAT(LEFT(DATE_FORMAT(e.evaluated_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z')"
            ),
        };
        let next_after = super::page_cursor(&mut rows, 100, |row| row.evaluation_id);
        Ok(serde_json::json!({
            "target": target, "occurrence": occurrence, "states": rows, "next_after": next_after,
        }))
    }
}

impl Store {
    occurrence_updates!(
        sqlx::Sqlite,
        sqlx::SqliteConnection,
        std::convert::identity,
        " ON CONFLICT(target_id, provider, purl, advisory_id) DO UPDATE SET
            state = excluded.state,
            last_match_evaluation_id = excluded.last_match_evaluation_id,
            state_evaluation_id = CASE WHEN advisory_occurrences.state <> excluded.state
                THEN excluded.state_evaluation_id ELSE advisory_occurrences.state_evaluation_id END"
    );

    pub async fn record_evaluation(
        &self,
        target: i64,
        scan: &StoredScan,
        expected_generation: i64,
        report: &[u8],
        evidence: EvaluationEvidence<'_>,
        lease: Option<&EvaluationLease>,
    ) -> Result<i64> {
        validate_report(report)?;
        ensure!(
            lease.is_none_or(|lease| lease.target_id == target),
            "evaluation lease belongs to another target"
        );
        let lease_generation = lease.map(|lease| lease.generation);
        let lease_expires_at = lease.map(|lease| lease.expires_at);
        let mut transaction = self.pool.begin().await?;
        // Make the selection check the first write. A scan or evaluation that
        // won the race while network lookups ran must retain precedence.
        let id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO advisory_evaluations (scan_id, report)
             SELECT scans.id, ? FROM provider_scans AS scans
             JOIN inventory_snapshots AS snapshots ON snapshots.id = scans.snapshot_id
             JOIN inventory_heads AS heads ON heads.target_id = snapshots.target_id
             WHERE scans.id = ? AND snapshots.target_id = ?
               AND heads.digest = snapshots.digest AND heads.observation_id = scans.observation_id
               AND NOT EXISTS (
                   SELECT 1 FROM provider_scans AS newer
                   JOIN inventory_snapshots AS other ON other.id = newer.snapshot_id
                   WHERE other.target_id = snapshots.target_id
                     AND newer.observation_id = scans.observation_id
                     AND newer.provider = scans.provider AND newer.id > scans.id
               )
               AND ? = (SELECT coalesce(max(id), 0) FROM advisory_evaluations WHERE scan_id = scans.id)
               AND (? IS NULL OR EXISTS (
                   SELECT 1 FROM evaluation_schedules AS schedule
                   WHERE schedule.target_id = snapshots.target_id AND schedule.enabled = 1
                     AND schedule.generation = ? AND schedule.lease_expires_at = ?
                     AND schedule.lease_expires_at > unixepoch()
                     AND schedule.last_started_at <= unixepoch()
               ))
               AND (? IS NULL OR heads.selection_generation = ?)
             RETURNING id",
        )
        .bind(report)
        .bind(scan.id)
        .bind(target)
        .bind(expected_generation)
        .bind(lease_generation)
        .bind(lease_generation)
        .bind(lease_expires_at)
        .bind(lease.and_then(|value| value.grype_selection_generation))
        .bind(lease.and_then(|value| value.grype_selection_generation))
        .fetch_optional(&mut *transaction)
        .await?
        .context("inventory, scan, evaluation or schedule changed during lookup; run evaluate again")?;

        Self::update_occurrences(&mut transaction, target, &scan.provider, id, &evidence).await?;
        record_occurrence_history!(&mut transaction, id, "?");
        let reopened =
            super::remediation::reopen(&mut transaction, target, scan, id, &evidence).await?;
        if let Some(routing) = evidence.routing() {
            super::notifications::route_evaluation(
                &mut transaction,
                target,
                id,
                routing,
                &reopened,
            )
            .await?;
        }
        finish_scheduled_publication!(&mut transaction, lease);
        transaction.commit().await?;
        Ok(id)
    }

    pub(super) async fn lifecycle(
        &self,
        target: i64,
        after: i64,
        limit: u16,
        include_report: bool,
    ) -> Result<(Option<EvaluationRecord>, Vec<Occurrence>)> {
        validate_page(after, limit)?;
        let mut transaction = self.pool.begin().await?;
        sqlx::query_scalar::<_, i64>("SELECT id FROM targets WHERE id = ?")
            .bind(target)
            .fetch_optional(&mut *transaction)
            .await?
            .with_context(|| format!("target {target} does not exist"))?;
        let evaluation = sqlx::query_as::<_, EvaluationRecord>(
            "SELECT evaluations.id, evaluations.scan_id, evaluations.evaluated_at,
                    CASE WHEN ? THEN evaluations.report ELSE NULL END AS report,
                    (heads.digest = snapshots.digest AND heads.observation_id = scans.observation_id
                     AND NOT EXISTS (
                        SELECT 1 FROM provider_scans AS newer
                        JOIN inventory_snapshots AS other ON other.id = newer.snapshot_id
                        WHERE other.target_id = snapshots.target_id
                     AND newer.observation_id = scans.observation_id
                     AND newer.provider = scans.provider AND newer.id > scans.id
                     )) AS current
             FROM advisory_evaluations AS evaluations
             JOIN provider_scans AS scans ON scans.id = evaluations.scan_id
             JOIN inventory_snapshots AS snapshots ON snapshots.id = scans.snapshot_id
             JOIN inventory_heads AS heads ON heads.target_id = snapshots.target_id
             WHERE snapshots.target_id = ?
             ORDER BY evaluations.id DESC LIMIT 1",
        )
        .bind(include_report)
        .bind(target)
        .fetch_optional(&mut *transaction)
        .await?;
        let occurrences = sqlx::query_as::<_, Occurrence>(concat!(
            "SELECT ",
            include_str!("sqlite_occurrences.sql"),
            "WHERE occurrence.target_id = ? AND occurrence.id > ? ORDER BY occurrence.id LIMIT ?"
        ))
        .bind(target)
        .bind(after)
        .bind(i64::from(limit) + 1)
        .fetch_all(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok((evaluation, occurrences))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin};
    use sqlx::sqlite::SqliteConnectOptions;

    const UNKNOWN_COVERAGE: EvaluationEvidence<'static> = EvaluationEvidence {
        grype_rollbacks: &[],
        matches: &[],
        queried_purls: None,
        routing: None,
    };

    #[tokio::test]
    async fn persists_transitions_and_rejects_stale_evaluations() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let filename = directory.path().join("lifecycle.db");
        let store = Store::open(&filename).await?;
        let target = store.add_target("app", "/srv/app", None).await?.id;
        let second = store.add_target("other", "/srv/other", None).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let original_id = store.record_scan(&snapshot, "OSV", b"original").await?;
        let original = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let mut evidence = OccurrenceUpdate {
            purl: "pkg:npm/example@1.0.0",
            advisory_id: "TEST-1",
            withdrawn: false,
        };
        let first = store
            .record_evaluation(
                target,
                &original,
                0,
                b"first",
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: std::slice::from_ref(&evidence),
                    queried_purls: None,
                    routing: None,
                },
                None,
            )
            .await?;
        assert_eq!(store.evaluation_generation(original_id).await?, first);
        assert!(
            store
                .record_evaluation(target, &original, 0, b"racing", UNKNOWN_COVERAGE, None)
                .await
                .is_err()
        );
        assert!(
            store
                .record_evaluation(
                    second,
                    &original,
                    first,
                    b"cross-target",
                    UNKNOWN_COVERAGE,
                    None
                )
                .await
                .is_err()
        );
        assert!(store.lifecycle(second, 0, 2, false).await?.0.is_none());

        store.record_scan(&snapshot, "OSV", b"second").await?;
        assert!(
            store
                .record_evaluation(target, &original, first, b"stale", UNKNOWN_COVERAGE, None)
                .await
                .is_err()
        );
        assert!(
            !store
                .lifecycle(target, 0, 2, true)
                .await?
                .0
                .unwrap()
                .current
        );

        let current = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let absent = store
            .record_evaluation(
                target,
                &current,
                0,
                b"absent",
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: &[],
                    queried_purls: Some(&[evidence.purl.to_owned()]),
                    routing: None,
                },
                None,
            )
            .await?;
        let (latest, history) = store.lifecycle(target, 0, 2, true).await?;
        assert_eq!(latest.unwrap().id, absent);
        assert_eq!(history[0].state, "not_observed");
        let occurrence = history[0].id;

        let reopened = store
            .record_evaluation(
                target,
                &current,
                absent,
                b"reopened",
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: std::slice::from_ref(&evidence),
                    queried_purls: None,
                    routing: None,
                },
                None,
            )
            .await?;
        evidence.withdrawn = true;
        let withdrawn = store
            .record_evaluation(
                target,
                &current,
                reopened,
                b"withdrawn",
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: &[evidence],
                    queried_purls: None,
                    routing: None,
                },
                None,
            )
            .await?;
        store.pool.close().await;

        let store = Store::open(&filename).await?;
        let (latest, history) = store.lifecycle(target, 0, 2, true).await?;
        let latest = latest.unwrap();
        assert_eq!(latest.id, withdrawn);
        assert_eq!(latest.report.as_deref(), Some(b"withdrawn".as_slice()));
        assert!(latest.current);
        assert_eq!(history[0].id, occurrence);
        assert_eq!(history[0].first_evaluation_id, first);
        assert_eq!(history[0].last_match_evaluation_id, withdrawn);
        assert_eq!(history[0].state, "withdrawn");
        assert!(
            store
                .lifecycle(target, occurrence, 2, false)
                .await?
                .1
                .is_empty()
        );

        store
            .import_inventory(
                target,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        assert!(
            !store
                .lifecycle(target, 0, 2, true)
                .await?
                .0
                .unwrap()
                .current
        );
        Ok(())
    }

    #[tokio::test]
    async fn absence_applies_only_to_exact_queried_packages_in_a_partial_scan() -> Result<()> {
        let store = Store::connect(SqliteConnectOptions::new().in_memory(true)).await?;
        let target = store.add_target("app", "test", None).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                b"inventory",
                4,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let queried = "pkg:npm/example@1.0.0";
        let other_version = "pkg:npm/example@2.0.0";
        let skipped = "pkg:npm/private@1.0.0";
        let still_matched = "pkg:npm/matched@1.0.0";
        let observations =
            [queried, other_version, skipped, still_matched].map(|purl| OccurrenceUpdate {
                purl,
                advisory_id: "TEST-1",
                withdrawn: false,
            });
        store
            .record_scan(&snapshot, "OSV", b"old persisted report")
            .await?;
        let old_scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let first = store
            .record_evaluation(
                target,
                &old_scan,
                0,
                b"observed",
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: &observations,
                    queried_purls: None,
                    routing: None,
                },
                None,
            )
            .await?;
        store
            .record_evaluation(target, &old_scan, first, b"unknown", UNKNOWN_COVERAGE, None)
            .await?;
        let (_, after_unknown) = store.lifecycle(target, 0, 10, false).await?;
        assert_eq!(after_unknown.len(), 4);
        assert!(
            after_unknown
                .iter()
                .all(|row| { row.state == "observed" && row.state_evaluation_id == first })
        );

        store
            .record_scan(&snapshot, "OSV", b"successful partial report")
            .await?;
        let partial_scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let mut queried_purls = (0..500)
            .map(|index| format!("pkg:npm/other-{index}@1.0.0"))
            .collect::<Vec<_>>();
        queried_purls.extend([queried.to_owned(), still_matched.to_owned()]);
        let partial = store
            .record_evaluation(
                target,
                &partial_scan,
                0,
                b"partial",
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: std::slice::from_ref(&observations[3]),
                    queried_purls: Some(&queried_purls),
                    routing: None,
                },
                None,
            )
            .await?;
        let (_, history) = store.lifecycle(target, 0, 10, false).await?;
        let absence = history.iter().find(|row| row.purl == queried).unwrap();
        assert_eq!(absence.state, "not_observed");
        assert_eq!(absence.state_evaluation_id, partial);
        assert_eq!(absence.last_match_evaluation_id, first);
        for purl in [other_version, skipped] {
            let unqueried = history.iter().find(|row| row.purl == purl).unwrap();
            assert_eq!(unqueried.state, "observed");
            assert_eq!(unqueried.state_evaluation_id, first);
        }
        let matched = history
            .iter()
            .find(|row| row.purl == still_matched)
            .unwrap();
        assert_eq!(matched.state, "observed");
        assert_eq!(matched.last_match_evaluation_id, partial);
        Ok(())
    }

    #[tokio::test]
    async fn a_late_scan_for_another_inventory_cannot_block_the_current_one() -> Result<()> {
        let store = Store::connect(SqliteConnectOptions::new().in_memory(true)).await?;
        let target = store.add_target("app", "test", None).await?.id;
        let previous = store
            .import_inventory(
                target,
                b"previous",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let selected = store
            .import_inventory(
                target,
                b"selected",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let current = store.record_scan(&selected, "OSV", b"current").await?;
        store.record_scan(&previous, "OSV", b"late").await?;
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        assert_eq!(scan.id, current);
        store
            .record_evaluation(target, &scan, 0, b"report", UNKNOWN_COVERAGE, None)
            .await?;
        store.record_scan(&selected, "grype", b"local").await?;
        let selected_osv_scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        assert_eq!(selected_osv_scan.id, current);
        assert_eq!(
            store.latest_scan(target, None).await?.unwrap().provider,
            "grype"
        );
        let evaluation = store.lifecycle(target, 0, 10, false).await?.0.unwrap();
        assert!(evaluation.current);
        assert!(evaluation.report.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn a_paused_schedule_cannot_commit_an_in_flight_evaluation() -> Result<()> {
        let now = crate::runtime::unix_seconds()?;
        let store = Store::connect(SqliteConnectOptions::new().in_memory(true)).await?;
        let target = store.add_target("app", "test", None).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        store.record_scan(&snapshot, "OSV", b"matched").await?;
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        store.schedule_evaluation(target, 300, now, None).await?;
        let lease = store.claim_due_evaluation(now, false).await?.unwrap();
        assert!(store.pause_evaluation_schedule(target).await?);
        assert!(
            store
                .record_evaluation(target, &scan, 0, b"stale", UNKNOWN_COVERAGE, Some(&lease))
                .await
                .is_err()
        );
        assert!(store.lifecycle(target, 0, 100, false).await?.0.is_none());

        store.schedule_evaluation(target, 300, now, None).await?;
        let lease = store.claim_due_evaluation(now, false).await?.unwrap();
        let committed = store
            .record_evaluation(target, &scan, 0, b"current", UNKNOWN_COVERAGE, Some(&lease))
            .await?;
        assert_eq!(
            store.lifecycle(target, 0, 100, false).await?.0.unwrap().id,
            committed
        );
        Ok(())
    }

    #[tokio::test]
    async fn scheduled_evaluations_route_and_escalate_after_exception_expiry() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("routing.db");
        let store = Store::open(&path).await?;
        let target = store.add_target("app", "test", Some("platform")).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                b"selected",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        store.record_scan(&snapshot, "OSV", b"matched").await?;
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let routes = toml::from_str::<NotificationRoutes>(
            r#"
            [platform]
            p1 = ["platform-chat"]
            p0 = ["on-call", "platform-chat"]
            [unrelated]
            p1 = ["other-chat"]
            "#,
        )?;
        let now = crate::runtime::unix_seconds()?;
        let mut previous = 0;
        let mut first_id = 0;
        let mut exception_id = 0;
        let mut occurrence_id = 0;
        for (index, (rank, expected)) in [
            (Some(1), vec![("platform-chat", Some(1))]),
            (Some(1), vec![]),
            (None, vec![]),
            (Some(1), vec![]),
            (Some(2), vec![]), // P0 is suppressed while the exception is active.
            (
                Some(2),
                vec![("on-call", Some(2)), ("platform-chat", Some(2))],
            ),
            (Some(2), vec![]),
        ]
        .into_iter()
        .enumerate()
        {
            if index == 5 {
                sqlx::query(
                    "UPDATE advisory_exceptions SET granted_at = unixepoch() - 60,
                     expires_at = unixepoch() WHERE id = ?",
                )
                .bind(exception_id)
                .execute(&store.pool)
                .await?;
                let occurrence = store.lifecycle(target, 0, 1, false).await?.1.remove(0);
                assert_eq!(occurrence.active_exception_id, None);
            }
            store.schedule_evaluation(target, 300, now, None).await?;
            let lease = store.claim_due_evaluation(now, false).await?.unwrap();
            let priorities = rank
                .map(|rank| ("ADV-1", BTreeMap::from([("pkg:npm/example@1.0.0", rank)])))
                .into_iter()
                .collect();
            let matches = [OccurrenceUpdate {
                purl: "pkg:npm/example@1.0.0",
                advisory_id: "ADV-1",
                withdrawn: false,
            }];
            let record = || {
                store.record_evaluation(
                    target,
                    &scan,
                    previous,
                    b"{}",
                    EvaluationEvidence {
                        grype_rollbacks: &[],
                        matches: &matches,
                        queried_purls: None,
                        routing: Some(RoutingEvidence {
                            routes: &routes,
                            priorities: Some(&priorities),
                        }),
                    },
                    Some(&lease),
                )
            };
            if expected.len() == 2 {
                // Fail the second destination after writing the first. The
                // evaluation and both watermarks must roll back together.
                sqlx::query(
                    "CREATE TRIGGER fail_second_delivery BEFORE INSERT ON notification_deliveries
                     WHEN NEW.destination = 'platform-chat'
                     BEGIN SELECT RAISE(ABORT, 'simulated outbox write failure'); END",
                )
                .execute(&store.pool)
                .await?;
                assert!(record().await.is_err());
                assert_eq!(store.evaluation_generation(scan.id).await?, previous);
                sqlx::query("DROP TRIGGER fail_second_delivery")
                    .execute(&store.pool)
                    .await?;
            }
            let id = record().await?;
            if first_id == 0 {
                first_id = id;
                occurrence_id = store.lifecycle(target, 0, 1, false).await?.1[0].id;
                let second_store = Store::open(&path).await?;
                let (first, second) = tokio::join!(
                    store.grant_exception(target, occurrence_id, 3600, "owner-a", "update window"),
                    second_store.grant_exception(
                        target,
                        occurrence_id,
                        3600,
                        "owner-b",
                        "update window"
                    ),
                );
                exception_id = match (first, second) {
                    (Ok(id), Err(_)) | (Err(_), Ok(id)) => id,
                    other => panic!("expected exactly one grant: {other:?}"),
                };
                let occurrence = store.lifecycle(target, 0, 1, false).await?.1.remove(0);
                assert_eq!(occurrence.active_exception_id, Some(exception_id));
                assert_eq!(occurrence.state, "observed");
                assert!(
                    store
                        .revoke_exception(target + 1, exception_id, "actor", "wrong target")
                        .await
                        .is_err()
                );
                // Simulate the worker leaving after commit, before completing
                // the lease. The next evaluation must preserve deduplication.
            } else {
                assert!(store.finish_evaluation(&lease, now, true, 0).await?);
            }
            let deliveries = store.notification_deliveries(id).await?;
            let routed = deliveries
                .iter()
                .map(|row| (row.destination.as_str(), row.urgent_priority))
                .collect::<Vec<_>>();
            assert_eq!(routed, expected);
            previous = id;
        }
        drop(store);
        let store = Store::open(&path).await?;
        let regrant = store
            .grant_exception(target, occurrence_id, 3600, "actor", "second window")
            .await?;
        store
            .revoke_exception(target, regrant, "reviewer", "maintenance complete")
            .await?;
        let history = crate::store::exceptions::execute(
            &store,
            crate::store::exceptions::ExceptionCommand::List {
                target,
                occurrence: occurrence_id,
                after: 0,
                limit: 10,
            },
        )
        .await?;
        assert_eq!(history["exceptions"][0]["status"], "expired");
        assert_eq!(history["exceptions"][1]["status"], "revoked");
        assert_eq!(history["exceptions"][1]["revoked_by"], "reviewer");
        let destinations = ["platform-chat".to_owned()];
        let delivery = store
            .claim_notification(crate::runtime::unix_seconds()?, &destinations)
            .await?
            .unwrap();
        assert_eq!(delivery.evaluation_id, first_id);
        assert_eq!(delivery.urgent_priority, Some(1));
        Ok(())
    }

    #[tokio::test]
    async fn remediation_is_fenced_and_reopening_rearms_only_deployed_matches() -> Result<()> {
        use packageurl::PackageUrl;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("remediation.db");
        let store = Store::open(&path).await?;
        let target = store.add_target("app", "test", Some("platform")).await?.id;
        let routes = toml::from_str::<NotificationRoutes>("[platform]\np1 = [\"security\"]")?;
        let priorities =
            BTreeMap::from([("FIXTURE-1", BTreeMap::from([("pkg:npm/example@1.0.0", 1)]))]);
        let matches = [OccurrenceUpdate {
            purl: "pkg:npm/example@1.0.0",
            advisory_id: "FIXTURE-1",
            withdrawn: false,
        }];
        let routing = || EvaluationEvidence {
            grype_rollbacks: &[],
            matches: &matches,
            queried_purls: None,
            routing: Some(RoutingEvidence {
                routes: &routes,
                priorities: Some(&priorities),
            }),
        };
        let record = async |bytes: &'static [u8], context| {
            let snapshot = store
                .import_inventory(target, bytes, 1, InventoryOrigin::Import, context)
                .await?;
            store.record_scan(&snapshot, "OSV", b"{}").await?;
            store
                .latest_scan(target, Some("OSV"))
                .await?
                .context("missing fixture scan")
        };
        let affected = record(b"affected", InventoryContext::Deployed).await?;
        let first = store
            .record_evaluation(target, &affected, 0, b"{}", routing(), None)
            .await?;
        assert_eq!(store.notification_deliveries(first).await?.len(), 1);
        let occurrence = store.lifecycle(target, 0, 10, false).await?.1[0].id;
        let candidate = store.remediation_candidate(target, occurrence).await?;
        assert!(
            store
                .remediation_candidate(target + 1, occurrence)
                .await
                .is_err()
        );
        let fixed = record(b"fixed", InventoryContext::Deployed).await?;
        let replacement = record(b"fixed", InventoryContext::Deployed).await?;
        let key = crate::remediation::package_key(&matches[0].purl.parse::<PackageUrl>()?);
        let proof = br#"["pkg:npm/example@1.1.0"]"#;
        let revision = "2026-12-04T00:00:00Z";
        assert!(
            store
                .record_remediation(
                    &candidate,
                    &fixed,
                    crate::store::remediation::RemediationProof {
                        package_key: &key,
                        advisory_modified: revision,
                        fixed_purls: proof,
                        checked_grype: None
                    },
                    &crate::config::NotificationRoutes::new()
                )
                .await
                .is_err()
        );
        let resolved = store
            .record_remediation(
                &candidate,
                &replacement,
                crate::store::remediation::RemediationProof {
                    package_key: &key,
                    advisory_modified: revision,
                    fixed_purls: proof,
                    checked_grype: None,
                },
                &crate::config::NotificationRoutes::new(),
            )
            .await?;
        assert!(
            store
                .record_remediation(
                    &candidate,
                    &replacement,
                    crate::store::remediation::RemediationProof {
                        package_key: &key,
                        advisory_modified: revision,
                        fixed_purls: proof,
                        checked_grype: None
                    },
                    &crate::config::NotificationRoutes::new()
                )
                .await
                .is_err()
        );
        assert_eq!(
            store.lifecycle(target, 0, 10, false).await?.1[0]
                .remediation_status
                .as_deref(),
            Some("resolved")
        );
        let declared = record(b"declaration", InventoryContext::Declared).await?;
        let declaration = store
            .record_evaluation(target, &declared, 0, b"{}", routing(), None)
            .await?;
        assert!(store.notification_deliveries(declaration).await?.is_empty());
        let regressed = record(b"regressed", InventoryContext::Deployed).await?;
        let reopened = store
            .record_evaluation(target, &regressed, 0, b"{}", routing(), None)
            .await?;
        assert_eq!(store.notification_deliveries(reopened).await?.len(), 1);
        let repeated = store
            .record_evaluation(target, &regressed, reopened, b"{}", routing(), None)
            .await?;
        assert!(store.notification_deliveries(repeated).await?.is_empty());
        drop(store);

        let store = Store::open(&path).await?;
        let results = crate::store::advisory::AdvisoryStore::from(&store)
            .remediation_history(target, occurrence, 0)
            .await?;
        assert_eq!(results["remediations"][0]["id"], resolved);
        assert_eq!(results["remediations"][0]["affected_evaluation_id"], first);
        assert_eq!(
            results["remediations"][0]["reopened_evaluation_id"],
            reopened
        );
        assert_eq!(
            results["remediations"][0]["fixed_purls"][0],
            "pkg:npm/example@1.1.0"
        );
        assert_eq!(
            store.lifecycle(target, 0, 10, false).await?.1[0]
                .remediation_status
                .as_deref(),
            Some("reopened")
        );
        let backup = directory.path().join("restored.db");
        sqlx::query("VACUUM INTO ?")
            .bind(backup.to_str().context("non-UTF-8 fixture path")?)
            .execute(&store.pool)
            .await?;
        let restored = Store::open(&backup).await?;
        assert_eq!(
            crate::store::advisory::AdvisoryStore::from(&restored)
                .remediation_history(target, occurrence, 0)
                .await?,
            results
        );
        assert_eq!(
            serde_json::to_value(restored.notification_deliveries(reopened).await?)?,
            serde_json::to_value(store.notification_deliveries(reopened).await?)?
        );
        assert_eq!(
            restored
                .inventory_for_snapshot(regressed.snapshot_id)
                .await?,
            b"regressed"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_missing_targets_and_invalid_pages() -> Result<()> {
        let store = Store::connect(SqliteConnectOptions::new().in_memory(true)).await?;
        let target = store.add_target("app", "test", None).await?.id;
        assert!(store.lifecycle(target + 1, 0, 100, false).await.is_err());
        assert!(store.lifecycle(target, -1, 100, false).await.is_err());
        assert!(store.lifecycle(target, 0, 501, false).await.is_err());
        let (report, entries) = store.lifecycle(target, 0, 100, false).await?;
        assert!(report.is_none() && entries.is_empty());
        Ok(())
    }
}
