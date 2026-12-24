use crate::input::MAX_RETRY_AFTER_SECONDS;
use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::{QueryBuilder, Sqlite, SqliteConnection};

use super::{Store, advisory::AdvisoryStore};

pub(crate) const MAX_DESTINATIONS: usize = 64;
pub(super) const MAX_ATTEMPTS: i32 = 5;
pub(super) const LEASE_SECONDS: i64 = 120;
const RETRY_START_SECONDS: u32 = 30;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NotificationKind {
    Advisory,
    VerifiedRemediation,
    PackageBehavior,
}

#[derive(Debug, sqlx::FromRow)]
pub struct DeliveryLease {
    pub id: i64,
    pub destination: String,
    pub evaluation_id: i64,
    pub target_id: i64,
    pub attempt: i32,
    pub expires_at: i64,
    pub idempotency_key: String,
    pub urgent_priority: Option<i64>,
    pub remediation_id: Option<i64>,
}

impl DeliveryLease {
    pub(crate) fn advisory_kind(&self) -> NotificationKind {
        if self.remediation_id.is_some() {
            NotificationKind::VerifiedRemediation
        } else {
            NotificationKind::Advisory
        }
    }
}

#[derive(Clone, Copy)]
pub enum DeliveryOutcome {
    Delivered,
    Retry { retry_after: Option<u32> },
    PermanentFailure,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct DeliveryStatus {
    pub id: i64,
    pub destination: String,
    pub evaluation_id: i64,
    pub target_id: i64,
    pub idempotency_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub urgent_priority: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation_id: Option<i64>,
    pub state: String,
    pub attempts: i32,
    pub queued_at: i64,
    pub next_attempt_at: Option<i64>,
    pub lease_expires_at: Option<i64>,
    pub last_attempt_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub last_outcome: Option<String>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct RemediationNotice {
    pub occurrence: i64,
    pub advisory: String,
    pub purl: String,
    pub fixed_purls: Vec<u8>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct NotificationAssessment {
    pub provider: String,
    pub evaluated_at: i64,
    pub osv_report: Option<Vec<u8>>,
}

// The evaluation lock (or SQLite write transaction) keeps this set stable
// until commit. Check the cumulative cap before returning IDs in caller order.
pub(super) fn delivery_ids(
    evaluation: i64,
    destinations: &[&str],
    deliveries: &[(impl AsRef<[u8]>, i64)],
) -> Result<Vec<i64>> {
    ensure!(
        !deliveries.is_empty(),
        "evaluation {evaluation} does not exist"
    );
    ensure!(
        deliveries.len() <= MAX_DESTINATIONS,
        "an evaluation can have at most {MAX_DESTINATIONS} notification destinations"
    );
    let ids: std::collections::BTreeMap<_, _> = deliveries
        .iter()
        .map(|(name, id)| (name.as_ref(), *id))
        .collect();
    destinations
        .iter()
        .map(|name| {
            ids.get(name.as_bytes())
                .copied()
                .context("notification destination was not persisted")
        })
        .collect()
}

impl Store {
    pub(super) async fn enqueue_notification(
        &self,
        evaluation_id: i64,
        destinations: &[String],
        now: i64,
    ) -> Result<Vec<i64>> {
        let destinations = enqueue_destinations(destinations, now)?;
        let mut transaction = self.pool.begin().await?;
        let requested = serde_json::to_string(&destinations)?;
        sqlx::query(
            "INSERT INTO notification_deliveries
                (evaluation_id, destination, queued_at, next_attempt_at)
             SELECT e.id, d.value, ?, ? FROM advisory_evaluations e
             CROSS JOIN json_each(?) d WHERE e.id = ? ORDER BY d.key
             ON CONFLICT (evaluation_id, destination) WHERE remediation_id IS NULL DO NOTHING",
        )
        .bind(now)
        .bind(now)
        .bind(requested)
        .bind(evaluation_id)
        .execute(&mut *transaction)
        .await?;
        let deliveries: Vec<(String, i64)> = sqlx::query_as(
            "SELECT destination, id FROM notification_deliveries WHERE evaluation_id = ? AND remediation_id IS NULL",
        )
        .bind(evaluation_id)
        .fetch_all(&mut *transaction)
        .await?;
        let ids = delivery_ids(evaluation_id, &destinations, &deliveries)?;
        transaction.commit().await?;
        Ok(ids)
    }

    pub(super) async fn claim_notification(
        &self,
        now: i64,
        enabled_destinations: &[String],
    ) -> Result<Option<DeliveryLease>> {
        let enabled = validate_destinations(enabled_destinations, now)?;
        let mut transaction = self.pool.begin().await?;
        // Completing or dropping a process may leave the final attempt in
        // flight. Its expired lease is terminal even if its route is disabled.
        sqlx::query(
            "UPDATE notification_deliveries
             SET state = 'failed', finished_at = lease_expires_at, lease_expires_at = NULL,
                 last_outcome = 'lease_expired'
             WHERE state = 'leased' AND attempts = ? AND lease_expires_at <= ?",
        )
        .bind(MAX_ATTEMPTS)
        .bind(now)
        .execute(&mut *transaction)
        .await?;

        if enabled.is_empty() {
            transaction.commit().await?;
            return Ok(None);
        }

        let mut claim = QueryBuilder::<Sqlite>::new(
            "UPDATE notification_deliveries SET
                 last_outcome = CASE WHEN state = 'leased' THEN 'lease_expired' ELSE last_outcome END,
                 state = 'leased', attempts = attempts + 1, last_attempt_at = ",
        );
        claim
            .push_bind(now)
            .push(", lease_expires_at = ")
            .push_bind(now + LEASE_SECONDS)
            .push(
                ", next_attempt_at = NULL WHERE id = (
                SELECT id FROM notification_deliveries WHERE ",
            );
        push_due_filter(&mut claim, now);
        claim.push(" AND destination IN (");
        let mut names = claim.separated(", ");
        for destination in enabled {
            names.push_bind(destination);
        }
        names.push_unseparated(
            ") ORDER BY coalesce(next_attempt_at, lease_expires_at), id LIMIT 1)
             RETURNING id, destination, evaluation_id, attempts AS attempt,
                lease_expires_at AS expires_at, idempotency_key, urgent_priority, remediation_id,
                (SELECT snapshots.target_id FROM advisory_evaluations AS evaluations
                 JOIN provider_scans AS scans ON scans.id = evaluations.scan_id
                 JOIN inventory_snapshots AS snapshots ON snapshots.id = scans.snapshot_id
                 WHERE evaluations.id = notification_deliveries.evaluation_id) AS target_id",
        );
        let lease = claim
            .build_query_as::<DeliveryLease>()
            .fetch_optional(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(lease)
    }

    pub(super) async fn notification_deliveries(
        &self,
        evaluation_id: i64,
    ) -> Result<Vec<DeliveryStatus>> {
        let mut transaction = self.pool.begin().await?;
        sqlx::query_scalar::<_, i64>("SELECT id FROM advisory_evaluations WHERE id = ?")
            .bind(evaluation_id)
            .fetch_optional(&mut *transaction)
            .await?
            .with_context(|| format!("evaluation {evaluation_id} does not exist"))?;
        let rows = sqlx::query_as::<_, DeliveryStatus>(
            "SELECT deliveries.*, snapshots.target_id FROM notification_deliveries AS deliveries
             JOIN advisory_evaluations AS evaluations ON evaluations.id = deliveries.evaluation_id
             JOIN provider_scans AS scans ON scans.id = evaluations.scan_id
             JOIN inventory_snapshots AS snapshots ON snapshots.id = scans.snapshot_id
             WHERE deliveries.evaluation_id = ? ORDER BY deliveries.id",
        )
        .bind(evaluation_id)
        .fetch_all(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(rows)
    }
}

// Use the same due predicate for candidate selection and the final lease check.
pub(super) fn push_due_filter<DB: sqlx::Database>(query: &mut QueryBuilder<DB>, now: i64)
where
    i32: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
    i64: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
{
    query
        .push("attempts < ")
        .push_bind(MAX_ATTEMPTS)
        .push(" AND ((state IN ('pending', 'retry_wait') AND next_attempt_at <= ")
        .push_bind(now)
        .push(") OR (state = 'leased' AND lease_expires_at <= ")
        .push_bind(now)
        .push("))");
}

fn delivery_transition(
    attempt: i32,
    now: i64,
    outcome: DeliveryOutcome,
) -> (&'static str, Option<i64>, &'static str) {
    match outcome {
        DeliveryOutcome::Delivered => ("delivered", None, "delivered"),
        DeliveryOutcome::PermanentFailure => ("failed", None, "permanent_failure"),
        DeliveryOutcome::Retry { retry_after } if attempt < MAX_ATTEMPTS => {
            let backoff = RETRY_START_SECONDS << attempt.saturating_sub(1).max(0);
            let delay = backoff.max(retry_after.unwrap_or(0).min(MAX_RETRY_AFTER_SECONDS));
            (
                "retry_wait",
                Some(now + i64::from(delay)),
                "retry_requested",
            )
        }
        DeliveryOutcome::Retry { .. } => ("failed", None, "attempts_exhausted"),
    }
}

impl AdvisoryStore<'_> {
    pub async fn enqueue_notification(
        self,
        evaluation: i64,
        destinations: &[String],
        now: i64,
    ) -> Result<Vec<i64>> {
        with_store!(
            self,
            store,
            store
                .enqueue_notification(evaluation, destinations, now)
                .await
        )
    }

    pub async fn claim_notification(
        self,
        now: i64,
        destinations: &[String],
    ) -> Result<Option<DeliveryLease>> {
        with_store!(
            self,
            store,
            store.claim_notification(now, destinations).await
        )
    }

    pub async fn complete_notification(
        self,
        kind: NotificationKind,
        lease: &DeliveryLease,
        now: i64,
        outcome: DeliveryOutcome,
    ) -> Result<Option<&'static str>> {
        validate_timestamp(now)?;
        if matches!(kind, NotificationKind::PackageBehavior)
            && now < lease.expires_at.saturating_sub(LEASE_SECONDS)
        {
            return Ok(None);
        }
        let (state, next, reason) = delivery_transition(lease.attempt, now, outcome);
        let update = match kind {
            NotificationKind::Advisory | NotificationKind::VerifiedRemediation => {
                "UPDATE notification_deliveries SET state = "
            }
            NotificationKind::PackageBehavior => "UPDATE package_behavior_deliveries SET state = ",
        };
        // Only the worker holding this exact, unexpired attempt may finish it.
        macro_rules! finish {
            ($store:expr, $key:expr) => {{
                let mut query = sqlx::QueryBuilder::new(update);
                query
                    .push_bind(state)
                    .push(", next_attempt_at = ")
                    .push_bind(next)
                    .push(", last_outcome = ")
                    .push_bind(reason)
                    .push(", finished_at = ")
                    .push_bind(next.is_none().then_some(now))
                    .push(", lease_expires_at = NULL WHERE id = ")
                    .push_bind(lease.id)
                    .push(" AND idempotency_key = ")
                    .push_bind($key)
                    .push(" AND state = 'leased' AND attempts = ")
                    .push_bind(lease.attempt)
                    .push(" AND lease_expires_at = ")
                    .push_bind(lease.expires_at)
                    .push(" AND lease_expires_at > ")
                    .push_bind(now);
                if !matches!(kind, NotificationKind::PackageBehavior) {
                    query.push(" AND last_attempt_at <= ").push_bind(now);
                }
                query.build().execute(&$store.pool).await?.rows_affected()
            }};
        }
        let changed = match self {
            Self::Sqlite(store) => finish!(store, &lease.idempotency_key),
            Self::Postgres(store) => finish!(store, &lease.idempotency_key),
            Self::Mysql(store) => finish!(store, lease.idempotency_key.as_bytes()),
        };
        Ok((changed == 1).then_some(reason))
    }

    pub async fn notification_deliveries(self, evaluation: i64) -> Result<Vec<DeliveryStatus>> {
        with_store!(self, store, store.notification_deliveries(evaluation).await)
    }

    pub(crate) async fn notification_changes(self, delivery: i64) -> Result<Option<Vec<Change>>> {
        let raw = with_store!(
            self,
            store,
            store.notification_change_report(delivery).await
        )?;
        Ok(raw.as_deref().map(serde_json::from_slice).transpose()?)
    }

    pub(crate) async fn notification_remediation(
        self,
        lease: &DeliveryLease,
    ) -> Result<RemediationNotice> {
        macro_rules! read {
            ($db:expr, $selectors:literal) => {{
                sqlx::QueryBuilder::new(concat!(
                    "SELECT ", $selectors, ", r.occurrence_id AS occurrence, r.fixed_purls
                     FROM advisory_remediations r JOIN advisory_occurrences o ON o.id = r.occurrence_id
                     WHERE r.id = "
                ))
                .push_bind(lease.remediation_id)
                .push(" AND o.target_id = ")
                .push_bind(lease.target_id)
                .build_query_as()
                .fetch_one(&$db.pool)
                .await?
            }};
        }
        Ok(match self {
            Self::Sqlite(db) => read!(db, "o.advisory_id AS advisory, o.purl"),
            Self::Postgres(db) => read!(db, "o.advisory_id AS advisory, o.purl"),
            Self::Mysql(db) => read!(
                db,
                "CONVERT(o.advisory_id USING utf8mb4) AS advisory, CONVERT(o.purl USING utf8mb4) AS purl"
            ),
        })
    }

    pub(crate) async fn notification_assessment(
        self,
        target: i64,
        evaluation: i64,
        include_osv_report: bool,
    ) -> Result<Option<NotificationAssessment>> {
        macro_rules! read {
            ($db:expr, $provider:literal, $date:literal) => {
                sqlx::QueryBuilder::new(concat!(
                    "SELECT ",
                    $provider,
                    " AS provider, ",
                    $date,
                    " AS evaluated_at, "
                ))
                .push(if include_osv_report {
                    "CASE WHEN s.provider = 'OSV' THEN e.report END AS osv_report"
                } else {
                    "NULL AS osv_report"
                })
                .push(
                    " FROM advisory_evaluations e
                     JOIN provider_scans s ON s.id = e.scan_id
                     JOIN inventory_snapshots i ON i.id = s.snapshot_id
                     WHERE e.id = ",
                )
                .push_bind(evaluation)
                .push(" AND i.target_id = ")
                .push_bind(target)
                .build_query_as()
                .fetch_optional(&$db.pool)
                .await?
            };
        }
        Ok(match self {
            Self::Sqlite(db) => read!(db, "s.provider", "unixepoch(e.evaluated_at)"),
            Self::Postgres(db) => read!(
                db,
                "s.provider",
                "floor(extract(epoch FROM e.evaluated_at::timestamptz))::bigint"
            ),
            Self::Mysql(db) => read!(
                db,
                "CONVERT(s.provider USING utf8mb4)",
                "CAST(floor(UNIX_TIMESTAMP(e.evaluated_at)) AS SIGNED)"
            ),
        })
    }
}

pub(super) mod changes;

pub(crate) use changes::{Change, Reason};

macro_rules! change_report_access {
    ($store:ty, $parameter:literal) => {
        impl $store {
            pub(in crate::store) async fn notification_change_report(
                &self,
                delivery: i64,
            ) -> Result<Option<Vec<u8>>> {
                Ok(sqlx::query_scalar(concat!(
                    "SELECT change_report FROM notification_deliveries WHERE id = ",
                    $parameter
                ))
                .bind(delivery)
                .fetch_one(&self.pool)
                .await?)
            }
        }
    };
}
pub(super) use change_report_access;
change_report_access!(Store, "?");

mod routing;
pub(super) use routing::{change_routing, remediation_routing};

remediation_routing!(Sqlite, SqliteConnection, std::convert::identity);

change_routing!(
    Sqlite,
    SqliteConnection,
    std::convert::identity,
    "occurrence.advisory_id, occurrence.purl",
    "unixepoch()",
    " ON CONFLICT (target_id, destination, selector_digest) DO UPDATE SET report = excluded.report",
    " ON CONFLICT (occurrence_id, destination) DO UPDATE SET urgent_priority = excluded.urgent_priority"
);

pub(crate) fn is_destination_name(destination: &str) -> bool {
    destination.len() <= 64
        && destination
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && destination
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub(super) fn enqueue_destinations(destinations: &[String], now: i64) -> Result<Vec<&str>> {
    let destinations = validate_destinations(destinations, now)?;
    ensure!(
        !destinations.is_empty(),
        "at least one notification destination is required"
    );
    Ok(destinations)
}

pub(super) fn validate_destinations(destinations: &[String], now: i64) -> Result<Vec<&str>> {
    validate_timestamp(now)?;
    ensure!(
        destinations.len() <= MAX_DESTINATIONS,
        "notification destination list exceeds {MAX_DESTINATIONS} entries"
    );
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for (index, name) in destinations.iter().map(String::as_str).enumerate() {
        ensure!(
            is_destination_name(name),
            "invalid notification destination at position {}",
            index + 1
        );
        if seen.insert(name) {
            unique.push(name);
        }
    }
    Ok(unique)
}

pub(super) fn validate_timestamp(now: i64) -> Result<()> {
    ensure!(
        (0..=i64::MAX - i64::from(MAX_RETRY_AFTER_SECONDS)).contains(&now),
        "notification delivery time is outside the supported Unix timestamp range"
    );
    Ok(())
}

#[cfg(test)]
pub(super) async fn claim_and_schedule_retry(
    store: AdvisoryStore<'_>,
    evaluation: i64,
) -> Result<(i64, DeliveryLease)> {
    let rows = store.notification_deliveries(evaluation).await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].destination, "security");
    assert_eq!(rows[0].urgent_priority, Some(1));
    schedule_delivery_retry(store, &rows[0]).await
}

#[cfg(test)]
pub(super) async fn schedule_delivery_retry(
    store: AdvisoryStore<'_>,
    delivery: &DeliveryStatus,
) -> Result<(i64, DeliveryLease)> {
    let now = delivery.queued_at;
    let destinations = std::slice::from_ref(&delivery.destination);
    let (a, b) = tokio::join!(
        store.claim_notification(now, destinations),
        store.claim_notification(now, destinations),
    );
    let (a, b) = (a?, b?);
    assert_ne!(a.is_some(), b.is_some());
    let mut claim = a.or(b).unwrap();
    assert_eq!(claim.id, delivery.id);
    assert_eq!(claim.evaluation_id, delivery.evaluation_id);
    assert_eq!(claim.remediation_id, delivery.remediation_id);
    assert_eq!(claim.destination, delivery.destination);
    // A mismatched key must leave the real lease available for its retry.
    let key = std::mem::replace(&mut claim.idempotency_key, "wrong-key".into());
    assert!(
        store
            .complete_notification(
                claim.advisory_kind(),
                &claim,
                now + 1,
                DeliveryOutcome::Delivered
            )
            .await?
            .is_none()
    );
    claim.idempotency_key = key;
    assert!(
        store
            .complete_notification(
                claim.advisory_kind(),
                &claim,
                now + 1,
                DeliveryOutcome::Retry {
                    retry_after: Some(121)
                }
            )
            .await?
            .is_some()
    );
    Ok((now, claim))
}

#[cfg(test)]
pub(super) async fn verify_reopened_retry(
    store: AdvisoryStore<'_>,
    now: i64,
    claim: &DeliveryLease,
) -> Result<()> {
    let destinations = std::slice::from_ref(&claim.destination);
    assert!(
        store
            .claim_notification(now + 121, destinations)
            .await?
            .is_none()
    );
    let retry = store
        .claim_notification(now + 122, destinations)
        .await?
        .unwrap();
    assert_eq!(retry.idempotency_key, claim.idempotency_key);
    assert_eq!(retry.id, claim.id);
    assert_eq!(retry.remediation_id, claim.remediation_id);
    assert_eq!(retry.attempt, 2);
    assert!(
        store
            .complete_notification(
                claim.advisory_kind(),
                claim,
                now + 123,
                DeliveryOutcome::Delivered
            )
            .await?
            .is_none()
    );
    assert!(
        store
            .complete_notification(
                retry.advisory_kind(),
                &retry,
                now + 123,
                DeliveryOutcome::Delivered
            )
            .await?
            .is_some()
    );
    assert_eq!(
        store
            .notification_deliveries(claim.evaluation_id)
            .await?
            .into_iter()
            .find(|delivery| delivery.id == claim.id)
            .unwrap()
            .state,
        "delivered"
    );

    Ok(())
}

#[cfg(test)]
pub(super) async fn verify_osv_material_changes(
    store: AdvisoryStore<'_>,
    target: i64,
) -> Result<()> {
    use crate::store::{
        InventoryContext, InventoryOrigin,
        lifecycle::{EvaluationEvidence, OccurrenceUpdate, RoutingEvidence},
    };
    use serde_json::json;

    store
        .assign_owner(target, "material-change-fixture")
        .await?;
    let snapshot = store
        .import_inventory(
            target,
            b"material change inventory",
            2,
            InventoryOrigin::Import,
            InventoryContext::Declared,
        )
        .await?;
    let routes = toml::from_str("[material-change-fixture]\np1 = ['material-fixture']")?;
    let purls = ["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"];
    let advisory = "ADV-1";
    let matches = purls.map(|purl| OccurrenceUpdate {
        purl,
        advisory_id: advisory,
        withdrawn: false,
    });
    let priorities = std::collections::BTreeMap::from([(
        advisory,
        std::collections::BTreeMap::from([(purls[0], 1), (purls[1], 1)]),
    )]);
    let mut previous_scan = None;
    for (severity, fix, revision, expected, count) in [
        (7.0, None, "revision-a", Reason::Discovered, 2),
        (7.0, None, "revision-a", Reason::Discovered, 0),
        (8.0, None, "revision-a", Reason::SeverityChanged, 1),
        (8.0, Some("2.0.0"), "revision-a", Reason::FixAvailable, 0),
        (8.0, Some("2.0.0"), "revision-b", Reason::FixAvailable, 1),
        (8.0, Some("2.0.0"), "revision-b", Reason::FixAvailable, 0),
    ] {
        let raw = serde_json::to_vec(&json!({"provider_report": {"findings": purls.map(|purl| {
            json!({"purl":purl, "id":advisory, "modified":revision})
        })}}))?;
        let scan = store
            .record_osv_scan(&snapshot, previous_scan, &raw, None)
            .await?;
        previous_scan = Some(scan);
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let fixes = fix.map_or_else(|| json!({}), |version| json!({"pkg:npm/a":version}));
        let report = serde_json::to_vec(&json!({"advisories":[{
            "advisory":{"id":advisory,"modified":if fix.is_some() {"revision-b"} else {"revision-a"},
                        "published_fixes":fixes},
            "assessment":{"cvss":7.0},
            "package_assessments":{"pkg:npm/a":{"cvss":severity}},
        }]}))?;
        let evaluation = store
            .record_evaluation(
                target,
                &scan,
                0,
                &report,
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: &matches,
                    queried_purls: None,
                    routing: Some(RoutingEvidence {
                        routes: &routes,
                        priorities: Some(&priorities),
                    }),
                },
                None,
            )
            .await?;
        let deliveries = store.notification_deliveries(evaluation).await?;
        if count == 0 {
            assert!(deliveries.is_empty());
        } else {
            assert_eq!(deliveries.len(), 1);
            assert_eq!(deliveries[0].urgent_priority, Some(1));
            let changes = store.notification_changes(deliveries[0].id).await?.unwrap();
            assert_eq!(changes.len(), count);
            assert!(
                changes
                    .iter()
                    .all(|change| change.reasons == BTreeSet::from([expected]))
            );
            if count == 1 {
                assert_eq!(changes[0].purl.as_deref(), Some(purls[0]));
            }
        }
    }
    let cve = "CVE-2099-1111";
    let ghsa = "GHSA-2222-3333-4444";
    let affected = [purls[0], "pkg:npm/a@1.0.1"];
    let matches = [(affected[0], cve), (affected[0], ghsa), (affected[1], cve)];
    let raw = serde_json::to_vec(&json!({
        "provider_report": {"findings": matches.map(|(purl, id)| {
            json!({"purl":purl,"id":id,"modified":"revision-c"})
        })}
    }))?;
    let scan_id = store
        .record_osv_scan(&snapshot, previous_scan, &raw, None)
        .await?;
    let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
    assert_eq!(scan.id, scan_id);
    let updates = matches.map(|(purl, advisory_id)| OccurrenceUpdate {
        purl,
        advisory_id,
        withdrawn: false,
    });
    let priorities = std::collections::BTreeMap::from([
        (
            cve,
            std::collections::BTreeMap::from([(affected[0], 1), (affected[1], 1)]),
        ),
        (ghsa, std::collections::BTreeMap::from([(affected[0], 1)])),
    ]);
    let report = serde_json::to_vec(&json!({"advisories":[
        {"advisory":{"id":cve,"aliases":[ghsa],"modified":"revision-c"},"assessment":{"cvss":7.5}},
        {"advisory":{"id":ghsa,"aliases":[cve],"modified":"revision-c"},"assessment":{"cvss":7.5}}
    ]}))?;
    let evaluation = store
        .record_evaluation(
            target,
            &scan,
            0,
            &report,
            EvaluationEvidence {
                grype_rollbacks: &[],
                matches: &updates,
                queried_purls: None,
                routing: Some(RoutingEvidence {
                    routes: &routes,
                    priorities: Some(&priorities),
                }),
            },
            None,
        )
        .await?;
    let deliveries = store.notification_deliveries(evaluation).await?;
    assert_eq!(deliveries.len(), 1);
    let changes = store.notification_changes(deliveries[0].id).await?.unwrap();
    assert_eq!(
        changes.len(),
        2,
        "one disclosure per exact affected version"
    );
    assert_eq!(
        changes
            .iter()
            .map(|change| 1 + change.related_advisories.len())
            .sum::<usize>(),
        3
    );
    assert!(changes.iter().any(|change| {
        change.purl.as_deref() == Some(affected[0]) && change.related_advisories.len() == 1
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin};

    fn names(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[tokio::test]
    async fn sqlite_outbox_material_changes_and_quiet_repeats() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let db = Store::open(&directory.path().join("ase.db")).await?;
        let target = db
            .add_target("material change fixture", "fixture", None)
            .await?
            .id;
        verify_osv_material_changes((&db).into(), target).await
    }

    async fn evaluation(store: &Store) -> Result<(i64, i64)> {
        let target = store.add_target("Example app", "test", None).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let scan = store.record_scan(&snapshot, "OSV", b"scan").await?;
        let evaluation = sqlx::query_scalar(
            "INSERT INTO advisory_evaluations (scan_id, report) VALUES (?, ?) RETURNING id",
        )
        .bind(scan)
        .bind(b"{}".as_slice())
        .fetch_one(&store.pool)
        .await?;
        Ok((target, evaluation))
    }

    #[tokio::test]
    async fn ticket_selection_uses_target_destination_and_cursor() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("ase.db")).await?;
        let (target, evaluation) = evaluation(&store).await?;
        let insert = "INSERT INTO advisory_occurrences
            (target_id, provider, purl, advisory_id, state,
             first_evaluation_id, last_match_evaluation_id, state_evaluation_id)
            VALUES (?, 'OSV', 'pkg:npm/example@1', ?, 'observed', ?, ?, ?) RETURNING id";
        let mut ids = Vec::new();
        for (advisory, destination, priority) in [
            ("TEST-1", "ticketing", 2),
            ("TEST-2", "other", 1),
            ("TEST-3", "ticketing", 1),
        ] {
            let id: i64 = sqlx::query_scalar(insert)
                .bind(target)
                .bind(advisory)
                .bind(evaluation)
                .bind(evaluation)
                .bind(evaluation)
                .fetch_one(&store.pool)
                .await?;
            sqlx::query("INSERT INTO notification_watermarks VALUES (?, ?, ?)")
                .bind(id)
                .bind(destination)
                .bind(priority)
                .execute(&store.pool)
                .await?;
            ids.push(id);
        }
        let advisory = AdvisoryStore::from(&store);
        for (after, limit, expected, rank) in [(0, 1, ids[0], 2), (ids[0], 100, ids[2], 1)] {
            let rows = advisory
                .routed_occurrences(target, "ticketing", after, limit)
                .await?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].occurrence.id, expected);
            assert_eq!(rows[0].urgent_priority, rank);
            let (_, lifecycle) = advisory.lifecycle(target, expected - 1, 1, false).await?;
            assert_eq!(
                serde_json::to_value(&rows[0].occurrence)?,
                serde_json::to_value(&lifecycle[0])?
            );
        }
        assert!(
            advisory
                .routed_occurrences(target + 1, "ticketing", 0, 100)
                .await?
                .is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn routing_migration_preserves_an_existing_retry() -> Result<()> {
        use std::borrow::Cow;

        use sqlx::migrate::Migrator;
        use sqlx::sqlite::SqlitePoolOptions;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("upgrade.db");
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new().connect_with(options).await?;
        Migrator {
            migrations: Cow::Owned(
                super::super::MIGRATOR
                    .iter()
                    .filter(|migration| migration.version <= 7)
                    .cloned()
                    .collect(),
            ),
            ..Migrator::DEFAULT
        }
        .run(&pool)
        .await?;
        sqlx::raw_sql(
            "INSERT INTO targets(id, name, source) VALUES (1, 'Example app', 'test');
             INSERT INTO inventory_snapshots(id, target_id, digest, raw, component_count)
               VALUES (1, 1, zeroblob(32), X'7B7D', 0);
             INSERT INTO inventory_observations(id, snapshot_id, origin, context)
               VALUES (1, 1, 'import', 'declared');
             INSERT INTO inventory_heads(target_id, digest, observation_id) VALUES (1, zeroblob(32), 1);
             INSERT INTO provider_scans(id, snapshot_id, observation_id, provider, report)
               VALUES (1, 1, 1, 'OSV', X'7B7D');
             INSERT INTO advisory_evaluations(id, scan_id, report) VALUES (1, 1, X'7B7D');
             INSERT INTO notification_deliveries(evaluation_id, destination, queued_at, next_attempt_at)
               VALUES (1, 'operations', 100, 100);",
        )
        .execute(&pool)
        .await?;
        let destinations = names(&["operations"]);
        // Read the v0007 lease fields without the new priority column.
        let lease = sqlx::query_as::<_, (i64, String)>(
            "UPDATE notification_deliveries
             SET state = 'retry_wait', attempts = 1, last_attempt_at = 100,
                 next_attempt_at = 130, last_outcome = 'retry_requested'
             RETURNING id, idempotency_key",
        )
        .fetch_one(&pool)
        .await?;
        pool.close().await;

        let upgraded = Store::open(&path).await?;
        assert!(
            upgraded
                .claim_notification(129, &destinations)
                .await?
                .is_none()
        );
        let retry = upgraded
            .claim_notification(130, &destinations)
            .await?
            .unwrap();
        assert_eq!((retry.id, retry.idempotency_key), lease);
        assert_eq!(retry.attempt, 2);
        assert_eq!(retry.urgent_priority, None);
        Ok(())
    }

    #[tokio::test]
    async fn validates_enqueue_and_preserves_existing_publication_rows() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("notifications.db")).await?;
        let (target, evaluation) = evaluation(&store).await?;
        assert!(
            store
                .enqueue_notification(evaluation + 1, &names(&["team-a"]), 100)
                .await
                .is_err()
        );
        assert!(store.notification_deliveries(evaluation + 1).await.is_err());
        assert!(
            store
                .enqueue_notification(evaluation, &names(&["team-a", "https://sample.test"]), 100)
                .await
                .is_err()
        );
        assert!(store.notification_deliveries(evaluation).await?.is_empty());

        let destinations = names(&["team-b", "team-a", "team-b"]);
        let ids = store
            .enqueue_notification(evaluation, &destinations, 100)
            .await?;
        assert_eq!(ids.len(), 2);
        let lease = store.claim_notification(100, &destinations).await?.unwrap();
        assert_eq!(lease.target_id, target);
        assert_eq!(lease.destination, "team-b");
        assert!(
            AdvisoryStore::from(&store)
                .complete_notification(
                    NotificationKind::Advisory,
                    &lease,
                    101,
                    DeliveryOutcome::Delivered
                )
                .await?
                .is_some()
        );
        assert_eq!(
            store
                .enqueue_notification(evaluation, &destinations, 200)
                .await?,
            ids
        );
        let deliveries = store.notification_deliveries(evaluation).await?;
        assert_ne!(deliveries[0].idempotency_key, deliveries[1].idempotency_key);
        assert_eq!(deliveries[0].idempotency_key, lease.idempotency_key);
        assert_eq!(deliveries[0].state, "delivered");
        assert_eq!(deliveries[0].finished_at, Some(101));
        assert_eq!(deliveries[1].state, "pending");
        assert_eq!(deliveries[1].next_attempt_at, Some(100));
        assert_eq!(
            store
                .enqueue_notification(evaluation, &names(&["team-a", "team-b"]), 201)
                .await?,
            [ids[1], ids[0]]
        );
        let routes: Vec<_> = (0..super::MAX_DESTINATIONS)
            .map(|i| format!("route-{i}"))
            .collect();
        assert!(
            store
                .enqueue_notification(evaluation, &routes, 202)
                .await
                .is_err()
        );
        assert_eq!(store.notification_deliveries(evaluation).await?.len(), 2);
        let remaining = &routes[..super::MAX_DESTINATIONS - 2];
        assert_eq!(
            store
                .enqueue_notification(evaluation, remaining, 203)
                .await?
                .len(),
            remaining.len()
        );
        Ok(())
    }

    #[tokio::test]
    async fn retries_only_the_failed_route_after_reopening() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("notifications.db");
        let store = Store::open(&path).await?;
        let (_, evaluation) = evaluation(&store).await?;
        let all = names(&["team-a", "team-b"]);
        store.enqueue_notification(evaluation, &all, 100).await?;
        assert!(
            store
                .claim_notification(100, &names(&["disabled"]))
                .await?
                .is_none()
        );
        let a = store.claim_notification(100, &all).await?.unwrap();
        let b = store.claim_notification(100, &all).await?.unwrap();
        assert!(
            AdvisoryStore::from(&store)
                .complete_notification(
                    NotificationKind::Advisory,
                    &a,
                    101,
                    DeliveryOutcome::Delivered
                )
                .await?
                .is_some()
        );
        assert!(
            AdvisoryStore::from(&store)
                .complete_notification(
                    NotificationKind::Advisory,
                    &b,
                    101,
                    DeliveryOutcome::Retry {
                        retry_after: Some(7_200)
                    }
                )
                .await?
                .is_some()
        );
        store.pool.close().await;

        let reopened = Store::open(&path).await?;
        assert!(reopened.claim_notification(3_700, &all).await?.is_none());
        let retry = reopened.claim_notification(3_701, &all).await?.unwrap();
        assert_eq!(retry.destination, "team-b");
        assert_eq!(retry.attempt, 2);
        assert_eq!(retry.idempotency_key, b.idempotency_key);
        assert!(
            AdvisoryStore::from(&reopened)
                .complete_notification(
                    NotificationKind::Advisory,
                    &b,
                    3_702,
                    DeliveryOutcome::Delivered
                )
                .await?
                .is_none()
        );
        assert!(
            AdvisoryStore::from(&reopened)
                .complete_notification(
                    NotificationKind::Advisory,
                    &retry,
                    3_702,
                    DeliveryOutcome::PermanentFailure
                )
                .await?
                .is_some()
        );
        let rows = reopened.notification_deliveries(evaluation).await?;
        assert_eq!(rows[0].last_outcome.as_deref(), Some("delivered"));
        assert_eq!(rows[1].last_outcome.as_deref(), Some("permanent_failure"));
        assert!(reopened.claim_notification(4_000, &all).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn fences_competing_workers_and_marks_an_expired_final_lease_terminal() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("notifications.db");
        let left = Store::open(&path).await?;
        let right = Store::open(&path).await?;
        let (_, evaluation) = evaluation(&left).await?;
        let destinations = names(&["team-a"]);
        left.enqueue_notification(evaluation, &destinations, 100)
            .await?;
        let (a, b) = tokio::join!(
            left.claim_notification(100, &destinations),
            right.claim_notification(100, &destinations)
        );
        let (a, b) = (a?, b?);
        assert_ne!(a.is_some(), b.is_some());
        let mut lease = a.or(b).unwrap();
        while lease.attempt < MAX_ATTEMPTS {
            let now = lease.expires_at;
            let replacement = right.claim_notification(now, &destinations).await?.unwrap();
            assert!(
                AdvisoryStore::from(&left)
                    .complete_notification(
                        NotificationKind::Advisory,
                        &lease,
                        now,
                        DeliveryOutcome::Delivered
                    )
                    .await?
                    .is_none()
            );
            assert_eq!(replacement.attempt, lease.attempt + 1);
            assert_eq!(replacement.idempotency_key, lease.idempotency_key);
            lease = replacement;
        }
        assert!(
            left.claim_notification(lease.expires_at, &[])
                .await?
                .is_none()
        );
        let statuses = right.notification_deliveries(evaluation).await?;
        assert_eq!(statuses[0].state, "failed");
        assert_eq!(statuses[0].finished_at, Some(lease.expires_at));
        assert_eq!(statuses[0].last_outcome.as_deref(), Some("lease_expired"));
        assert!(
            right
                .claim_notification(lease.expires_at + 1, &destinations)
                .await?
                .is_none()
        );
        Ok(())
    }
}
