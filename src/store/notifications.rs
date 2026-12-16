use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::{QueryBuilder, Sqlite, SqliteConnection};

use super::lifecycle::RoutingEvidence;

use super::{Store, advisory::AdvisoryStore};

pub(crate) const MAX_DESTINATIONS: usize = 64;
pub(super) const MAX_ATTEMPTS: i32 = 5;
pub(super) const LEASE_SECONDS: i64 = 120;
const RETRY_START_SECONDS: u32 = 30;
pub(crate) const MAX_RETRY_AFTER_SECONDS: u32 = 3_600;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NotificationKind {
    Advisory,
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
    pub state: String,
    pub attempts: i32,
    pub queued_at: i64,
    pub next_attempt_at: Option<i64>,
    pub lease_expires_at: Option<i64>,
    pub last_attempt_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub last_outcome: Option<String>,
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
             ON CONFLICT (evaluation_id, destination) DO NOTHING",
        )
        .bind(now)
        .bind(now)
        .bind(requested)
        .bind(evaluation_id)
        .execute(&mut *transaction)
        .await?;
        let deliveries: Vec<(String, i64)> = sqlx::query_as(
            "SELECT destination, id FROM notification_deliveries WHERE evaluation_id = ?",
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
                lease_expires_at AS expires_at, idempotency_key, urgent_priority,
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
            NotificationKind::Advisory => "UPDATE notification_deliveries SET state = ",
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
                if matches!(kind, NotificationKind::Advisory) {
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
}

macro_rules! queue_grype_summary {
    ($connection:expr, $evaluation:expr, $destinations:expr, $encode:expr) => {{
        let destinations: std::collections::BTreeSet<_> =
            $destinations.iter().map(String::as_str).collect();
        if !destinations.is_empty() {
            let now = crate::runtime::unix_seconds()?;
            let mut query = sqlx::QueryBuilder::new(
                "INSERT INTO notification_deliveries
                    (evaluation_id, destination, queued_at, next_attempt_at) ",
            );
            query.push_values(destinations, |mut row, destination| {
                row.push_bind($evaluation)
                    .push_bind($encode(destination))
                    .push_bind(now)
                    .push_bind(now);
            });
            query.build().execute(&mut *$connection).await?;
        }
        Ok(())
    }};
}
pub(super) use queue_grype_summary;

pub(super) async fn route_evaluation(
    connection: &mut SqliteConnection,
    target: i64,
    evaluation: i64,
    routing: RoutingEvidence<'_>,
) -> Result<()> {
    let owner: Option<String> = sqlx::query_scalar("SELECT owner FROM targets WHERE id = ?")
        .bind(target)
        .fetch_one(&mut *connection)
        .await?;
    let Some(route) = owner.as_deref().and_then(|name| routing.routes.get(name)) else {
        return Ok(());
    };
    let Some(priorities) = routing.priorities else {
        return queue_grype_summary!(
            connection,
            evaluation,
            route.grype_summary,
            std::convert::identity
        );
    };
    let priorities = serde_json::to_string(priorities)?;
    for (destination, threshold) in route.thresholds() {
        let advanced = sqlx::query_scalar::<_, i64>(
            "INSERT INTO notification_watermarks (occurrence_id, destination, urgent_priority)
             SELECT occurrence.id, ?, ranks.value
             FROM advisory_occurrences AS occurrence
             JOIN json_each(?) AS packages ON packages.key = occurrence.advisory_id
             JOIN json_each(packages.value) AS ranks ON ranks.key = occurrence.purl
             WHERE occurrence.last_match_evaluation_id = ? AND occurrence.state = 'observed'
               AND ranks.value >= ?
               AND NOT EXISTS (
                   SELECT 1 FROM advisory_exceptions AS exception
                   WHERE exception.occurrence_id = occurrence.id
                     AND exception.revoked_at IS NULL AND exception.expires_at > unixepoch()
               )
             ON CONFLICT (occurrence_id, destination) DO UPDATE SET
                 urgent_priority = excluded.urgent_priority
                 WHERE excluded.urgent_priority > notification_watermarks.urgent_priority
             RETURNING urgent_priority",
        )
        .bind(destination)
        .bind(&priorities)
        .bind(evaluation)
        .bind(threshold)
        .fetch_all(&mut *connection)
        .await?;
        if let Some(highest) = advanced.into_iter().max() {
            sqlx::query(
                "INSERT INTO notification_deliveries
                     (evaluation_id, destination, queued_at, next_attempt_at, urgent_priority)
                 VALUES (?, ?, unixepoch(), unixepoch(), ?)",
            )
            .bind(evaluation)
            .bind(destination)
            .bind(highest)
            .execute(&mut *connection)
            .await?;
        }
    }
    Ok(())
}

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
    let now = rows[0].queued_at;
    let destinations = vec!["security".to_owned()];
    let (a, b) = tokio::join!(
        store.claim_notification(now, &destinations),
        store.claim_notification(now, &destinations),
    );
    let (a, b) = (a?, b?);
    assert_ne!(a.is_some(), b.is_some());
    let mut claim = a.or(b).unwrap();
    assert_eq!(claim.evaluation_id, evaluation);
    assert_eq!(claim.destination, "security");
    // A mismatched key must leave the real lease available for its retry.
    let key = std::mem::replace(&mut claim.idempotency_key, "wrong-key".into());
    assert!(
        store
            .complete_notification(
                NotificationKind::Advisory,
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
                NotificationKind::Advisory,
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
    assert_eq!(retry.attempt, 2);
    assert!(
        store
            .complete_notification(
                NotificationKind::Advisory,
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
                NotificationKind::Advisory,
                &retry,
                now + 123,
                DeliveryOutcome::Delivered
            )
            .await?
            .is_some()
    );
    assert_eq!(
        store.notification_deliveries(claim.evaluation_id).await?[0].state,
        "delivered"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin};

    fn names(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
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
