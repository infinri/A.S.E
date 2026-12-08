use anyhow::{Context, Result, ensure};
use sqlx::{MySql, MySqlConnection, QueryBuilder};

use super::MysqlInventory;
use crate::store::{
    lifecycle::RoutingEvidence,
    notifications::{
        DeliveryLease, DeliveryOutcome, DeliveryStatus, LEASE_SECONDS, MAX_ATTEMPTS,
        MAX_DESTINATIONS, delivery_transition, validate_destinations, validate_timestamp,
    },
};

impl MysqlInventory {
    pub async fn enqueue_notification(
        &self,
        evaluation: i64,
        destinations: &[String],
        now: i64,
    ) -> Result<Vec<i64>> {
        validate_timestamp(now)?;
        let destinations = validate_destinations(destinations)?;
        ensure!(
            !destinations.is_empty(),
            "at least one notification destination is required"
        );
        let mut transaction = self.pool.begin().await?;
        // Concurrent manual enqueues must see previously committed additions
        // before applying the per-evaluation destination limit.
        sqlx::query_scalar::<_, i64>("SELECT id FROM advisory_evaluations WHERE id = ? FOR UPDATE")
            .bind(evaluation)
            .fetch_optional(&mut *transaction)
            .await?
            .with_context(|| format!("evaluation {evaluation} does not exist"))?;
        let mut insert = QueryBuilder::<MySql>::new(
            "INSERT INTO notification_deliveries (evaluation_id, destination, queued_at, next_attempt_at) ",
        );
        insert.push_values(&destinations, |mut row, destination| {
            row.push_bind(evaluation)
                .push_bind(destination.as_bytes())
                .push_bind(now)
                .push_bind(now);
        });
        insert.push(" ON DUPLICATE KEY UPDATE id = id");
        insert.build().execute(&mut *transaction).await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM notification_deliveries WHERE evaluation_id = ?",
        )
        .bind(evaluation)
        .fetch_one(&mut *transaction)
        .await?;
        ensure!(
            count <= MAX_DESTINATIONS as i64,
            "an evaluation can have at most {MAX_DESTINATIONS} notification destinations"
        );
        let deliveries: Vec<(Vec<u8>, i64)> = sqlx::query_as(
            "SELECT destination, id FROM notification_deliveries WHERE evaluation_id = ?",
        )
        .bind(evaluation)
        .fetch_all(&mut *transaction)
        .await?;
        let mut ids = Vec::with_capacity(destinations.len());
        for destination in destinations {
            let id = deliveries
                .iter()
                .find(|(name, _)| name == destination.as_bytes())
                .map(|(_, id)| *id)
                .context("notification destination was not persisted")?;
            ids.push(id);
        }
        transaction.commit().await?;
        Ok(ids)
    }

    pub async fn claim_notification(
        &self,
        now: i64,
        destinations: &[String],
    ) -> Result<Option<DeliveryLease>> {
        validate_timestamp(now)?;
        let destinations = validate_destinations(destinations)?;
        self.retire_expired_notifications(now).await?;
        if destinations.is_empty() {
            return Ok(None);
        }

        let mut transaction = self.pool.begin().await?;
        // Select a bounded set without locking. MariaDB can lock rows visited
        // by a filtered locking scan even when it excludes their destinations.
        let mut candidates = QueryBuilder::<MySql>::new(
            "SELECT id FROM notification_deliveries WHERE destination IN (",
        );
        let mut values = candidates.separated(", ");
        for destination in destinations {
            values.push_bind(destination.as_bytes());
        }
        values.push_unseparated(")");
        push_due_filter(&mut candidates, now);
        candidates.push(" ORDER BY coalesce(next_attempt_at, lease_expires_at), id LIMIT 32");
        let candidates = candidates
            .build_query_scalar::<i64>()
            .fetch_all(&mut *transaction)
            .await?;
        if candidates.is_empty() {
            transaction.commit().await?;
            return Ok(None);
        }

        // Lock by primary key and recheck eligibility after concurrent changes.
        let mut select = QueryBuilder::<MySql>::new(
            "SELECT id FROM notification_deliveries FORCE INDEX (PRIMARY) WHERE id IN (",
        );
        let mut values = select.separated(", ");
        for id in candidates {
            values.push_bind(id);
        }
        values.push_unseparated(")");
        push_due_filter(&mut select, now);
        select.push(" ORDER BY coalesce(next_attempt_at, lease_expires_at), id LIMIT 1 FOR UPDATE SKIP LOCKED");
        let selected = select
            .build_query_scalar::<i64>()
            .fetch_optional(&mut *transaction)
            .await?;
        let Some(id) = selected else {
            transaction.commit().await?;
            return Ok(None);
        };
        sqlx::query(
            "UPDATE notification_deliveries SET
                 last_outcome = CASE WHEN state = 'leased' THEN 'lease_expired' ELSE last_outcome END,
                 state = 'leased', attempts = attempts + 1, last_attempt_at = ?,
                 lease_expires_at = ?, next_attempt_at = NULL WHERE id = ?",
        ).bind(now).bind(now + LEASE_SECONDS).bind(id).execute(&mut *transaction).await?;
        let lease = sqlx::query_as(
            "SELECT delivery.id, CONVERT(delivery.destination USING utf8mb4) AS destination,
                    delivery.evaluation_id, snapshot.target_id, delivery.attempts AS attempt,
                    delivery.lease_expires_at AS expires_at,
                    CONVERT(delivery.idempotency_key USING utf8mb4) AS idempotency_key,
                    delivery.urgent_priority
             FROM notification_deliveries AS delivery
             JOIN advisory_evaluations AS evaluation ON evaluation.id = delivery.evaluation_id
             JOIN provider_scans AS scan ON scan.id = evaluation.scan_id
             JOIN inventory_snapshots AS snapshot ON snapshot.id = scan.snapshot_id
             WHERE delivery.id = ?",
        )
        .bind(id)
        .fetch_one(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(Some(lease))
    }

    async fn retire_expired_notifications(&self, now: i64) -> Result<()> {
        let retired = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM notification_deliveries
             WHERE state = 'leased' AND attempts = ? AND lease_expires_at <= ?
             ORDER BY lease_expires_at, id LIMIT 512",
        )
        .bind(MAX_ATTEMPTS)
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        if retired.is_empty() {
            return Ok(());
        }

        // Retire in a separate commit so final-lease maintenance cannot hold
        // locks while another worker claims a different delivery.
        let mut update = QueryBuilder::<MySql>::new(
            "UPDATE notification_deliveries FORCE INDEX (PRIMARY)
             SET state = 'failed', finished_at = lease_expires_at,
                 lease_expires_at = NULL, last_outcome = 'lease_expired'
             WHERE id IN (",
        );
        let mut values = update.separated(", ");
        for id in retired {
            values.push_bind(id);
        }
        values.push_unseparated(") AND state = 'leased' AND attempts = ");
        update
            .push_bind(MAX_ATTEMPTS)
            .push(" AND lease_expires_at <= ")
            .push_bind(now)
            .push(" ORDER BY id");
        update.build().execute(&self.pool).await?;
        Ok(())
    }

    pub async fn complete_notification(
        &self,
        lease: &DeliveryLease,
        now: i64,
        outcome: DeliveryOutcome,
    ) -> Result<bool> {
        validate_timestamp(now)?;
        let (state, next, reason) = delivery_transition(lease.attempt, now, outcome);
        let changed = sqlx::query(
            "UPDATE notification_deliveries
             SET state = ?, next_attempt_at = ?, last_outcome = ?,
                 finished_at = ?, lease_expires_at = NULL
             WHERE id = ? AND idempotency_key = ? AND state = 'leased' AND attempts = ?
               AND lease_expires_at = ? AND lease_expires_at > ? AND last_attempt_at <= ?",
        )
        .bind(state)
        .bind(next)
        .bind(reason)
        .bind(next.is_none().then_some(now))
        .bind(lease.id)
        .bind(lease.idempotency_key.as_bytes())
        .bind(lease.attempt)
        .bind(lease.expires_at)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() == 1)
    }

    pub async fn notification_deliveries(&self, evaluation: i64) -> Result<Vec<DeliveryStatus>> {
        sqlx::query_scalar::<_, i64>("SELECT id FROM advisory_evaluations WHERE id = ?")
            .bind(evaluation)
            .fetch_optional(&self.pool)
            .await?
            .with_context(|| format!("evaluation {evaluation} does not exist"))?;
        Ok(sqlx::query_as(
            "SELECT delivery.id, CONVERT(delivery.destination USING utf8mb4) AS destination,
                    delivery.evaluation_id, snapshot.target_id,
                    CONVERT(delivery.idempotency_key USING utf8mb4) AS idempotency_key,
                    delivery.urgent_priority, CONVERT(delivery.state USING utf8mb4) AS state,
                    delivery.attempts, delivery.queued_at, delivery.next_attempt_at,
                    delivery.lease_expires_at, delivery.last_attempt_at, delivery.finished_at,
                    CONVERT(delivery.last_outcome USING utf8mb4) AS last_outcome
             FROM notification_deliveries AS delivery
             JOIN advisory_evaluations AS evaluation ON evaluation.id = delivery.evaluation_id
             JOIN provider_scans AS scan ON scan.id = evaluation.scan_id
             JOIN inventory_snapshots AS snapshot ON snapshot.id = scan.snapshot_id
             WHERE delivery.evaluation_id = ? ORDER BY delivery.id",
        )
        .bind(evaluation)
        .fetch_all(&self.pool)
        .await?)
    }
}

fn push_due_filter(query: &mut QueryBuilder<MySql>, now: i64) {
    query
        .push(" AND attempts < ")
        .push_bind(MAX_ATTEMPTS)
        .push(" AND ((state IN ('pending', 'retry_wait') AND next_attempt_at <= ")
        .push_bind(now)
        .push(") OR (state = 'leased' AND lease_expires_at <= ")
        .push_bind(now)
        .push("))");
}

/// The caller holds the target lock used by all advisory and exception writers.
pub(super) async fn route_evaluation(
    connection: &mut MySqlConnection,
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
    for (destination, threshold) in route.thresholds() {
        let candidates: Vec<(i64, String, String, Option<i64>)> = sqlx::query_as(
            "SELECT occurrence.id, CONVERT(occurrence.advisory_id USING utf8mb4), CONVERT(occurrence.purl USING utf8mb4),
                    watermark.urgent_priority
             FROM advisory_occurrences AS occurrence
             LEFT JOIN notification_watermarks AS watermark
               ON watermark.occurrence_id = occurrence.id AND watermark.destination = ?
             WHERE occurrence.last_match_evaluation_id = ? AND occurrence.state = 'observed'
               AND NOT EXISTS (
                   SELECT 1 FROM advisory_exceptions AS active
                   WHERE active.occurrence_id = occurrence.id AND active.revoked_at IS NULL
                     AND active.expires_at > UNIX_TIMESTAMP()
               )",
        )
        .bind(destination.as_bytes())
        .bind(evaluation)
        .fetch_all(&mut *connection)
        .await?;
        let advances: Vec<_> = candidates
            .into_iter()
            .filter_map(|(id, advisory, purl, old)| {
                let priority = *routing
                    .priorities
                    .get(advisory.as_str())?
                    .get(purl.as_str())?;
                (priority >= threshold && old.is_none_or(|old| priority > old))
                    .then_some((id, priority))
            })
            .collect();
        let Some(highest) = advances.iter().map(|(_, priority)| *priority).max() else {
            continue;
        };
        for priority in [1, 2] {
            let ids: Vec<_> = advances
                .iter()
                .filter_map(|(id, rank)| (*rank == priority).then_some(*id))
                .collect();
            for group in ids.chunks(512) {
                let mut upsert = QueryBuilder::<MySql>::new(
                    "INSERT INTO notification_watermarks (occurrence_id, destination, urgent_priority) ",
                );
                upsert.push_values(group, |mut row, id| {
                    row.push_bind(id)
                        .push_bind(destination.as_bytes())
                        .push_bind(priority);
                });
                upsert
                    .push(" ON DUPLICATE KEY UPDATE urgent_priority = ")
                    .push_bind(priority);
                upsert.build().execute(&mut *connection).await?;
            }
        }
        sqlx::query(
            "INSERT INTO notification_deliveries
                 (evaluation_id, destination, queued_at, next_attempt_at, urgent_priority)
             VALUES (?, ?, UNIX_TIMESTAMP(), UNIX_TIMESTAMP(), ?)",
        )
        .bind(evaluation)
        .bind(destination.as_bytes())
        .bind(highest)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        InventoryContext, InventoryOrigin,
        advisory::AdvisoryStore,
        lifecycle::{EvaluationEvidence, OccurrenceUpdate},
    };

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MySQL test database"]
    async fn mysql_outbox_routing_and_retry_contract() -> Result<()> {
        run_contract("ASE_TEST_MYSQL_URL", "ASE_TEST_MYSQL_CA_FILE").await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MariaDB test database"]
    async fn mariadb_outbox_routing_and_retry_contract() -> Result<()> {
        run_contract("ASE_TEST_MARIADB_URL", "ASE_TEST_MARIADB_CA_FILE").await
    }

    async fn run_contract(url_env: &str, ca_env: &str) -> Result<()> {
        let ca = std::env::var_os(ca_env).map(std::path::PathBuf::from);
        let open = || MysqlInventory::open(url_env, ca.as_deref());
        let db = open().await?;
        let target = db
            .add_target("outbox fixture", "outbox", Some("team"))
            .await?
            .id;
        let snapshot = db
            .import_inventory(
                target,
                b"fixture",
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let store = AdvisoryStore::from(&db);
        store.record_osv_scan(&snapshot, None, b"{}", None).await?;
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let purl = "pkg:npm/example@1.0.0";
        let occurrence = OccurrenceUpdate {
            purl,
            advisory_id: "FIXTURE-1",
            withdrawn: false,
        };
        let routes = toml::from_str("[team]\np1 = ['security']\np0 = ['pager']")?;
        let rank = std::collections::BTreeMap::from([(
            "FIXTURE-1",
            std::collections::BTreeMap::from([(purl, 1)]),
        )]);
        let evidence = |priorities| EvaluationEvidence {
            grype_rollbacks: &[],
            matches: std::slice::from_ref(&occurrence),
            queried_purls: None,
            routing: Some(RoutingEvidence {
                routes: &routes,
                priorities,
            }),
        };
        let evaluation = store
            .record_evaluation(target, &scan, 0, b"{}", evidence(&rank), None)
            .await?;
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
        let claim = a.or(b).unwrap();
        assert!(
            store
                .complete_notification(
                    &claim,
                    now + 1,
                    DeliveryOutcome::Retry {
                        retry_after: Some(121)
                    }
                )
                .await?
        );
        drop(db);
        let db = open().await?;
        let store = AdvisoryStore::from(&db);
        assert!(
            store
                .claim_notification(now + 121, &destinations)
                .await?
                .is_none()
        );
        let retry = store
            .claim_notification(now + 122, &destinations)
            .await?
            .unwrap();
        assert_eq!(retry.idempotency_key, claim.idempotency_key);
        assert_eq!(retry.attempt, 2);
        assert!(
            !store
                .complete_notification(&claim, now + 123, DeliveryOutcome::Delivered)
                .await?
        );
        assert!(
            store
                .complete_notification(&retry, now + 123, DeliveryOutcome::Delivered)
                .await?
        );
        assert_eq!(
            store.notification_deliveries(evaluation).await?[0].state,
            "delivered"
        );

        let extra = vec![
            "manual".to_owned(),
            "security".to_owned(),
            "Manual".to_owned(),
            "manual".to_owned(),
        ];
        let ids = store
            .enqueue_notification(evaluation, &extra, now + 123)
            .await?;
        assert_eq!(ids.len(), 3);
        assert_eq!(
            ids,
            store
                .enqueue_notification(evaluation, &extra, now + 124)
                .await?
        );
        assert_eq!(ids[1], claim.id);

        let duplicate = store
            .record_evaluation(target, &scan, evaluation, b"{}", evidence(&rank), None)
            .await?;
        assert!(store.notification_deliveries(duplicate).await?.is_empty());
        let occurrence_id: i64 = sqlx::query_scalar(
            "SELECT id FROM advisory_occurrences WHERE last_match_evaluation_id = ?",
        )
        .bind(duplicate)
        .fetch_one(&db.pool)
        .await?;
        let exception = store
            .grant_exception(target, occurrence_id, 600, "tester", "fixture hold")
            .await?;
        let escalated = std::collections::BTreeMap::from([(
            "FIXTURE-1",
            std::collections::BTreeMap::from([(purl, 2)]),
        )]);
        let suppressed = store
            .record_evaluation(target, &scan, duplicate, b"{}", evidence(&escalated), None)
            .await?;
        assert!(store.notification_deliveries(suppressed).await?.is_empty());
        store
            .revoke_exception(target, exception, "tester", "fixture resumed")
            .await?;
        let escalated = store
            .record_evaluation(target, &scan, suppressed, b"{}", evidence(&escalated), None)
            .await?;
        let rows = store.notification_deliveries(escalated).await?;
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.urgent_priority == Some(2)));
        assert!(rows.iter().any(|row| row.destination == "pager"));
        assert!(rows.iter().any(|row| row.destination == "security"));

        let manual = vec!["Manual".to_owned()];
        let other_manual = vec!["manual".to_owned()];
        let mut lease_time = now + 123;
        for attempt in 1..=MAX_ATTEMPTS {
            let (lease, other_lease) = tokio::join!(
                store.claim_notification(lease_time, &manual),
                store.claim_notification(lease_time, &other_manual),
            );
            let lease =
                lease?.with_context(|| format!("Manual lease unavailable at attempt {attempt}"))?;
            let other_lease = other_lease?
                .with_context(|| format!("manual lease unavailable at attempt {attempt}"))?;
            assert_eq!(lease.attempt, attempt);
            assert_eq!(lease.id, ids[2]);
            assert_eq!(other_lease.attempt, attempt);
            assert_eq!(other_lease.id, ids[0]);
            assert_eq!(other_lease.expires_at, lease.expires_at);
            lease_time = lease.expires_at;
        }
        assert!(
            store
                .claim_notification(lease_time, &manual)
                .await?
                .is_none()
        );
        let rows = store.notification_deliveries(evaluation).await?;
        let expired = rows.iter().find(|row| row.id == ids[2]).unwrap();
        assert_eq!(expired.state, "failed");
        assert_eq!(expired.last_outcome.as_deref(), Some("lease_expired"));
        assert_eq!(expired.finished_at, Some(lease_time));
        Ok(())
    }
}
