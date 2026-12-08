use anyhow::{Context, Result, ensure};
use sqlx::PgConnection;

use super::PostgresInventory;
use crate::store::{
    lifecycle::RoutingEvidence,
    notifications::{
        DeliveryLease, DeliveryOutcome, DeliveryStatus, LEASE_SECONDS, MAX_ATTEMPTS,
        MAX_DESTINATIONS, delivery_transition, validate_destinations, validate_timestamp,
    },
};

impl PostgresInventory {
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
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *transaction)
            .await?;
        // Serialize additions to this evaluation so concurrent enqueues cannot
        // each pass the destination limit using different snapshots.
        sqlx::query_scalar::<_, i64>(
            "SELECT id FROM advisory_evaluations WHERE id = $1 FOR UPDATE",
        )
        .bind(evaluation)
        .fetch_optional(&mut *transaction)
        .await?
        .with_context(|| format!("evaluation {evaluation} does not exist"))?;
        sqlx::query(
            "INSERT INTO notification_deliveries
                (evaluation_id, destination, queued_at, next_attempt_at)
             SELECT $1, destination, $3, $3 FROM unnest($2::text[]) AS destination
             ON CONFLICT (evaluation_id, destination) DO NOTHING",
        )
        .bind(evaluation)
        .bind(&destinations)
        .bind(now)
        .execute(&mut *transaction)
        .await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM notification_deliveries WHERE evaluation_id = $1",
        )
        .bind(evaluation)
        .fetch_one(&mut *transaction)
        .await?;
        ensure!(
            count <= MAX_DESTINATIONS as i64,
            "an evaluation can have at most {MAX_DESTINATIONS} notification destinations"
        );
        let ids = sqlx::query_scalar::<_, i64>(
            "SELECT delivery.id
             FROM unnest($2::text[]) WITH ORDINALITY AS destination(name, ordinal)
             JOIN notification_deliveries AS delivery ON delivery.destination = destination.name
             WHERE delivery.evaluation_id = $1 ORDER BY destination.ordinal",
        )
        .bind(evaluation)
        .bind(&destinations)
        .fetch_all(&mut *transaction)
        .await?;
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
        let mut transaction = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *transaction)
            .await?;
        sqlx::query(
            "UPDATE notification_deliveries
             SET state = 'failed', finished_at = lease_expires_at, lease_expires_at = NULL,
                 last_outcome = 'lease_expired'
             WHERE id IN (
                SELECT id FROM notification_deliveries
                WHERE state = 'leased' AND attempts = $1 AND lease_expires_at <= $2
                FOR UPDATE SKIP LOCKED
             )",
        )
        .bind(MAX_ATTEMPTS)
        .bind(now)
        .execute(&mut *transaction)
        .await?;
        if destinations.is_empty() {
            transaction.commit().await?;
            return Ok(None);
        }
        let lease = sqlx::query_as(
            "UPDATE notification_deliveries AS delivery SET
                 last_outcome = CASE WHEN state = 'leased' THEN 'lease_expired' ELSE last_outcome END,
                 state = 'leased', attempts = attempts + 1, last_attempt_at = $1,
                 lease_expires_at = $2, next_attempt_at = NULL
             WHERE id = (
                 SELECT id FROM notification_deliveries WHERE attempts < $3
                   AND ((state IN ('pending', 'retry_wait') AND next_attempt_at <= $1)
                        OR (state = 'leased' AND lease_expires_at <= $1))
                   AND destination = ANY($4::text[])
                 ORDER BY coalesce(next_attempt_at, lease_expires_at), id
                 LIMIT 1 FOR UPDATE SKIP LOCKED
             )
             RETURNING id, destination, evaluation_id, attempts AS attempt,
                 lease_expires_at AS expires_at, idempotency_key, urgent_priority,
                 (SELECT snapshots.target_id FROM advisory_evaluations AS evaluations
                  JOIN provider_scans AS scans ON scans.id = evaluations.scan_id
                  JOIN inventory_snapshots AS snapshots ON snapshots.id = scans.snapshot_id
                  WHERE evaluations.id = delivery.evaluation_id) AS target_id",
        )
        .bind(now).bind(now + LEASE_SECONDS).bind(MAX_ATTEMPTS).bind(&destinations)
        .fetch_optional(&mut *transaction).await?;
        transaction.commit().await?;
        Ok(lease)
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
             SET state = $1, next_attempt_at = $2, last_outcome = $3,
                 finished_at = $4, lease_expires_at = NULL
             WHERE id = $5 AND idempotency_key = $6 AND state = 'leased' AND attempts = $7
               AND lease_expires_at = $8 AND lease_expires_at > $9 AND last_attempt_at <= $9",
        )
        .bind(state)
        .bind(next)
        .bind(reason)
        .bind(next.is_none().then_some(now))
        .bind(lease.id)
        .bind(&lease.idempotency_key)
        .bind(lease.attempt)
        .bind(lease.expires_at)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() == 1)
    }

    pub async fn notification_deliveries(&self, evaluation: i64) -> Result<Vec<DeliveryStatus>> {
        sqlx::query_scalar::<_, i64>("SELECT id FROM advisory_evaluations WHERE id = $1")
            .bind(evaluation)
            .fetch_optional(&self.pool)
            .await?
            .with_context(|| format!("evaluation {evaluation} does not exist"))?;
        Ok(sqlx::query_as(
            "SELECT delivery.*, snapshot.target_id FROM notification_deliveries AS delivery
             JOIN advisory_evaluations AS evaluation ON evaluation.id = delivery.evaluation_id
             JOIN provider_scans AS scan ON scan.id = evaluation.scan_id
             JOIN inventory_snapshots AS snapshot ON snapshot.id = scan.snapshot_id
             WHERE delivery.evaluation_id = $1 ORDER BY delivery.id",
        )
        .bind(evaluation)
        .fetch_all(&self.pool)
        .await?)
    }
}

pub(super) async fn route_evaluation(
    connection: &mut PgConnection,
    target: i64,
    evaluation: i64,
    routing: RoutingEvidence<'_>,
) -> Result<()> {
    let owner: Option<String> = sqlx::query_scalar("SELECT owner FROM targets WHERE id = $1")
        .bind(target)
        .fetch_one(&mut *connection)
        .await?;
    let Some(route) = owner.as_deref().and_then(|name| routing.routes.get(name)) else {
        return Ok(());
    };
    let priorities = serde_json::to_string(routing.priorities)?;
    for (destination, threshold) in route.thresholds() {
        sqlx::query(
            "WITH advanced AS (
                 INSERT INTO notification_watermarks (occurrence_id, destination, urgent_priority)
                 SELECT occurrence.id, $1, ranks.value::bigint
                 FROM advisory_occurrences AS occurrence
                 JOIN jsonb_each($2::text::jsonb) AS packages ON packages.key = occurrence.advisory_id
                 JOIN jsonb_each_text(packages.value) AS ranks ON ranks.key = occurrence.purl
                 WHERE occurrence.last_match_evaluation_id = $3 AND occurrence.state = 'observed'
                   AND ranks.value::bigint >= $4
                   AND NOT EXISTS (
                       SELECT 1 FROM advisory_exceptions AS exception
                       WHERE exception.occurrence_id = occurrence.id AND exception.revoked_at IS NULL
                         AND exception.expires_at > floor(extract(epoch FROM statement_timestamp()))::bigint
                   )
                 ON CONFLICT (occurrence_id, destination) DO UPDATE SET urgent_priority = excluded.urgent_priority
                     WHERE excluded.urgent_priority > notification_watermarks.urgent_priority
                 RETURNING urgent_priority
             ), clock AS (SELECT floor(extract(epoch FROM statement_timestamp()))::bigint AS now)
             INSERT INTO notification_deliveries
                 (evaluation_id, destination, queued_at, next_attempt_at, urgent_priority)
             SELECT $3, $1, clock.now, clock.now, highest.priority
             FROM clock CROSS JOIN (SELECT max(urgent_priority) AS priority FROM advanced) AS highest
             WHERE highest.priority IS NOT NULL",
        )
        .bind(destination).bind(&priorities).bind(evaluation).bind(threshold)
        .execute(&mut *connection).await?;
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
    #[ignore = "requires a dedicated TLS PostgreSQL test database"]
    async fn postgres_outbox_routing_and_retry_contract() -> Result<()> {
        let ca = std::env::var_os("ASE_TEST_POSTGRES_CA_FILE").map(std::path::PathBuf::from);
        let open = || PostgresInventory::open("ASE_TEST_POSTGRES_URL", ca.as_deref());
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
        let routing = || RoutingEvidence {
            routes: &routes,
            priorities: &rank,
        };
        let evaluation = store
            .record_evaluation(
                target,
                &scan,
                0,
                b"{}",
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: std::slice::from_ref(&occurrence),
                    queried_purls: None,
                    routing: Some(routing()),
                },
                None,
            )
            .await?;
        let mut transaction = db.pool.begin().await?;
        route_evaluation(&mut transaction, target, evaluation, routing()).await?;
        transaction.commit().await?;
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
            "manual".to_owned(),
        ];
        let ids = store
            .enqueue_notification(evaluation, &extra, now + 123)
            .await?;
        assert_eq!(ids.len(), 2);
        assert_eq!(
            ids,
            store
                .enqueue_notification(evaluation, &extra, now + 124)
                .await?
        );
        assert_eq!(ids[1], claim.id);
        Ok(())
    }
}
