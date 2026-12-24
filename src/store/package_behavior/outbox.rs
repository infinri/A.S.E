use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::QueryBuilder;

use super::{
    AdvisoryStore, Config, MatchCache, assess, eligible_deployment, exact_release, registry_key,
    release_digest,
};
use crate::store::notifications::{
    DeliveryLease, LEASE_SECONDS, MAX_ATTEMPTS, push_due_filter, validate_timestamp,
};

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct Delivery {
    id: i64,
    target_id: i64,
    observation_id: i64,
    destination: String,
    state: String,
    attempts: i32,
    last_outcome: Option<String>,
}

pub(super) async fn delivery_status(store: AdvisoryStore<'_>, id: i64) -> Result<Vec<Delivery>> {
    Ok(with_store!(store, db, {
        let mut query = QueryBuilder::new(
            "SELECT id,target_id,observation_id,destination,state,attempts,last_outcome
                 FROM package_behavior_deliveries WHERE evidence_id = ",
        );
        query.push_bind(id).push(" ORDER BY id DESC LIMIT 100");
        query.build_query_as().fetch_all(&db.pool).await?
    }))
}

pub(crate) async fn notification_review(
    store: AdvisoryStore<'_>,
    lease: &DeliveryLease,
) -> Result<Option<(String, String, Vec<u8>)>> {
    Ok(with_store!(store, db, {
        let mut query = QueryBuilder::new(
            "SELECT e.purl, e.provider, e.report FROM package_behavior_deliveries d
             JOIN package_behavior_evidence e ON e.id = d.evidence_id WHERE d.id = ",
        );
        query
            .push_bind(lease.id)
            .push(" AND d.target_id = ")
            .push_bind(lease.target_id)
            .push(" AND d.evidence_id = ")
            .push_bind(lease.evaluation_id)
            .push(" AND d.destination = ")
            .push_bind(&lease.destination)
            .build_query_as()
            .fetch_optional(&db.pool)
            .await?
    }))
}

pub async fn queue(
    store: AdvisoryStore<'_>,
    config: &Config,
    id: i64,
    after_target: i64,
    cache: &MatchCache,
) -> Result<Value> {
    let assessment = assess(store, id, after_target, cache)
        .await?
        .context("package behavior evidence does not exist")?;
    let at = crate::runtime::unix_seconds()?;
    let requires_review = i32::from(!assessment.automatic_review_priority);
    let mut inserted = 0;
    let mut jobs = Vec::new();
    for target in &assessment.exposure.targets {
        for destination in assessment.destinations(config, target) {
            if config.notifications.contains_key(destination) {
                jobs.push((target.target_id, target.observation_id, destination));
            }
        }
    }
    if !jobs.is_empty() {
        with_store!(store, db, {
            let mut tx = db.pool.begin().await?;
            for &(target, observation, destination) in &jobs {
                let mut insert = QueryBuilder::new(
                    "INSERT INTO package_behavior_deliveries
                     (evidence_id,target_id,observation_id,requires_review,destination,queued_at,next_attempt_at) SELECT ",
                );
                insert.push_bind(id).push(",").push_bind(target).push(",").push_bind(observation)
                    .push(",").push_bind(requires_review).push(",").push_bind(destination).push(",").push_bind(at)
                    .push(",").push_bind(at).push(" FROM inventory_heads WHERE target_id = ")
                    .push_bind(target).push(" AND observation_id = ").push_bind(observation)
                    .push(if matches!(store, AdvisoryStore::Mysql(_)) {
                        " ON DUPLICATE KEY UPDATE idempotency_key = package_behavior_deliveries.idempotency_key"
                    } else {
                        " ON CONFLICT (evidence_id,target_id,observation_id,destination) DO NOTHING"
                    });
                if matches!(store, AdvisoryStore::Mysql(_)) {
                    let mut lock = QueryBuilder::new(
                        "SELECT target_id FROM inventory_heads WHERE target_id = ",
                    );
                    lock.push_bind(target).push(" FOR UPDATE");
                    lock.build_query_scalar::<i64>()
                        .fetch_optional(&mut *tx)
                        .await?;
                    let mut existing = QueryBuilder::new(
                        "SELECT id FROM package_behavior_deliveries WHERE evidence_id = ",
                    );
                    existing
                        .push_bind(id)
                        .push(" AND target_id = ")
                        .push_bind(target)
                        .push(" AND observation_id = ")
                        .push_bind(observation)
                        .push(" AND destination = ")
                        .push_bind(destination)
                        .push(" FOR UPDATE");
                    if existing
                        .build_query_scalar::<i64>()
                        .fetch_optional(&mut *tx)
                        .await?
                        .is_some()
                    {
                        continue;
                    }
                }
                inserted += insert.build().execute(&mut *tx).await?.rows_affected();
            }
            tx.commit().await?;
        });
    }
    Ok(json!({"evidence_id":id,"queued":inserted,"next_after_target":assessment.exposure.next}))
}

pub(crate) fn authorized_routes<'a>(
    destinations: &[String],
    routes: &'a crate::config::NotificationRoutes,
) -> Vec<(&'a str, &'a str)> {
    routes
        .iter()
        .flat_map(|(owner, route)| {
            route
                .p1
                .iter()
                .filter(|destination| destinations.contains(destination))
                .map(move |destination| (owner.as_str(), destination.as_str()))
        })
        .collect()
}

fn push_claim_filter<'a, DB: sqlx::Database>(
    query: &mut QueryBuilder<DB>,
    routes: &[(&'a str, &'a str)],
    at: i64,
    binary_owner: bool,
) where
    i32: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
    i64: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
    &'a str: sqlx::Encode<'a, DB> + sqlx::Type<DB>,
{
    push_due_filter(query, at);
    query.push(
        " AND EXISTS (
            SELECT 1 FROM inventory_heads h JOIN targets t ON t.id = h.target_id
            WHERE h.target_id = package_behavior_deliveries.target_id
              AND h.observation_id = package_behavior_deliveries.observation_id
              AND (",
    );
    let mut slots = query.separated(" OR ");
    for &(owner, destination) in routes {
        slots.push(if binary_owner {
            "(CAST(t.owner AS BINARY) = CAST("
        } else {
            "(t.owner = "
        });
        slots.push_bind_unseparated(owner);
        if binary_owner {
            slots.push_unseparated(" AS BINARY)");
        }
        slots
            .push_unseparated(" AND package_behavior_deliveries.destination = ")
            .push_bind_unseparated(destination)
            .push_unseparated(")");
    }
    slots.push_unseparated(
        ")) AND NOT EXISTS (
            SELECT 1 FROM package_behavior_events x
            WHERE x.evidence_id = package_behavior_deliveries.evidence_id
              AND x.action = 'except' AND x.id = (SELECT MAX(y.id) FROM package_behavior_events y
                  WHERE y.evidence_id = x.evidence_id AND y.action IN ('except','revoke'))
              AND x.expires_at > ",
    );
    query.push_bind(at).push(
        ") AND NOT EXISTS (
            SELECT 1 FROM package_behavior_events x
            WHERE x.evidence_id = package_behavior_deliveries.evidence_id
              AND x.action = 'dismiss' AND x.id = (SELECT MAX(y.id) FROM package_behavior_events y
                  WHERE y.evidence_id = x.evidence_id AND y.action IN ('dismiss','escalate','reopen'))
        ) AND (package_behavior_deliveries.requires_review = 0 OR EXISTS (
            SELECT 1 FROM package_behavior_events x
            WHERE x.evidence_id = package_behavior_deliveries.evidence_id
              AND x.action = 'escalate' AND x.id = (SELECT MAX(y.id) FROM package_behavior_events y
                  WHERE y.evidence_id = x.evidence_id AND y.action IN ('dismiss','escalate','reopen'))
        ))",
    );
}

fn claim_update<'a, DB: sqlx::Database>(
    id: i64,
    attempts: i32,
    routes: &[(&'a str, &'a str)],
    at: i64,
    binary_owner: bool,
    eligible: bool,
) -> QueryBuilder<DB>
where
    i32: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
    i64: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
    &'a str: sqlx::Encode<'a, DB> + sqlx::Type<DB>,
{
    let mut update = if eligible {
        let mut update = QueryBuilder::new(
            "UPDATE package_behavior_deliveries SET state = 'leased', attempts = attempts + 1,
             next_attempt_at = NULL, lease_expires_at = ",
        );
        update.push_bind(at + LEASE_SECONDS);
        update
    } else {
        let mut update = QueryBuilder::new(
            "UPDATE package_behavior_deliveries SET state = 'failed', next_attempt_at = NULL,
             lease_expires_at = NULL, last_outcome = 'ineligible_dependency_scope', finished_at = ",
        );
        update.push_bind(at);
        update
    };
    update
        .push(" WHERE id = ")
        .push_bind(id)
        .push(" AND attempts = ")
        .push_bind(attempts)
        .push(" AND ");
    push_claim_filter(&mut update, routes, at, binary_owner);
    update
}

pub(crate) async fn claim(
    store: AdvisoryStore<'_>,
    authorized_routes: &[(&str, &str)],
    at: i64,
) -> Result<Option<DeliveryLease>> {
    #[derive(sqlx::FromRow)]
    struct Candidate {
        id: i64,
        evidence_id: i64,
        target_id: i64,
        observation_id: i64,
        destination: String,
        idempotency_key: String,
        attempts: i32,
    }
    validate_timestamp(at)?;

    // Recheck the current inventory, route and review state at the lease boundary.
    Ok(with_store!(store, db, {
        let mut terminal = QueryBuilder::new(
                "UPDATE package_behavior_deliveries SET state = 'failed', finished_at = lease_expires_at,
                 lease_expires_at = NULL, last_outcome = 'lease_expired'
                 WHERE state = 'leased' AND attempts = ",
            );
        terminal
            .push_bind(MAX_ATTEMPTS)
            .push(" AND lease_expires_at <= ")
            .push_bind(at);
        terminal.build().execute(&db.pool).await?;
        if authorized_routes.is_empty() {
            return Ok(None);
        }
        let binary_owner = matches!(store, AdvisoryStore::Mysql(_));
        let context_column = if binary_owner {
            "CONVERT(o.context USING utf8mb4) AS context"
        } else {
            "o.context"
        };
        let cache = MatchCache::default();
        for _ in 0..100 {
            use sqlx::Row;
            let mut select = QueryBuilder::new(
                "SELECT id,evidence_id,target_id,observation_id,destination,idempotency_key,attempts
                     FROM package_behavior_deliveries WHERE ",
            );
            push_claim_filter(&mut select, authorized_routes, at, binary_owner);
            select.push(" ORDER BY COALESCE(next_attempt_at,lease_expires_at),id LIMIT 1");
            let Some(candidate) = select
                .build_query_as::<Candidate>()
                .fetch_optional(&db.pool)
                .await?
            else {
                return Ok(None);
            };
            let mut scope = QueryBuilder::new("SELECT e.purl,i.digest,i.raw,");
            scope.push(context_column).push(
                " FROM inventory_observations o JOIN inventory_snapshots i ON i.id = o.snapshot_id
                JOIN package_behavior_evidence e ON e.id = ",
            );
            scope
                .push_bind(candidate.evidence_id)
                .push(" WHERE o.id = ")
                .push_bind(candidate.observation_id);
            let Some(row) = scope.build().fetch_optional(&db.pool).await? else {
                continue;
            };
            let package = exact_release(row.try_get("purl")?)?;
            let key = registry_key(&package);
            let digest: &[u8] = row.try_get("digest")?;
            let digest = digest.try_into().context("invalid inventory digest")?;
            let context = row.try_get("context")?;
            let eligible = cache
                .scope((release_digest(&key)?, digest), &key, row.try_get("raw")?)?
                .is_some_and(|usage| {
                    eligible_deployment(context, usage.scope, usage.applicability)
                });
            let changed = claim_update(
                candidate.id,
                candidate.attempts,
                authorized_routes,
                at,
                binary_owner,
                eligible,
            )
            .build()
            .execute(&db.pool)
            .await?
            .rows_affected();
            if changed == 1 && eligible {
                return Ok(Some(DeliveryLease {
                    id: candidate.id,
                    destination: candidate.destination,
                    evaluation_id: candidate.evidence_id,
                    target_id: candidate.target_id,
                    attempt: candidate.attempts + 1,
                    expires_at: at + LEASE_SECONDS,
                    idempotency_key: candidate.idempotency_key,
                    urgent_priority: Some(1),
                    remediation_id: None,
                }));
            }
        }
        None
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin, Store};

    #[tokio::test]
    async fn claim_update_rechecks_current_owner_and_review_state() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("behavior.db")).await?;
        let target = store
            .add_target("Project", "test", Some("original"))
            .await?;
        let snapshot = store
            .import_inventory(
                target.id,
                br#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"example","version":"1","purl":"pkg:cargo/example@1"}]}"#,
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        sqlx::query(
            "INSERT INTO package_behavior_evidence
             (id,evidence_key,release_key,purl,provider,report,recorded_at,principal)
             VALUES (1,'evidence','release','pkg:cargo/example@1','guarddog',X'7b7d',1,'reviewer')",
        )
        .execute(&store.pool)
        .await?;
        sqlx::query(
            "INSERT INTO package_behavior_deliveries
             (id,evidence_id,target_id,observation_id,requires_review,destination,queued_at,next_attempt_at)
             VALUES (1,1,?,?,0,'ops',1,1)",
        )
        .bind(target.id)
        .bind(snapshot.provenance.id)
        .execute(&store.pool)
        .await?;

        let routes = [("original", "ops")];
        let mut changed_owner = claim_update::<sqlx::Sqlite>(1, 0, &routes, 2, false, true);
        store.assign_owner(target.id, "new-owner").await?;
        assert_eq!(
            changed_owner
                .build()
                .execute(&store.pool)
                .await?
                .rows_affected(),
            0
        );

        store.assign_owner(target.id, "original").await?;
        let mut dismissed = claim_update::<sqlx::Sqlite>(1, 0, &routes, 2, false, true);
        sqlx::query(
            "INSERT INTO package_behavior_events
             (evidence_id,recorded_at,principal,action,reason)
             VALUES (1,2,'reviewer','dismiss','dismissed before claim')",
        )
        .execute(&store.pool)
        .await?;
        assert_eq!(
            dismissed
                .build()
                .execute(&store.pool)
                .await?
                .rows_affected(),
            0
        );

        sqlx::query(
            "INSERT INTO package_behavior_events
             (evidence_id,recorded_at,principal,action,reason)
             VALUES (1,3,'reviewer','reopen','resumed review')",
        )
        .execute(&store.pool)
        .await?;
        let excluded_target = store
            .add_target("test dependency", "test", Some("original"))
            .await?;
        let excluded_snapshot = store
            .import_inventory(
                excluded_target.id,
                br#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"example","version":"1","purl":"pkg:cargo/example@1","scope":"excluded"}]}"#,
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        sqlx::query(
            "INSERT INTO package_behavior_deliveries
             (evidence_id,target_id,observation_id,requires_review,destination,queued_at,next_attempt_at)
             VALUES (1,?,?,0,'ops',0,0)",
        )
        .bind(excluded_target.id)
        .bind(excluded_snapshot.provenance.id)
        .execute(&store.pool)
        .await?;
        let lease = claim((&store).into(), &routes, 3)
            .await?
            .context("expected an eligible delivery after reopening")?;
        assert_eq!(lease.attempt, 1);
        assert_eq!(lease.target_id, target.id);
        let suppressed = sqlx::query_as::<_, (String, i32, String)>(
            "SELECT state,attempts,last_outcome FROM package_behavior_deliveries WHERE target_id = ?",
        )
        .bind(excluded_target.id)
        .fetch_one(&store.pool)
        .await?;
        assert_eq!(
            suppressed,
            ("failed".into(), 0, "ineligible_dependency_scope".into())
        );
        Ok(())
    }
}
