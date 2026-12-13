use std::time::UNIX_EPOCH;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use sqlx::QueryBuilder;

use crate::java_reachability::Selector;

use super::{Snapshot, advisory::AdvisoryStore};

pub async fn record(
    store: AdvisoryStore<'_>,
    snapshot: &Snapshot,
    selector: &Selector,
    report: &Value,
) -> Result<i64> {
    let digest = selector.digest().to_vec();
    let recorded_at = i64::try_from(UNIX_EPOCH.elapsed()?.as_secs())?;
    let report = serde_json::to_vec(report)?;
    macro_rules! save {
        ($pool:expr, $backend:ident) => {{
            let mut query = QueryBuilder::new(
                "INSERT INTO java_reachability (observation_id, selector_digest, recorded_at, report)
                 SELECT o.id,",
            );
            query.push_bind(&digest).push(",").push_bind(recorded_at).push(",").push_bind(&report)
                .push(" FROM inventory_observations o JOIN inventory_heads h ON h.observation_id = o.id
                        WHERE o.context = 'deployed' AND h.target_id = ").push_bind(snapshot.target_id)
                .push(" AND o.id = ").push_bind(snapshot.provenance.id)
                .push(" AND o.snapshot_id = ").push_bind(snapshot.id);
            save!(@result query, $pool, $backend)
        }};
        (@result $query:ident, $pool:expr, Mysql) => {{
            let result = $query.build().execute($pool).await?;
            if result.rows_affected() != 1 {
                None
            } else {
                Some(i64::try_from(result.last_insert_id())?)
            }
        }};
        (@result $query:ident, $pool:expr, $backend:ident) => {{
            $query.push(" RETURNING id");
            $query.build_query_scalar::<i64>().fetch_optional($pool).await?
        }};
    }
    let id = match store {
        AdvisoryStore::Sqlite(db) => save!(&db.pool, Sqlite),
        AdvisoryStore::Postgres(db) => save!(&db.pool, Postgres),
        AdvisoryStore::Mysql(db) => save!(&db.pool, Mysql),
    };
    id.context("deployed inventory selection changed before evidence could be saved")
}

pub async fn selected(
    store: AdvisoryStore<'_>,
    observation: i64,
    selector: &Selector,
    evidence_id: Option<i64>,
) -> Result<Option<Value>> {
    let digest = selector.digest().to_vec();
    macro_rules! get {
        ($pool:expr) => {{
            let mut query = QueryBuilder::new(
                "SELECT r.id,r.recorded_at,r.report FROM java_reachability r
                 JOIN inventory_heads h ON h.observation_id = r.observation_id
                 WHERE r.observation_id = ",
            );
            query
                .push_bind(observation)
                .push(" AND r.selector_digest = ")
                .push_bind(&digest);
            if let Some(id) = evidence_id {
                query.push(" AND r.id = ").push_bind(id);
            }
            query.push(" ORDER BY r.id DESC LIMIT 1");
            query
                .build_query_as::<(i64, i64, Vec<u8>)>()
                .fetch_optional($pool)
                .await?
        }};
    }
    let receipt = match store {
        AdvisoryStore::Sqlite(db) => get!(&db.pool),
        AdvisoryStore::Postgres(db) => get!(&db.pool),
        AdvisoryStore::Mysql(db) => get!(&db.pool),
    };
    receipt
        .map(|(id, recorded_at, report)| {
            Ok(json!({"evidence_id":id,"recorded_at":recorded_at,"report":serde_json::from_slice::<Value>(&report)?}))
        })
        .transpose()
}
