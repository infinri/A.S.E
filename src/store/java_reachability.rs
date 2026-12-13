use anyhow::{Context, Result};
use serde_json::{Value, json};
use sqlx::QueryBuilder;

use crate::deployed_reachability::{Selector, selector_digest};

use super::{Snapshot, advisory::AdvisoryStore};

pub async fn record(
    store: AdvisoryStore<'_>,
    snapshot: &Snapshot,
    selector: &Selector,
    report: &Value,
) -> Result<i64> {
    let digest = selector.digest().to_vec();
    let recorded_at = crate::runtime::unix_seconds()?;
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

enum Lookup {
    Latest([u8; 32]),
    Pinned(i64),
}

#[derive(sqlx::FromRow)]
struct Receipt {
    id: i64,
    recorded_at: i64,
    selector_digest: Vec<u8>,
    report: Vec<u8>,
}

impl Receipt {
    fn decode(self) -> Result<Value> {
        Ok(json!({
            "evidence_id": self.id,
            "recorded_at": self.recorded_at,
            "report": serde_json::from_slice::<Value>(&self.report)?
        }))
    }
}

pub async fn latest(
    store: AdvisoryStore<'_>,
    observation: i64,
    selector: &Selector,
) -> Result<Option<Value>> {
    fetch(store, observation, Lookup::Latest(selector.digest()))
        .await?
        .map(Receipt::decode)
        .transpose()
}

// A pinned ID identifies at most one row. Compare aliases locally before decoding.
pub async fn pinned<'a>(
    store: AdvisoryStore<'_>,
    observation: i64,
    id: i64,
    advisories: impl IntoIterator<Item = &'a str>,
    purl: &str,
) -> Result<Option<Value>> {
    let Some(row) = fetch(store, observation, Lookup::Pinned(id)).await? else {
        return Ok(None);
    };
    if advisories
        .into_iter()
        .any(|advisory| selector_digest(advisory, purl).as_slice() == row.selector_digest)
    {
        return row.decode().map(Some);
    }
    Ok(None)
}

async fn fetch(
    store: AdvisoryStore<'_>,
    observation: i64,
    lookup: Lookup,
) -> Result<Option<Receipt>> {
    macro_rules! get {
        ($pool:expr) => {{
            let mut query = QueryBuilder::new(
                "SELECT r.id,r.recorded_at,r.selector_digest,r.report FROM java_reachability r
                 JOIN inventory_heads h ON h.observation_id = r.observation_id
                 WHERE r.observation_id = ",
            );
            query.push_bind(observation);
            match lookup {
                Lookup::Latest(digest) => {
                    query
                        .push(" AND r.selector_digest = ")
                        .push_bind(digest.to_vec());
                }
                Lookup::Pinned(id) => {
                    query.push(" AND r.id = ").push_bind(id);
                }
            }
            query.push(" ORDER BY r.id DESC LIMIT 1");
            query
                .build_query_as::<Receipt>()
                .fetch_optional($pool)
                .await?
        }};
    }
    Ok(match store {
        AdvisoryStore::Sqlite(db) => get!(&db.pool),
        AdvisoryStore::Postgres(db) => get!(&db.pool),
        AdvisoryStore::Mysql(db) => get!(&db.pool),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin, Store};

    #[tokio::test]
    async fn pinned_alias_must_match_the_package_and_current_deployment() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Store::open(&dir.path().join("test.db")).await?;
        let target = db.add_target("fixture", "test", None).await?.id;
        let snapshot = db
            .import_inventory(
                target,
                b"fixture",
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        let store = AdvisoryStore::from(&db);
        let observation = snapshot.provenance.id;
        let purl = "pkg:npm/example@1.0.0";
        let selector = Selector {
            advisory: "ALIAS".into(),
            purl: purl.into(),
        };
        let id = record(store, &snapshot, &selector, &json!({"version":1})).await?;
        let newer = record(store, &snapshot, &selector, &json!({"version":2})).await?;
        let aliases = ["PRIMARY", "ALIAS"];
        assert_eq!(
            latest(store, observation, &selector).await?.unwrap()["evidence_id"],
            newer
        );
        assert_eq!(
            pinned(store, observation, id, aliases, purl)
                .await?
                .unwrap()["evidence_id"],
            id
        );
        assert!(
            pinned(store, observation, id, ["PRIMARY"], purl)
                .await?
                .is_none()
        );
        assert!(
            pinned(store, observation, id, aliases, "pkg:npm/example@2.0.0")
                .await?
                .is_none()
        );
        db.import_inventory(
            target,
            b"replacement",
            1,
            InventoryOrigin::Import,
            InventoryContext::Declared,
        )
        .await?;
        assert!(
            pinned(store, observation, id, aliases, purl)
                .await?
                .is_none()
        );
        Ok(())
    }
}
