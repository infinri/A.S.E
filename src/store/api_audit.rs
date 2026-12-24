use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::QueryBuilder;

use super::advisory::AdvisoryStore;

#[derive(Serialize, sqlx::FromRow)]
struct Event {
    id: i64,
    started_at: i64,
    finished_at: Option<i64>,
    principal: String,
    request_method: String,
    route_template: String,
    resource_ids: String,
    http_status: Option<i64>,
}

impl AdvisoryStore<'_> {
    pub async fn audit_intent(
        self,
        principal: &str,
        method: &str,
        route: &str,
        resources: &str,
    ) -> Result<i64> {
        let now = crate::runtime::unix_seconds()?;
        macro_rules! insert {
            () => {{
                let mut sql = QueryBuilder::new("INSERT INTO api_audit (started_at,principal,request_method,route_template,resource_ids) ");
                sql.push_values([()], |mut row, _| { row.push_bind(now).push_bind(principal).push_bind(method).push_bind(route).push_bind(resources); });
                sql
            }};
        }
        Ok(match self {
            Self::Sqlite(db) => insert!()
                .build()
                .execute(&db.pool)
                .await?
                .last_insert_rowid(),
            Self::Postgres(db) => {
                insert!()
                    .push(" RETURNING id")
                    .build_query_scalar()
                    .fetch_one(&db.pool)
                    .await?
            }
            Self::Mysql(db) => {
                i64::try_from(insert!().build().execute(&db.pool).await?.last_insert_id())?
            }
        })
    }

    pub async fn audit_outcome(self, id: i64, status: u16) -> Result<()> {
        let now = crate::runtime::unix_seconds()?;
        let changed = with_store!(self, db, {
            let mut sql = QueryBuilder::new("UPDATE api_audit SET finished_at=");
            sql.push_bind(now)
                .push(",http_status=")
                .push_bind(i64::from(status))
                .push(" WHERE id=")
                .push_bind(id)
                .push(" AND http_status IS NULL");
            sql.build().execute(&db.pool).await?.rows_affected()
        });
        ensure!(changed == 1, "audit intent is unavailable");
        Ok(())
    }

    pub(crate) async fn audit_event(self, id: i64) -> Result<Option<serde_json::Value>> {
        let event = with_store!(self, db, {
            let mut sql = QueryBuilder::new(
                "SELECT id,started_at,finished_at,principal,request_method,route_template,resource_ids,http_status FROM api_audit WHERE id=",
            );
            sql.push_bind(id);
            sql.build_query_as::<Event>()
                .fetch_optional(&db.pool)
                .await?
        });
        Ok(event.map(|event| serde_json::json!(event)))
    }

    pub async fn audit_events(self, after: i64) -> Result<serde_json::Value> {
        ensure!(after >= 0, "invalid audit cursor");
        let mut events = with_store!(self, db, {
            let mut sql = QueryBuilder::new(
                "SELECT id,started_at,finished_at,principal,request_method,route_template,resource_ids,http_status FROM api_audit WHERE id>",
            );
            sql.push_bind(after).push(" ORDER BY id LIMIT 101");
            sql.build_query_as::<Event>().fetch_all(&db.pool).await?
        });
        let next = super::page_cursor(&mut events, 100, |row| row.id);
        Ok(serde_json::json!({"events":events,"next_after":next}))
    }
}
