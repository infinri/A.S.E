use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::Acquire;

use crate::AdvisoryStore;
use crate::discovery_sources::registered_remote;
use crate::input::read_limited;

#[derive(Deserialize)]
struct CatalogPage {
    sources: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct Receipt {
    submitted: usize,
    duplicates_in_page: usize,
    created: u64,
    already_registered: u64,
}

pub(crate) async fn register(
    store: AdvisoryStore<'_>,
    file: &Path,
    owner: Option<&str>,
) -> Result<Receipt> {
    let raw = read_limited(file, 4 * 1024 * 1024)?;
    let page: CatalogPage = serde_json::from_slice(&raw)
        .context("expected a catalog page containing a sources array of strings")?;
    register_page(store, page.sources, owner).await
}

pub(crate) async fn register_page(
    store: AdvisoryStore<'_>,
    entries: Vec<String>,
    owner: Option<&str>,
) -> Result<Receipt> {
    let submitted = entries.len();
    ensure!(submitted <= 1000, "a batch supports at most 1000 sources");
    ensure!(
        owner.is_none_or(|s| !s.trim().is_empty()),
        "target owner cannot be blank"
    );
    let mut sources = BTreeSet::new();
    for (index, source) in entries.iter().enumerate() {
        ensure!(
            source.trim() == source
                && !source.chars().any(char::is_control)
                && source.len() <= 4096,
            "invalid source at entry {}",
            index + 1
        );
        let canonical = registered_remote(source)
            .with_context(|| format!("invalid remote source at entry {}", index + 1))?
            .with_context(|| {
                format!(
                    "expected a remote repository or container at entry {}",
                    index + 1
                )
            })?;
        ensure!(
            canonical.len() <= 4096,
            "normalized source exceeds 4096 bytes at entry {}",
            index + 1
        );
        sources.insert(canonical);
    }
    register_sources(store, sources, submitted, owner).await
}

pub(crate) async fn register_sources(
    store: AdvisoryStore<'_>,
    sources: BTreeSet<String>,
    submitted: usize,
    owner: Option<&str>,
) -> Result<Receipt> {
    let input = serde_json::to_string(&sources)?;
    let created = match store {
        AdvisoryStore::Sqlite(db) => {
            let mut tx = db.pool.begin_with("BEGIN IMMEDIATE").await?;
            let result = sqlx::query(
                "INSERT INTO targets (id,name,source,owner)
                 SELECT (SELECT id FROM target_id_floor) + row_number() OVER (ORDER BY p.key),
                        p.value,p.value,? FROM json_each(?) p
                 LEFT JOIN targets t ON t.source=p.value WHERE t.id IS NULL",
            )
            .bind(owner)
            .bind(&input)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            result.rows_affected()
        }
        AdvisoryStore::Postgres(db) => {
            let mut tx = db.pool.begin().await?;
            sqlx::query("LOCK TABLE targets IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *tx)
                .await?;
            let result = sqlx::query(
                "INSERT INTO targets (name,source,owner)
                 SELECT p.source,p.source,$1 FROM jsonb_array_elements_text($2::jsonb) p(source)
                 LEFT JOIN targets t ON t.source=p.source WHERE t.id IS NULL",
            )
            .bind(owner)
            .bind(&input)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            result.rows_affected()
        }
        AdvisoryStore::Mysql(db) => {
            let mut connection = db.pool.acquire().await?;
            // MySQL named locks are session-scoped. Close this connection on every exit.
            connection.close_on_drop();
            let acquired: Option<i64> = sqlx::query_scalar(
                "SELECT GET_LOCK(SHA2(CONCAT('ase:target-batch:', DATABASE()),256), 5)",
            )
            .fetch_one(&mut *connection)
            .await?;
            ensure!(
                acquired == Some(1),
                "another target batch holds the database lock; retry this batch"
            );
            let mut tx = connection.begin().await?;
            let result = sqlx::query(
                "INSERT INTO targets (name,source,owner)
                 SELECT p.source,p.source,? FROM JSON_TABLE(?, '$[*]'
                   COLUMNS(source VARCHAR(4096) CHARACTER SET utf8mb4 PATH '$')) AS p
                 LEFT JOIN targets t ON BINARY t.source=BINARY p.source WHERE t.id IS NULL",
            )
            .bind(owner)
            .bind(&input)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            result.rows_affected()
        }
    };
    Ok(Receipt {
        submitted,
        duplicates_in_page: submitted - sources.len(),
        created,
        already_registered: sources.len() as u64 - created,
    })
}
