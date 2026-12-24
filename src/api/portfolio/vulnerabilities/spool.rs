use serde_json::Value;
use sqlx::{Connection, QueryBuilder, Sqlite, SqliteConnection, sqlite::SqliteConnectOptions};

use super::{
    AdvisoryStore, BatchStats, ListCriteria, PAGE_SIZE, Project, Row, compact_row, group_identity,
    group_row, pagination, sort_prefix,
};

const PROJECT_BATCH: usize = 100;
const INSERT_BATCH: usize = 100;
const ORDER: &str = "rank, label, recorded DESC, finding_id, target_id";

async fn open() -> anyhow::Result<SqliteConnection> {
    let mut connection = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename("")
            .create_if_missing(true)
            .pragma("temp_store", "FILE")
            .pragma("page_size", "4096")
            .pragma("max_page_count", "16384")
            .pragma("cache_size", "-2048"),
    )
    .await?;
    sqlx::query(
        "CREATE TABLE report_rows (
            rank INTEGER NOT NULL, label TEXT NOT NULL, recorded TEXT, finding_id TEXT NOT NULL,
            target_id INTEGER, group_key TEXT, title TEXT, payload TEXT
        )",
    )
    .execute(&mut connection)
    .await?;
    Ok(connection)
}

async fn insert_rows(
    connection: &mut SqliteConnection,
    rows: Vec<Row>,
    sort: &str,
    grouping: Option<&str>,
) -> anyhow::Result<()> {
    let mut transaction = connection.begin().await?;
    let mut rows = rows.into_iter();
    loop {
        let batch = rows
            .by_ref()
            .take(INSERT_BATCH)
            .map(|row| {
                let (rank, label) = sort_prefix(&row, sort);
                let recorded = row.date.clone();
                let finding_id = row.id.clone();
                let target = row.target_id;
                let (key, title, payload) = if let Some(grouping) = grouping {
                    let (key, title) = group_identity(&row, grouping);
                    (Some(key), Some(title), None)
                } else {
                    (None, None, Some(serde_json::to_string(&compact_row(row))?))
                };
                Ok((
                    rank, label, recorded, finding_id, target, key, title, payload,
                ))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        if batch.is_empty() {
            break;
        }
        let mut insert = QueryBuilder::<Sqlite>::new(
            "INSERT INTO report_rows (rank, label, recorded, finding_id, target_id, group_key, title, payload) ",
        );
        insert.push_values(
            batch,
            |mut query, (rank, label, recorded, finding_id, target, key, title, payload)| {
                query
                    .push_bind(i64::from(rank))
                    .push_bind(label)
                    .push_bind(recorded)
                    .push_bind(finding_id)
                    .push_bind(target)
                    .push_bind(key)
                    .push_bind(title)
                    .push_bind(payload);
            },
        );
        insert.build().execute(&mut *transaction).await?;
    }
    transaction.commit().await?;
    Ok(())
}

async fn page_rows(
    mut connection: SqliteConnection,
    grouping: Option<&str>,
    requested_page: usize,
    finding_total: usize,
) -> anyhow::Result<(Vec<Value>, usize)> {
    let total = if grouping.is_some() {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(DISTINCT group_key) FROM report_rows")
            .fetch_one(&mut connection)
            .await?;
        usize::try_from(total)?
    } else {
        finding_total
    };
    let (_, _, offset) = pagination(total, requested_page);
    let sql_offset = i64::try_from(offset)?;
    let rows = if let Some(grouping) = grouping {
        let mut query = QueryBuilder::<Sqlite>::new(format!(
            "SELECT group_key, title, group_count FROM (
                SELECT group_key, title, rank, label, recorded, finding_id, target_id,
                    COUNT(*) OVER (PARTITION BY group_key) AS group_count,
                    ROW_NUMBER() OVER (PARTITION BY group_key ORDER BY {ORDER}) AS ordinal
                FROM report_rows
            ) WHERE ordinal = 1 ORDER BY {ORDER}, group_key LIMIT "
        ));
        query
            .push_bind(PAGE_SIZE as i64)
            .push(" OFFSET ")
            .push_bind(sql_offset)
            .build_query_as::<(String, String, i64)>()
            .fetch_all(&mut connection)
            .await?
            .into_iter()
            .enumerate()
            .map(|(index, (key, title, count))| {
                Ok(serde_json::to_value(group_row(
                    grouping,
                    offset + index,
                    key,
                    title,
                    usize::try_from(count)?,
                ))?)
            })
            .collect::<anyhow::Result<Vec<_>>>()?
    } else {
        let mut query = QueryBuilder::<Sqlite>::new(format!(
            "SELECT payload FROM report_rows ORDER BY {ORDER} LIMIT "
        ));
        query
            .push_bind(PAGE_SIZE as i64)
            .push(" OFFSET ")
            .push_bind(sql_offset)
            .build_query_scalar::<String>()
            .fetch_all(&mut connection)
            .await?
            .iter()
            .map(|payload| serde_json::from_str(payload))
            .collect::<Result<Vec<_>, _>>()?
    };
    connection.close().await?;
    Ok((rows, total))
}

pub(super) async fn list(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    now: i64,
    criteria: &ListCriteria<'_>,
) -> anyhow::Result<(Vec<Value>, usize, usize, BatchStats)> {
    let sort = criteria.query.sort.as_deref().unwrap_or("priority");
    let grouping = criteria.query.group_by.as_deref();
    let requested_page = criteria.query.page.unwrap_or(1);
    let mut connection = open().await?;
    let mut stats = BatchStats::default();
    let mut finding_total = 0;
    for (batch_ids, batch_projects) in ids
        .chunks(PROJECT_BATCH)
        .zip(projects.chunks(PROJECT_BATCH))
    {
        let (rows, batch_stats) = criteria
            .read_batch(store, batch_ids, batch_projects, now)
            .await?;
        finding_total += rows.len();
        stats.add(batch_stats);
        insert_rows(&mut connection, rows, sort, grouping).await?;
    }
    let (rows, total) = page_rows(connection, grouping, requested_page, finding_total).await?;
    Ok((rows, total, finding_total, stats))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::portfolio::vulnerabilities::{group_rows, sort_rows};

    fn fixture(start: usize, end: usize) -> Vec<Row> {
        (start..end)
            .rev()
            .map(|index| Row {
                id: format!("occurrence-{index}"),
                title: format!("Advisory {}", index % 41),
                description: String::new(),
                kind: "Tracked occurrence",
                status: "Current",
                target_id: Some((index % 31) as i64),
                target_name: Some(format!("Project {}", index % 31)),
                date: (index % 5 != 0).then(|| format!("2026-12-{:02}", index % 25 + 1)),
                details: json!({
                    "advisory":format!("CVE-2026-{}", index % 41),
                    "software_key":format!("pkg:cargo/component-{}", index % 37),
                    "priority":if index % 9 == 0 { "p0" } else { "undetermined" },
                    "severity":if index % 10 == 0 { "critical" } else { "high" },
                    "decision":{"priority":"source evidence"}
                }),
                filters: vec![],
            })
            .collect()
    }

    #[tokio::test]
    async fn temporary_report_orders_and_groups_across_batches() -> anyhow::Result<()> {
        let mut connection = open().await?;
        let max_pages: i64 = sqlx::query_scalar("PRAGMA max_page_count")
            .fetch_one(&mut connection)
            .await?;
        assert_eq!(max_pages, 16_384);
        connection.close().await?;
        for (sort, grouping) in [
            ("priority", None),
            ("severity", Some("advisory")),
            ("project", Some("project")),
            ("software", Some("software")),
        ] {
            let mut connection = open().await?;
            insert_rows(&mut connection, fixture(67, 150), sort, grouping).await?;
            insert_rows(&mut connection, fixture(0, 67), sort, grouping).await?;
            let (actual, total) = page_rows(connection, grouping, 2, 150).await?;
            let mut expected = fixture(0, 150);
            sort_rows(&mut expected, sort);
            if let Some(grouping) = grouping {
                expected = group_rows(expected, grouping);
            }
            assert_eq!(total, expected.len());
            let expected = expected
                .into_iter()
                .skip(PAGE_SIZE)
                .take(PAGE_SIZE)
                .map(compact_row)
                .map(serde_json::to_value)
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(actual, expected);
        }
        Ok(())
    }
}
