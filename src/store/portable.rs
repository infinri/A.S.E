use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{AssertSqlSafe, Row, SqlSafeStr, SqlStr, Transaction};

use crate::runtime::Database;

use super::inventory_blob;

// Dependency order is also the insertion order. Only generated backend-specific columns are omitted.
const TABLES: &[(&str, &str)] = &[
    ("targets", "id name source owner created_at"),
    ("project_purges", "target_id"),
    (
        "package_behavior_evidence",
        "id evidence_key release_key purl provider report recorded_at principal",
    ),
    (
        "package_behavior_events",
        "id evidence_id recorded_at principal action reason expires_at",
    ),
    (
        "api_audit",
        "id started_at finished_at principal request_method route_template resource_ids http_status",
    ),
    (
        "inventory_snapshots",
        "id target_id digest raw component_count created_at",
    ),
    (
        "inventory_observations",
        "id snapshot_id origin context first_recorded_at",
    ),
    (
        "inventory_heads",
        "target_id snapshot_id observation_id selection_generation refreshed_at",
    ),
    (
        "provider_scans",
        "id snapshot_id observation_id provider report completed_at",
    ),
    (
        "package_behavior_deliveries",
        "id evidence_id target_id observation_id requires_review destination idempotency_key state attempts queued_at next_attempt_at lease_expires_at finished_at last_outcome",
    ),
    (
        "java_reachability",
        "id observation_id selector_digest recorded_at report",
    ),
    ("advisory_evaluations", "id scan_id report evaluated_at"),
    (
        "advisory_occurrences",
        "id target_id provider purl advisory_id state first_evaluation_id last_match_evaluation_id state_evaluation_id",
    ),
    (
        "advisory_occurrence_history",
        "occurrence_id evaluation_id state baseline",
    ),
    (
        "advisory_exceptions",
        "id occurrence_id granted_at expires_at granted_by reason revoked_at revoked_by revocation_reason",
    ),
    (
        "evaluation_schedules",
        "target_id interval_seconds enabled next_due_at lease_expires_at last_started_at last_finished_at last_succeeded_at last_failed_at consecutive_failures generation rematch_observation_id evaluate_osv scan_grype refresh_inventory",
    ),
    (
        "notification_watermarks",
        "occurrence_id destination urgent_priority",
    ),
    (
        "notification_finding_watermarks",
        "target_id destination selector_digest report",
    ),
    (
        "advisory_remediations",
        "id occurrence_id package_key affected_evaluation_id fixed_scan_id advisory_modified fixed_purls resolved_at reopened_evaluation_id grype_check_scan_id",
    ),
    (
        "notification_deliveries",
        "id evaluation_id destination idempotency_key state attempts queued_at next_attempt_at lease_expires_at last_attempt_at finished_at last_outcome urgent_priority change_report remediation_id",
    ),
];

#[derive(Clone, Copy, PartialEq)]
enum Driver {
    Sqlite,
    Pg,
    Mysql,
}

enum Tx<'a> {
    Sqlite(Transaction<'a, sqlx::Sqlite>),
    Pg(Transaction<'a, sqlx::Postgres>),
    Mysql(Transaction<'a, sqlx::MySql>),
}

impl Tx<'_> {
    fn driver(&self) -> Driver {
        match self {
            Self::Sqlite(_) => Driver::Sqlite,
            Self::Pg(_) => Driver::Pg,
            Self::Mysql(_) => Driver::Mysql,
        }
    }

    async fn commit(self) -> Result<()> {
        match self {
            Self::Sqlite(tx) => tx.commit().await?,
            Self::Pg(tx) => tx.commit().await?,
            Self::Mysql(tx) => tx.commit().await?,
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Number,
    Text,
    Timestamp,
    Bytes,
    Bool,
}

fn kind(column: &str) -> Kind {
    match column {
        "digest" | "raw" | "report" | "fixed_purls" | "selector_digest" | "change_report" => {
            Kind::Bytes
        }
        "created_at" | "first_recorded_at" | "completed_at" | "evaluated_at" | "resolved_at" => {
            Kind::Timestamp
        }
        "enabled" | "evaluate_osv" | "scan_grype" | "refresh_inventory" | "baseline" => Kind::Bool,
        "name" | "source" | "owner" | "origin" | "context" | "provider" | "purl"
        | "advisory_id" | "state" | "granted_by" | "reason" | "revoked_by"
        | "revocation_reason" | "destination" | "idempotency_key" | "last_outcome"
        | "package_key" | "advisory_modified" | "principal" | "request_method"
        | "route_template" | "resource_ids" | "evidence_key" | "release_key" | "action" => {
            Kind::Text
        }
        _ => Kind::Number,
    }
}

fn select(table: &str, columns: &[&str], driver: Driver) -> String {
    let expressions = columns.iter().map(|&col| match (driver, kind(col)) {
        (Driver::Sqlite, _) if table == "inventory_heads" && col == "snapshot_id" =>
            "(SELECT s.id FROM inventory_snapshots s WHERE s.target_id = inventory_heads.target_id AND s.digest = inventory_heads.digest)".into(),
        (Driver::Pg, Kind::Number) => format!("CAST({col} AS BIGINT)"),
        (Driver::Pg, Kind::Bool) => format!("CAST(CAST({col} AS INTEGER) AS BIGINT)"),
        (Driver::Mysql, Kind::Number | Kind::Bool) => format!("CAST({col} AS SIGNED)"),
        (Driver::Mysql, Kind::Text) => format!("CAST({col} AS BINARY)"),
        (Driver::Mysql, Kind::Timestamp) => format!("CONCAT(LEFT(DATE_FORMAT({col}, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z')"),
        _ => col.into(),
    }).collect::<Vec<String>>().join(",");
    let order = if table == "notification_watermarks" {
        match driver {
            Driver::Pg => "occurrence_id,destination COLLATE \"C\"",
            _ => "occurrence_id,destination",
        }
    } else if table == "notification_finding_watermarks" {
        match driver {
            Driver::Pg => "target_id,destination COLLATE \"C\",selector_digest",
            _ => "target_id,destination,selector_digest",
        }
    } else if table == "advisory_occurrence_history" {
        "occurrence_id,evaluation_id"
    } else {
        columns[0]
    };
    format!("SELECT {expressions} FROM {table} ORDER BY {order}")
}

fn insert(table: &str, columns: &[&str], driver: Driver) -> String {
    let mut names = columns.to_vec();
    let mut params = Vec::new();
    for (i, col) in columns.iter().enumerate() {
        let param = match driver {
            Driver::Pg => format!("${}", i + 1),
            Driver::Sqlite if table == "inventory_heads" && *col == "snapshot_id" => {
                names[i] = "digest";
                "(SELECT digest FROM inventory_snapshots WHERE id = ?)".into()
            }
            Driver::Mysql if kind(col) == Kind::Timestamp => {
                "STR_TO_DATE(?, '%Y-%m-%dT%H:%i:%s.%fZ')".into()
            }
            _ => "?".into(),
        };
        params.push(param);
    }
    let identity = if driver == Driver::Pg && columns[0] == "id" {
        " OVERRIDING SYSTEM VALUE"
    } else {
        ""
    };
    format!(
        "INSERT INTO {table} ({}){identity} VALUES ({})",
        names.join(","),
        params.join(",")
    )
}

enum Value {
    Number(Option<i64>),
    Text(Option<String>),
    Bytes(Option<Vec<u8>>),
    Bool(Option<bool>),
}

impl Value {
    fn hash(&self, hash: &mut Sha256) {
        fn append(hash: &mut Sha256, bytes: Option<&[u8]>) {
            if let Some(bytes) = bytes {
                hash.update([1]);
                hash.update((bytes.len() as u64).to_be_bytes());
                hash.update(bytes);
            } else {
                hash.update([0]);
            }
        }
        match self {
            Self::Number(v) => append(hash, v.map(i64::to_be_bytes).as_ref().map(|v| &v[..])),
            Self::Text(v) => append(hash, v.as_deref().map(str::as_bytes)),
            Self::Bytes(v) => append(hash, v.as_deref()),
            Self::Bool(v) => append(hash, v.map(|b| [u8::from(b)]).as_ref().map(|v| &v[..])),
        }
    }
}

async fn write(tx: &mut Tx<'_>, statement: &SqlStr, values: &[Value]) -> Result<()> {
    macro_rules! execute {
        ($tx:expr) => {{
            let mut query = sqlx::query(statement.clone());
            for v in values {
                query = match v {
                    Value::Number(v) => query.bind(*v),
                    Value::Bool(v) => query.bind(*v),
                    Value::Text(v) => query.bind(v.as_deref()),
                    Value::Bytes(v) => query.bind(v.as_deref()),
                };
            }
            query
                .execute(&mut **$tx)
                .await
                .map_err(|error| match error {
                    sqlx::Error::Database(rejection) => anyhow::anyhow!(
                        "destination rejected row (database code {})",
                        rejection.code().as_deref().unwrap_or("unknown")
                    ),
                    other => anyhow::Error::from(other),
                })?;
        }};
    }
    match tx {
        Tx::Sqlite(t) => execute!(t),
        Tx::Pg(t) => execute!(t),
        Tx::Mysql(t) => execute!(t),
    }
    Ok(())
}

#[derive(PartialEq, Eq, serde::Serialize)]
pub struct Evidence {
    rows: u64,
    sha256: String,
}

async fn scan(
    tx: &mut Tx<'_>,
    table: &str,
    columns: &[&str],
    mut dest: Option<&mut Tx<'_>>,
) -> Result<Evidence> {
    let driver = tx.driver();
    let sql = select(table, columns, driver);
    let statement = dest
        .as_ref()
        .map(|d| insert(table, columns, d.driver()))
        .unwrap_or_default();
    // Dynamic SQL uses only names from TABLES and generated parameters. Record values are bound.
    let statement = AssertSqlSafe(Arc::new(statement)).into_sql_str();
    let mut rows = 0;
    let mut hash = Sha256::new();
    macro_rules! read {
        ($tx:expr) => {{
            let mut stream = sqlx::query(AssertSqlSafe(sql)).fetch(&mut **$tx);
            while let Some(row) = stream.try_next().await? {
                let mut values = Vec::with_capacity(columns.len());
                for (i, col) in columns.iter().enumerate() {
                    if *col == "raw" {
                        let raw = inventory_blob::decode_owned(row.try_get(i)?)?;
                        let value = Value::Bytes(Some(raw));
                        value.hash(&mut hash);
                        if dest.is_some()
                            && let Value::Bytes(Some(raw)) = value
                        {
                            let stored = inventory_blob::encode(&raw)?;
                            values.push(Value::Bytes(Some(match stored {
                                std::borrow::Cow::Borrowed(_) => raw,
                                std::borrow::Cow::Owned(stored) => stored,
                            })));
                        }
                        continue;
                    }
                    let value = match kind(col) {
                        Kind::Bytes => Value::Bytes(row.try_get(i)?),
                        Kind::Number => Value::Number(row.try_get(i)?),
                        Kind::Bool => {
                            let n: Option<i64> = row.try_get(i)?;
                            ensure!(matches!(n, Some(0 | 1)), "invalid boolean in {table}.{col}");
                            Value::Bool(n.map(|x| x == 1))
                        }
                        Kind::Text if driver == Driver::Mysql => {
                            let bytes: Option<Vec<u8>> = row.try_get(i)?;
                            Value::Text(bytes.map(String::from_utf8).transpose()?)
                        }
                        _ => Value::Text(row.try_get(i)?),
                    };
                    value.hash(&mut hash);
                    values.push(value);
                }
                if let Some(dest) = dest.as_deref_mut() {
                    write(dest, &statement, &values).await?;
                }
                rows += 1;
            }
        }};
    }
    match tx {
        Tx::Sqlite(t) => read!(t),
        Tx::Pg(t) => read!(t),
        Tx::Mysql(t) => read!(t),
    }
    Ok(Evidence {
        rows,
        sha256: hex::encode(hash.finalize()),
    })
}

pub async fn transfer(
    source: &Database,
    destination: &Database,
    verify_only: bool,
) -> Result<BTreeMap<String, Evidence>> {
    async fn begin(db: &Database, source: bool) -> Result<Tx<'_>> {
        Ok(match db {
            Database::Sqlite(db) => Tx::Sqlite(
                db.pool
                    .begin_with(if source { "BEGIN" } else { "BEGIN IMMEDIATE" })
                    .await?,
            ),
            Database::Postgres(db) => Tx::Pg(
                db.pool
                    .begin_with(if source {
                        "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"
                    } else {
                        "BEGIN"
                    })
                    .await?,
            ),
            Database::Mysql(db) => {
                let mut conn = db.pool.acquire().await?;
                conn.close_on_drop();
                sqlx::query(if source {
                    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"
                } else {
                    "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"
                })
                .execute(&mut *conn)
                .await?;
                Tx::Mysql(Transaction::begin(conn, None).await?)
            }
        })
    }
    let mut src = begin(source, true).await?;
    let mut dst = begin(destination, verify_only).await?;
    if !verify_only {
        for &(table, _) in TABLES {
            let check = format!("SELECT 1 FROM {table} LIMIT 1");
            let empty = match &mut dst {
                Tx::Sqlite(tx) => sqlx::query(AssertSqlSafe(check))
                    .fetch_optional(&mut **tx)
                    .await?
                    .is_none(),
                Tx::Pg(tx) => {
                    sqlx::query(AssertSqlSafe(format!(
                        "LOCK TABLE {table} IN EXCLUSIVE MODE"
                    )))
                    .execute(&mut **tx)
                    .await?;
                    sqlx::query(AssertSqlSafe(check))
                        .fetch_optional(&mut **tx)
                        .await?
                        .is_none()
                }
                Tx::Mysql(tx) => sqlx::query(AssertSqlSafe(format!("{check} FOR UPDATE")))
                    .fetch_optional(&mut **tx)
                    .await?
                    .is_none(),
            };
            ensure!(
                empty,
                "destination contains {table} records; choose an empty database"
            );
        }
    }
    let mut evidence = BTreeMap::new();
    for &(table, cols) in TABLES {
        let columns = cols.split_whitespace().collect::<Vec<_>>();
        let copied = scan(
            &mut src,
            table,
            &columns,
            (!verify_only).then_some(&mut dst),
        )
        .await
        .with_context(|| format!("copying {table}"))?;
        if !verify_only
            && columns[0] == "id"
            && table != "targets"
            && let Tx::Pg(tx) = &mut dst
        {
            let max: Option<i64> =
                sqlx::query_scalar(AssertSqlSafe(format!("SELECT MAX(id) FROM {table}")))
                    .fetch_one(&mut **tx)
                    .await?;
            let next = max
                .unwrap_or(0)
                .max(0)
                .checked_add(1)
                .context("identity exhausted")?;
            sqlx::query(AssertSqlSafe(format!(
                "ALTER TABLE {table} ALTER COLUMN id RESTART WITH {next}"
            )))
            .execute(&mut **tx)
            .await?;
        }
        evidence.insert(table.to_owned(), copied);
    }
    if !verify_only {
        match &mut dst {
            Tx::Pg(tx) => {
                let floor: i64 = sqlx::query_scalar(
                    "SELECT greatest(coalesce((SELECT max(id) FROM targets), 0),
                                     coalesce((SELECT max(target_id) FROM project_purges), 0))",
                )
                .fetch_one(&mut **tx)
                .await?;
                let next = floor.checked_add(1).context("target identity exhausted")?;
                sqlx::query(AssertSqlSafe(format!(
                    "ALTER TABLE targets ALTER COLUMN id RESTART WITH {next}"
                )))
                .execute(&mut **tx)
                .await?;
            }
            Tx::Mysql(tx) => {
                let retired: Option<i64> = sqlx::query_scalar(
                    "SELECT max(target_id) FROM project_purges
                     WHERE target_id > coalesce((SELECT max(id) FROM targets), 0)",
                )
                .fetch_one(&mut **tx)
                .await?;
                if let Some(id) = retired {
                    // An explicit insert advances InnoDB's AUTO_INCREMENT inside the transfer.
                    sqlx::query("INSERT INTO targets (id,name,source) VALUES (?, '', '')")
                        .bind(id)
                        .execute(&mut **tx)
                        .await?;
                    sqlx::query("DELETE FROM targets WHERE id = ?")
                        .bind(id)
                        .execute(&mut **tx)
                        .await?;
                }
            }
            Tx::Sqlite(_) => {}
        }
    }
    for &(table, cols) in TABLES {
        let columns = cols.split_whitespace().collect::<Vec<_>>();
        let verified = scan(&mut dst, table, &columns, None)
            .await
            .with_context(|| format!("verifying {table}"))?;
        ensure!(
            evidence[table] == verified,
            "destination verification mismatch in {table}"
        );
    }
    src.commit().await?;
    dst.commit().await?;
    Ok(evidence)
}
