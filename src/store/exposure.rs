use std::{collections::BTreeSet, time::SystemTime};

use anyhow::{Result, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::QueryBuilder;

use super::advisory::AdvisoryStore;

#[derive(clap::Args, Deserialize)]
pub struct Query {
    #[arg(long)]
    advisory: String,
    #[arg(long, default_value_t = 0)]
    #[serde(default)]
    after: i64,
    /// Review deadline measured in calendar days from initial detection or verified reopening.
    #[arg(long)]
    sla_days: Option<u16>,
}

#[derive(sqlx::FromRow, Serialize)]
struct Exposure {
    id: i64,
    target_id: i64,
    owner: Option<String>,
    purl: String,
    provider: String,
    started: String,
    scan_id: i64,
    snapshot_id: i64,
    evidence: String,
}

pub(super) const CLASSIFICATION: &str = "CASE WHEN r.id IS NOT NULL AND r.reopened_evaluation_id IS NULL THEN 'verified_resolved'
                   WHEN o.state != 'observed' THEN o.state
                   WHEN h.observation_id = s.observation_id AND NOT EXISTS
                      (SELECT 1 FROM provider_scans n WHERE n.observation_id = s.observation_id AND n.provider = s.provider AND n.id > s.id)
                      THEN 'observed_on_selection' ELSE 'historical_match' END";

const OCCURRENCES: &str = " FROM advisory_occurrences o JOIN targets t ON t.id = o.target_id
                JOIN advisory_evaluations e ON e.id = o.last_match_evaluation_id
                JOIN provider_scans s ON s.id = e.scan_id
                JOIN advisory_evaluations initial_eval ON initial_eval.id = o.first_evaluation_id
                LEFT JOIN inventory_heads h ON h.target_id = o.target_id
                LEFT JOIN advisory_remediations r ON r.id =
                  (SELECT MAX(history.id) FROM advisory_remediations history WHERE history.occurrence_id = o.id)
                LEFT JOIN advisory_evaluations reopened ON reopened.id = r.reopened_evaluation_id
                WHERE o.advisory_id = ";

#[derive(Clone, Serialize)]
pub(crate) struct ConfirmedExposure {
    pub minimum: Option<u64>,
    coverage: &'static str,
    advisory: String,
    source: &'static str,
    scope: &'static str,
    observed_at_unix_seconds: i64,
    current_scan_id: i64,
}

pub(crate) async fn confirmed(
    store: AdvisoryStore<'_>,
    advisory: &str,
    target: i64,
    scan: &super::StoredScan,
    packages: &BTreeSet<&str>,
) -> ConfirmedExposure {
    let (selectors, suffix) = match store {
        AdvisoryStore::Sqlite(_) => ("SELECT value FROM json_each(", ")"),
        AdvisoryStore::Postgres(_) => ("SELECT jsonb_array_elements_text(", "::jsonb)"),
        AdvisoryStore::Mysql(_) => (
            "SELECT BINARY selectors.purl FROM JSON_TABLE(",
            ", '$[*]' COLUMNS (purl VARCHAR(2048) PATH '$')) AS selectors",
        ),
    };
    let count = with_store!(store, db, {
        let mut sql = QueryBuilder::new("SELECT COUNT(*) FROM (SELECT DISTINCT o.target_id ");
        sql.push(OCCURRENCES).push_bind(advisory).push(" AND (").push(CLASSIFICATION)
            .push(") = 'observed_on_selection' AND EXISTS (SELECT 1 FROM inventory_observations p WHERE p.id=s.observation_id AND p.context='deployed')");
        if scan.provenance.context == "deployed" && !packages.is_empty() {
            sql.push(" UNION SELECT t.id FROM targets t WHERE t.id=")
                .push_bind(target)
                .push(" AND (SELECT COUNT(DISTINCT o.purl) ")
                .push(OCCURRENCES)
                .push_bind(advisory)
                .push(" AND o.target_id=")
                .push_bind(target)
                .push(" AND o.provider=")
                .push_bind(&scan.provider)
                .push(" AND r.id IS NOT NULL AND r.reopened_evaluation_id IS NULL AND o.purl IN (")
                .push(selectors)
                .push_bind(serde_json::json!(packages).to_string())
                .push(suffix)
                .push(")) < ")
                .push_bind(packages.len() as i64);
        }
        sql.push(") AS confirmed_projects");
        sql.build_query_scalar::<i64>().fetch_one(&db.pool).await
    });
    let minimum = count.ok().and_then(|n| u64::try_from(n).ok());
    ConfirmedExposure {
        minimum,
        coverage: if minimum.is_some() {
            "lower_bound"
        } else {
            "unavailable"
        },
        source: "current_deployed_occurrences_and_evaluated_match",
        current_scan_id: scan.id,
        scope: "selected_database",
        advisory: advisory.to_owned(),
        observed_at_unix_seconds: DateTime::<Utc>::from(SystemTime::now()).timestamp(),
    }
}

pub async fn report(
    store: AdvisoryStore<'_>,
    query: &Query,
    policy: Option<&crate::config::RemediationSla>,
) -> Result<Value> {
    ensure!(
        !query.advisory.is_empty()
            && query.advisory.len() <= 128
            && query.after >= 0
            && query.sla_days.is_none_or(|d| (1..=3650).contains(&d)),
        "invalid exposure query"
    );
    macro_rules! read {
        ($db:expr, $columns:literal) => {{
            let mut sql = QueryBuilder::new(concat!(
                "SELECT o.id, o.target_id, t.owner, e.scan_id, s.snapshot_id, ",
                $columns,
                ", "
            ));
            sql.push(CLASSIFICATION)
                .push(" AS evidence ")
                .push(OCCURRENCES);
            sql.push_bind(&query.advisory)
                .push(" AND o.id > ")
                .push_bind(query.after)
                .push(" ORDER BY o.id LIMIT 101");
            sql.build_query_as::<Exposure>()
                .fetch_all(&$db.pool)
                .await?
        }};
    }
    let mut rows = match store {
        AdvisoryStore::Sqlite(db) => read!(db, "o.purl, o.provider, COALESCE(reopened.evaluated_at, initial_eval.evaluated_at) AS started"),
        AdvisoryStore::Postgres(db) => read!(db, "o.purl, o.provider, COALESCE(reopened.evaluated_at, initial_eval.evaluated_at) AS started"),
        AdvisoryStore::Mysql(db) => read!(db, "CONVERT(o.purl USING utf8mb4) AS purl, CONVERT(o.provider USING utf8mb4) AS provider,
            DATE_FORMAT(COALESCE(reopened.evaluated_at, initial_eval.evaluated_at), '%Y-%m-%dT%H:%i:%s.%fZ') AS started"),
    };
    let next = super::page_cursor(&mut rows, 100, |row| row.id);
    let now: DateTime<Utc> = SystemTime::now().into();
    let mut findings = Vec::new();
    for row in rows {
        let policy_days = policy.map(|p| {
            row.owner
                .as_ref()
                .and_then(|o| p.owner_days.get(o))
                .copied()
                .unwrap_or(p.default_days)
        });
        let effective_days = query.sla_days.or(policy_days);
        let deadline = effective_days
            .map(|days| -> Result<_> {
                Ok(DateTime::parse_from_rfc3339(&row.started)? + TimeDelta::days(days.into()))
            })
            .transpose()?;
        let status = match (row.evidence.as_str(), deadline) {
            ("verified_resolved", _) => "resolved",
            ("observed_on_selection", Some(due)) if now > due => "overdue",
            ("observed_on_selection", Some(_)) => "within_deadline",
            _ => "unknown",
        };
        findings.push(json!({"occurrence":row, "effective_days":effective_days, "due_at":deadline.map(|d| d.to_rfc3339()), "sla_status":status}));
    }
    Ok(
        json!({"advisory":query.advisory, "scope":"selected_database", "as_of":now.to_rfc3339(),
        "sla_days":query.sla_days,"sla_policy_version":policy.map(|p| &p.version),
        "deadline_source":if query.sla_days.is_some() {"simulation"} else if policy.is_some() {"active_profile"} else {"unknown"},
        "unobserved_exposure":"unknown","findings":findings,"next_after":next}),
    )
}
