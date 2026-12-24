use anyhow::Result;
use sqlx::QueryBuilder;

use super::AdvisoryStore;

pub(crate) const ACTIVITY_LIMIT: i64 = 20_000;

pub(crate) struct ActivitySearch<'a> {
    pub targets: Option<&'a [i64]>,
    pub project: Option<i64>,
    pub category: &'a str,
    pub actor: Option<&'a str>,
    pub outcome: Option<&'a str>,
    pub delivery_state: Option<&'a str>,
    pub destination: Option<&'a str>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub needle: &'a str,
    pub oldest: bool,
    pub page: usize,
    pub page_size: i64,
    pub event: Option<(&'a str, i64)>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct ActivityRecord {
    pub total: i64,
    pub id: Option<i64>,
    pub kind: Option<String>,
    pub target_id: Option<i64>,
    pub target_name: Option<String>,
    pub recorded: Option<i64>,
    pub outcome: Option<String>,
    pub actor: Option<String>,
    pub subject: Option<String>,
    pub description: Option<String>,
    pub state: Option<String>,
    pub relation: Option<i64>,
    pub evidence: Option<i64>,
    pub http_status: Option<i64>,
    pub verification: Option<i64>,
    pub findings_added: Option<i64>,
    pub findings_changed: Option<i64>,
    #[sqlx(default)]
    pub delivery_attempts: Option<i32>,
    #[sqlx(default)]
    pub delivery_queued_at: Option<i64>,
    #[sqlx(default)]
    pub delivery_next_attempt: Option<i64>,
    #[sqlx(default)]
    pub delivery_lease_expires: Option<i64>,
}

impl ActivitySearch<'_> {
    fn includes(&self, kind: &str, category: &str) -> bool {
        if let Some((event_kind, _)) = self.event {
            return event_kind == kind;
        }
        if self.actor.is_some() && !matches!(kind, "audit" | "behavior" | "review") {
            return false;
        }
        self.category == category || (kind != "occurrence" && matches!(self.category, "" | "all"))
    }
}

impl AdvisoryStore<'_> {
    pub(crate) async fn activity_records(
        self,
        search: ActivitySearch<'_>,
    ) -> Result<Vec<ActivityRecord>> {
        let ordering = if search.oldest {
            "recorded ASC, events.id ASC, kind ASC"
        } else {
            "recorded DESC, events.id DESC, kind ASC"
        };
        let needle = format!(
            "%{}%",
            search
                .needle
                .replace('!', "!!")
                .replace('%', "!%")
                .replace('_', "!_")
        );
        let offset = i64::try_from(search.page - 1)
            .unwrap_or(i64::MAX)
            .saturating_mul(search.page_size);
        let project = search.project.map(|target| [target]);
        let targets = project
            .as_ref()
            .map(|ids| ids.as_slice())
            .or(search.targets);
        let instance = search.targets.is_none();
        let delivery_table = match search.event {
            Some(("delivery", _)) if instance => Some("notification_deliveries"),
            Some(("package-delivery", _)) if instance => Some("package_behavior_deliveries"),
            _ => None,
        };
        Ok(read!(self, db, {
            let integer = if matches!(self, AdvisoryStore::Mysql(_)) {
                "SIGNED"
            } else {
                "BIGINT"
            };
            let mut query = QueryBuilder::new(
                "WITH events (kind,id,target_id,recorded,outcome,actor,subject,description,state,relation,evidence,http_status,verification) AS (
                    SELECT '',"
            );
            let null_integer = format!("CAST(NULL AS {integer})");
            query
                .push(&null_integer)
                .push(",")
                .push(&null_integer)
                .push(",")
                .push(&null_integer)
                .push(",'',NULL,NULL,NULL,NULL,")
                .push(&null_integer)
                .push(",")
                .push(&null_integer)
                .push(",")
                .push(&null_integer)
                .push(",")
                .push(&null_integer)
                .push(" WHERE 1=0");
            if search.includes("inventory", "inventory") {
                query.push(concat!(
                    " UNION ALL SELECT 'inventory',o.id,i.target_id,",
                    db_millis!("o.first_recorded_at"),
                    ",'success',NULL,",
                    db_text!("o.origin"),
                    ",",
                    db_text!("o.context"),
                    ",NULL,NULL,NULL,NULL,NULL FROM inventory_observations o
                     JOIN inventory_snapshots i ON i.id=o.snapshot_id WHERE 1=1"
                ));
                restrict!(query, targets, "i.target_id");
            }
            if search.includes("evaluation", "evaluation") {
                query.push(concat!(
                    " UNION ALL SELECT 'evaluation',e.id,i.target_id,",
                    db_millis!("e.evaluated_at"),
                    ",'success',NULL,",
                    db_text!("s.provider"),
                    ",",
                    db_text!("o.context"),
                    ",NULL,o.id,NULL,NULL,NULL FROM advisory_evaluations e
                     JOIN provider_scans s ON s.id=e.scan_id
                     JOIN inventory_snapshots i ON i.id=s.snapshot_id
                     JOIN inventory_observations o ON o.id=s.observation_id WHERE 1=1"
                ));
                restrict!(query, targets, "i.target_id");
            }
            if search.includes("occurrence", "security") {
                query.push(concat!(
                    " UNION ALL SELECT 'occurrence',a.id,a.target_id,",
                    db_millis!("e.evaluated_at"),
                    ",'recorded',NULL,",
                    db_text!("a.advisory_id"),
                    ",",
                    db_text!("a.purl"),
                    ",NULL,NULL,e.id,NULL,NULL FROM advisory_occurrences a
                     JOIN advisory_evaluations e ON e.id=a.first_evaluation_id WHERE 1=1"
                ));
                restrict!(query, targets, "a.target_id");
            }
            if instance && search.project.is_none() && search.includes("behavior", "security") {
                query.push(concat!(
                    " UNION ALL SELECT 'behavior',id,NULL,recorded_at*1000,'success',",
                    db_text!("principal"),
                    ",",
                    db_text!("purl"),
                    ",",
                    db_text!("provider"),
                    ",NULL,NULL,NULL,NULL,NULL FROM package_behavior_evidence"
                ));
            }
            if instance && search.includes("remediation", "remediation") {
                query.push(concat!(
                    " UNION ALL SELECT 'remediation',r.id,a.target_id,",
                    db_millis!("r.resolved_at"),
                    ",'success',NULL,",
                    db_text!("a.advisory_id"),
                    ",",
                    db_text!("a.purl"),
                    ",NULL,a.id,r.affected_evaluation_id,NULL,r.id FROM advisory_remediations r
                     JOIN advisory_occurrences a ON a.id=r.occurrence_id WHERE 1=1"
                ));
                restrict!(query, targets, "a.target_id");
            }
            if instance && search.includes("reopened", "remediation") {
                query.push(concat!(
                    " UNION ALL SELECT 'reopened',r.id,a.target_id,",
                    db_millis!("e.evaluated_at"),
                    ",'recorded',NULL,",
                    db_text!("a.advisory_id"),
                    ",",
                    db_text!("a.purl"),
                    ",NULL,a.id,e.id,NULL,r.id FROM advisory_remediations r
                     JOIN advisory_occurrences a ON a.id=r.occurrence_id
                     JOIN advisory_evaluations e ON e.id=r.reopened_evaluation_id WHERE 1=1"
                ));
                restrict!(query, targets, "a.target_id");
            }
            if instance && search.includes("delivery", "notification") {
                query.push(concat!(
                    " UNION ALL SELECT 'delivery',d.id,i.target_id,
                     COALESCE(d.finished_at,d.last_attempt_at,d.queued_at)*1000,
                     CASE d.state WHEN 'delivered' THEN 'success' WHEN 'failed' THEN 'failed' ELSE 'pending' END,
                     NULL,", db_text!("d.destination"), ",", db_text!("d.last_outcome"), ",",
                     db_text!("d.state"), ",r.occurrence_id,d.evaluation_id,NULL,d.remediation_id
                     FROM notification_deliveries d
                     JOIN advisory_evaluations e ON e.id=d.evaluation_id
                     JOIN provider_scans s ON s.id=e.scan_id
                     JOIN inventory_snapshots i ON i.id=s.snapshot_id
                     LEFT JOIN advisory_remediations r ON r.id=d.remediation_id WHERE 1=1"
                ));
                restrict!(query, targets, "i.target_id");
            }
            if instance && search.includes("assessment-failure", "evaluation") {
                query.push(
                    " UNION ALL SELECT 'assessment-failure',s.target_id,s.target_id,
                    s.last_failed_at*1000,'failed',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL
                    FROM evaluation_schedules s WHERE s.last_failed_at IS NOT NULL",
                );
                restrict!(query, targets, "s.target_id");
            }
            if instance && search.includes("package-delivery", "notification") {
                query.push(concat!(
                    " UNION ALL SELECT 'package-delivery',d.id,d.target_id,
                     COALESCE(d.finished_at,d.queued_at)*1000,
                     CASE d.state WHEN 'delivered' THEN 'success' WHEN 'failed' THEN 'failed' ELSE 'pending' END,
                     NULL,", db_text!("d.destination"), ",", db_text!("d.last_outcome"), ",",
                     db_text!("d.state"), ",d.evidence_id,d.observation_id,NULL,NULL
                     FROM package_behavior_deliveries d WHERE 1=1"
                ));
                restrict!(query, targets, "d.target_id");
            }
            if instance && search.project.is_none() && search.includes("review", "security") {
                query.push(concat!(
                    " UNION ALL SELECT 'review',r.id,NULL,r.recorded_at*1000,'recorded',",
                    db_text!("r.principal"), ",", db_text!("e.purl"), ",NULL,",
                    db_text!("r.action"), ",r.evidence_id,NULL,NULL,NULL
                     FROM package_behavior_events r JOIN package_behavior_evidence e ON e.id=r.evidence_id"
                ));
            }
            if instance && search.includes("audit", "audit") {
                let (target, evaluation, package_review) = match self {
                    AdvisoryStore::Sqlite(_) => (
                        "json_extract(resource_ids,'$.target')",
                        "json_extract(resource_ids,'$.evaluation')",
                        "json_extract(resource_ids,'$.evidence')",
                    ),
                    AdvisoryStore::Postgres(_) => (
                        "CAST(resource_ids::json->>'target' AS BIGINT)",
                        "CAST(resource_ids::json->>'evaluation' AS BIGINT)",
                        "CAST(resource_ids::json->>'evidence' AS BIGINT)",
                    ),
                    AdvisoryStore::Mysql(_) => (
                        "CAST(JSON_UNQUOTE(JSON_EXTRACT(resource_ids,'$.target')) AS SIGNED)",
                        "CAST(JSON_UNQUOTE(JSON_EXTRACT(resource_ids,'$.evaluation')) AS SIGNED)",
                        "CAST(JSON_UNQUOTE(JSON_EXTRACT(resource_ids,'$.evidence')) AS SIGNED)",
                    ),
                };
                query
                    .push(" UNION ALL SELECT 'audit',id,")
                    .push(target)
                    .push(
                        ",started_at*1000,CASE
                        WHEN http_status IS NULL THEN 'pending'
                        WHEN http_status BETWEEN 200 AND 299 THEN 'success'
                        WHEN http_status IN (401,403) THEN 'denied'
                        WHEN http_status IN (400,413,415,422) THEN 'rejected'
                        WHEN http_status BETWEEN 500 AND 599 THEN 'failed'
                        ELSE 'other' END,",
                    )
                    .push(db_text!("principal"))
                    .push(",")
                    .push(db_text!("route_template"))
                    .push(",")
                    .push(db_text!("request_method"))
                    .push(",NULL,")
                    .push(package_review)
                    .push(",")
                    .push(evaluation)
                    .push(",http_status,NULL FROM api_audit WHERE 1=1");
                if let Some(target_id) = search.project {
                    query
                        .push(" AND ")
                        .push(target)
                        .push("=")
                        .push_bind(target_id);
                }
            }
            query.push("), eligible AS (
                SELECT events.*,t.name AS target_name FROM events LEFT JOIN targets t ON t.id=events.target_id
                       WHERE recorded IS NOT NULL");
            if let Some((kind, id)) = search.event {
                query
                    .push(" AND kind=")
                    .push_bind(kind)
                    .push(" AND events.id=")
                    .push_bind(id);
            }
            if let Some(from) = search.from {
                query.push(" AND recorded>=").push_bind(from);
            }
            if let Some(to) = search.to {
                query.push(" AND recorded<").push_bind(to);
            }
            if let Some(actor) = search.actor {
                query.push(" AND actor=").push_bind(actor);
            }
            if let Some(outcome) = search.outcome {
                query.push(" AND outcome=").push_bind(outcome);
            }
            if let Some(state) = search.delivery_state {
                query.push(" AND state=").push_bind(state);
            }
            if let Some(destination) = search.destination {
                if matches!(self, AdvisoryStore::Mysql(_)) {
                    query
                        .push(" AND CAST(subject AS BINARY)=CAST(")
                        .push_bind(destination)
                        .push(" AS BINARY)");
                } else {
                    query.push(" AND subject=").push_bind(destination);
                }
            }
            if !search.needle.is_empty() {
                query
                    .push(" AND (LOWER(kind) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(actor) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(t.name) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(subject) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(description) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(outcome) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!')");
            }
            query
                .push(" ORDER BY ")
                .push(ordering)
                .push(" LIMIT ")
                .push_bind(ACTIVITY_LIMIT + 1);
            query.push("), filtered AS (SELECT events.*,ROW_NUMBER() OVER (ORDER BY ")
                .push(ordering)
                .push(") AS position FROM eligible events), counts AS (SELECT COUNT(*) AS total FROM filtered),
                capped AS (SELECT total AS available,CASE WHEN total>")
                .push_bind(ACTIVITY_LIMIT).push(" THEN ").push_bind(ACTIVITY_LIMIT)
                .push(" ELSE total END AS total FROM counts),
                       bounds AS (SELECT total,available,CASE WHEN total=0 THEN 0 WHEN total>")
                .push_bind(offset).push(" THEN ").push_bind(offset)
                .push(" ELSE total-1-((total-1)%").push_bind(search.page_size)
                .push(") END AS page_offset FROM capped)
                SELECT bounds.available AS total,f.id,f.kind,f.target_id,f.target_name,f.recorded,f.outcome,f.actor,
                       f.subject,f.description,f.state,f.relation,f.evidence,f.http_status,f.verification,
                       CASE WHEN f.kind='evaluation' THEN (
                           SELECT COUNT(*) FROM advisory_occurrences a
                           WHERE a.target_id=f.target_id AND a.first_evaluation_id=f.id
                       ) END AS findings_added,
                       CASE WHEN f.kind='evaluation' THEN (
                           SELECT COUNT(*) FROM advisory_occurrence_history h
                           JOIN advisory_occurrences a ON a.id=h.occurrence_id
                           WHERE h.evaluation_id=f.id AND NOT h.baseline AND h.evaluation_id<>a.first_evaluation_id
                       ) END AS findings_changed");
            if delivery_table.is_some() {
                query.push(", d.attempts AS delivery_attempts, d.queued_at AS delivery_queued_at,
                    d.next_attempt_at AS delivery_next_attempt, d.lease_expires_at AS delivery_lease_expires");
            }
            query
                .push(
                    " FROM bounds LEFT JOIN filtered f ON f.position>bounds.page_offset
                   AND f.position<=bounds.page_offset+",
                )
                .push_bind(search.page_size)
                .push(" AND f.position<=")
                .push_bind(ACTIVITY_LIMIT);
            if let Some(table) = delivery_table {
                query
                    .push(" LEFT JOIN ")
                    .push(table)
                    .push(" d ON d.id=f.id");
            }
            query.push(" ORDER BY f.position");
            query.build_query_as().fetch_all(&db.pool).await?
        }))
    }
}
