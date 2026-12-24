use anyhow::Result;
use serde::Serialize;
use sqlx::QueryBuilder;

use super::{AdvisoryStore, CURRENT_EVALUATION};

pub(crate) struct EvidenceSearch<'a> {
    pub targets: Option<&'a [i64]>,
    pub filter: &'a str,
    pub provider: Option<&'a str>,
    pub needle: &'a str,
    pub sort: &'a str,
    pub page: usize,
    pub page_size: i64,
}

#[derive(sqlx::FromRow)]
pub(crate) struct EvidencePageRow {
    pub records: i64,
    pub current_inventories: i64,
    pub assessment_providers: i64,
    pub projects: i64,
    pub inventories: i64,
    pub assessments: i64,
    pub package_reviews: i64,
    pub total: i64,
    pub id: Option<i64>,
    pub kind: Option<String>,
    pub target_id: Option<i64>,
    pub target_name: Option<String>,
    pub provider: Option<String>,
    pub origin: Option<String>,
    pub context: Option<String>,
    pub recorded_at: Option<i64>,
    pub current_inventory: Option<bool>,
    pub current: Option<bool>,
    pub snapshot: Option<i64>,
    pub observation: Option<i64>,
    pub scan: Option<i64>,
    pub scanned_at: Option<i64>,
    pub component_count: Option<i64>,
    pub purl: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct RelatedAssessment {
    pub evaluation: i64,
    pub provider: String,
    pub date: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct RelatedRemediation {
    pub id: i64,
    pub occurrence: i64,
    pub advisory: String,
    pub provider: String,
    pub purl: String,
}

#[derive(sqlx::FromRow)]
pub(crate) struct RelatedOccurrence {
    pub id: i64,
    pub advisory: String,
    pub purl: String,
}

impl AdvisoryStore<'_> {
    pub(crate) async fn evidence_target(
        self,
        inventory: bool,
        record: i64,
        targets: Option<&[i64]>,
    ) -> Result<Option<i64>> {
        Ok(read!(self, db, {
            let mut query = QueryBuilder::new(if inventory {
                "SELECT i.target_id FROM inventory_observations o
                 JOIN inventory_snapshots i ON i.id=o.snapshot_id WHERE o.id="
            } else {
                "SELECT i.target_id FROM advisory_evaluations e
                 JOIN provider_scans s ON s.id=e.scan_id
                 JOIN inventory_snapshots i ON i.id=s.snapshot_id WHERE e.id="
            });
            query.push_bind(record);
            restrict!(query, targets, "i.target_id");
            query.build_query_scalar().fetch_optional(&db.pool).await?
        }))
    }

    pub(crate) async fn evidence_page(
        self,
        search: EvidenceSearch<'_>,
    ) -> Result<Vec<EvidencePageRow>> {
        let oldest = "recorded_at ASC, id ASC, kind";
        let newest = "recorded_at DESC, id DESC, kind";
        let ordering = match search.sort {
            "oldest" => oldest,
            "name" => {
                "LOWER(CASE kind WHEN 'inventory' THEN 'Inventory observation' WHEN 'evaluation' THEN provider ELSE purl END), recorded_at DESC, id DESC, kind"
            }
            _ => newest,
        };
        let needle = format!(
            "%{}%",
            search
                .needle
                .replace('!', "!!")
                .replace('%', "!%")
                .replace('_', "!_")
        );
        let requested_offset = i64::try_from(search.page - 1)
            .unwrap_or(i64::MAX)
            .saturating_mul(search.page_size);
        Ok(read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "WITH records AS (
                 SELECT 'inventory' AS kind,o.id,i.target_id,t.name AS target_name,
                    CASE WHEN o.origin='syft' THEN 'syft' ELSE NULL END AS provider,",
                db_text!("o.origin"),
                " AS origin,",
                db_text!("o.context"),
                " AS context,",
                db_millis!("o.first_recorded_at"),
                " AS recorded_at,
                    CASE WHEN h.observation_id=o.id THEN TRUE ELSE FALSE END AS current_inventory,
                    FALSE AS current, i.id AS snapshot,o.id AS observation,NULL AS scan,
                    NULL AS purl,NULL AS scanned_at
                 FROM inventory_observations o JOIN inventory_snapshots i ON i.id=o.snapshot_id
                 JOIN targets t ON t.id=i.target_id
                 LEFT JOIN inventory_heads h ON h.target_id=i.target_id WHERE 1=1"
            ));
            restrict!(query, search.targets, "i.target_id");
            query.push(concat!(
                " UNION ALL SELECT 'evaluation',e.id,i.target_id,t.name,",
                db_text!("s.provider"),
                ",NULL,",
                db_text!("o.context"),
                ",",
                db_millis!("e.evaluated_at"),
                ",CASE WHEN s.observation_id=h.observation_id THEN TRUE ELSE FALSE END,
                 CASE WHEN "
            ));
            query.push(CURRENT_EVALUATION).push(concat!(
                " THEN TRUE ELSE FALSE END,i.id,o.id,s.id,NULL,",
                db_epoch!("s.completed_at"),
                "
                  FROM advisory_evaluations e JOIN provider_scans s ON s.id=e.scan_id
                  JOIN inventory_snapshots i ON i.id=s.snapshot_id
                  JOIN inventory_observations o ON o.snapshot_id=i.id AND o.id=s.observation_id
                  JOIN targets t ON t.id=i.target_id
                  LEFT JOIN inventory_heads h ON h.target_id=i.target_id WHERE 1=1",
            ));
            restrict!(query, search.targets, "i.target_id");
            if search.targets.is_none() {
                query.push(concat!(
                    " UNION ALL SELECT 'behavior',id,NULL,NULL,",
                    db_text!("provider"),
                    ",NULL,NULL,recorded_at*1000,FALSE,FALSE,NULL,NULL,NULL,",
                    db_text!("purl"),
                    ",NULL FROM package_behavior_evidence"
                ));
            }
            query
                .push("), summary AS (
                    SELECT COUNT(*) AS records,
                        COUNT(CASE WHEN kind='inventory' AND current_inventory THEN 1 END) AS current_inventories,
                        COUNT(DISTINCT CASE WHEN kind='evaluation' THEN provider END) AS assessment_providers,
                        COUNT(DISTINCT target_id) AS projects,
                        COUNT(CASE WHEN kind='inventory' THEN 1 END) AS inventories,
                        COUNT(CASE WHEN kind='evaluation' THEN 1 END) AS assessments,
                        COUNT(CASE WHEN kind='behavior' THEN 1 END) AS package_reviews
                    FROM records
                ), filtered AS (
                    SELECT records.*, ROW_NUMBER() OVER (ORDER BY ")
                .push(ordering)
                .push(") AS position FROM records WHERE 1=1");
            if !matches!(search.filter, "" | "all") {
                query.push(" AND kind=").push_bind(search.filter);
            }
            if let Some(provider) = search.provider {
                query.push(" AND LOWER(provider)=").push_bind(provider);
            }
            if !search.needle.is_empty() {
                query
                    .push(" AND (LOWER(target_name) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(provider) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(purl) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(context) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(origin) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR ");
                if matches!(self, AdvisoryStore::Mysql(_)) {
                    query.push("CONCAT(kind,'-',id)");
                } else {
                    query.push("(kind || '-' || id)");
                }
                query
                    .push(" LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!' OR LOWER(CASE kind ");
                if matches!(self, AdvisoryStore::Mysql(_)) {
                    query.push(
                        "WHEN 'inventory' THEN CONCAT('Inventory observation #',id)
                        WHEN 'evaluation' THEN CONCAT(provider,' assessment #',id)
                        ELSE CONCAT('Package review #',id) ",
                    );
                } else {
                    query.push(
                        "WHEN 'inventory' THEN 'Inventory observation #' || id
                        WHEN 'evaluation' THEN provider || ' assessment #' || id
                        ELSE 'Package review #' || id ",
                    );
                }
                query
                    .push("END) LIKE ")
                    .push_bind(&needle)
                    .push(" ESCAPE '!')");
            }
            query
                .push("), counts AS (SELECT COUNT(*) AS total FROM filtered),
                    bounds AS (SELECT total, CASE WHEN total=0 THEN 0 WHEN total > ")
                .push_bind(requested_offset)
                .push(" THEN ").push_bind(requested_offset)
                .push(" ELSE total-1-((total-1)%").push_bind(search.page_size)
                .push(") END AS page_offset FROM counts)
                    SELECT summary.*,bounds.total,r.id,r.kind,r.target_id,r.target_name,r.provider,
                           r.origin,r.context,r.recorded_at,r.current_inventory,r.current,r.snapshot,
                           r.observation,r.scan,
                           CASE WHEN r.kind='inventory' THEN (
                               SELECT component_count FROM inventory_snapshots i WHERE i.id=r.snapshot
                           ) END AS component_count,
                           r.purl,r.scanned_at
                    FROM summary CROSS JOIN bounds LEFT JOIN filtered r
                        ON r.position>bounds.page_offset AND r.position<=bounds.page_offset+")
                .push_bind(search.page_size)
                .push(" ORDER BY r.position");
            query.build_query_as().fetch_all(&db.pool).await?
        }))
    }

    pub(crate) async fn assessments_for_observation(
        self,
        target: i64,
        observation: i64,
        limit: i64,
    ) -> Result<Vec<RelatedAssessment>> {
        Ok(read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "SELECT e.id AS evaluation,",
                db_text!("s.provider"),
                " AS provider,",
                db_epoch!("e.evaluated_at"),
                " AS date
                 FROM provider_scans s JOIN advisory_evaluations e ON e.scan_id=s.id
                 JOIN inventory_snapshots i ON i.id=s.snapshot_id
                 WHERE i.target_id="
            ));
            query
                .push_bind(target)
                .push(" AND s.observation_id=")
                .push_bind(observation)
                .push(" ORDER BY e.evaluated_at DESC,e.id DESC LIMIT ")
                .push_bind(limit);
            query.build_query_as().fetch_all(&db.pool).await?
        }))
    }

    pub(crate) async fn remediations_for_evidence(
        self,
        target: i64,
        evaluation: i64,
        scan: i64,
        limit: i64,
    ) -> Result<Vec<RelatedRemediation>> {
        Ok(read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "SELECT r.id,a.id AS occurrence,",
                db_text!("a.advisory_id"),
                " AS advisory,",
                db_text!("a.provider"),
                " AS provider,",
                db_text!("a.purl"),
                " AS purl
                 FROM advisory_remediations r JOIN advisory_occurrences a ON a.id=r.occurrence_id
                 WHERE a.target_id="
            ));
            query
                .push_bind(target)
                .push(" AND (r.affected_evaluation_id=")
                .push_bind(evaluation)
                .push(" OR r.reopened_evaluation_id=")
                .push_bind(evaluation)
                .push(" OR r.fixed_scan_id=")
                .push_bind(scan)
                .push(" OR r.grype_check_scan_id=")
                .push_bind(scan)
                .push(") ORDER BY r.id DESC LIMIT ")
                .push_bind(limit);
            query.build_query_as().fetch_all(&db.pool).await?
        }))
    }

    pub(crate) async fn occurrences_for_evidence(
        self,
        target: i64,
        evaluation: i64,
        advisories: &[&str],
    ) -> Result<Vec<RelatedOccurrence>> {
        if advisories.is_empty() {
            return Ok(vec![]);
        }
        Ok(read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "SELECT id,",
                db_text!("advisory_id"),
                " AS advisory,",
                db_text!("purl"),
                " AS purl FROM advisory_occurrences WHERE provider='OSV' AND target_id="
            ));
            query
                .push_bind(target)
                .push(" AND last_match_evaluation_id=")
                .push_bind(evaluation)
                .push(" AND advisory_id IN (");
            let mut in_list = query.separated(",");
            for advisory in advisories {
                in_list.push_bind(*advisory);
            }
            query.push(")");
            query.build_query_as().fetch_all(&db.pool).await?
        }))
    }
}
