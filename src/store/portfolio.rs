use anyhow::Result;
use futures_util::TryStreamExt;
use sqlx::QueryBuilder;

use super::{advisory::AdvisoryStore, inventory_blob};

pub(crate) const TARGET_LIMIT: usize = 400;
pub(crate) const RECORD_LIMIT: usize = 2_000;
pub(crate) const RECENT_ACTIVITY_LIMIT: usize = 10;

pub(crate) enum ObservationSelection {
    Portfolio,
    Exact(i64),
    Recent,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Project {
    pub id: i64,
    pub name: String,
    pub source: String,
    pub owner: Option<String>,
    pub date: i64,
    pub observation: Option<i64>,
    pub refreshed_at: Option<i64>,
    pub enabled: Option<bool>,
    pub next_due_at: Option<i64>,
    pub interval_seconds: Option<i64>,
    pub last_succeeded_at: Option<i64>,
    pub failures: Option<i64>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Observation {
    pub id: i64,
    pub target: i64,
    pub snapshot: i64,
    pub context: String,
    pub origin: String,
    pub date: i64,
    pub current: bool,
    pub component_count: i64,
    pub raw: Option<Vec<u8>>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Evaluation {
    pub id: i64,
    pub target: i64,
    pub scan: i64,
    pub observation: i64,
    pub provider: String,
    pub context: String,
    pub date: i64,
    pub scanned_at: i64,
    pub current: bool,
    pub current_inventory: bool,
    pub report: Option<Vec<u8>>,
    pub osv_matches: Option<Vec<u8>>,
}

impl Evaluation {
    pub(crate) fn status(&self) -> &'static str {
        if self.current {
            "Current inventory"
        } else if self.current_inventory {
            "Earlier evaluation"
        } else {
            "Historical inventory"
        }
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct Occurrence {
    pub id: i64,
    pub target: i64,
    pub advisory: String,
    pub purl: String,
    pub provider: String,
    pub state: String,
    pub first_evaluation: i64,
    pub last_evaluation: i64,
    pub state_evaluation: i64,
    pub last_scan: i64,
    pub observation: i64,
    pub date: i64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub last_evaluated_at: i64,
    pub classification: String,
    pub selected_observation: bool,
    pub context: String,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Remediation {
    pub id: i64,
    pub target: i64,
    pub occurrence: i64,
    pub advisory: String,
    pub purl: String,
    pub provider: String,
    pub date: i64,
    pub fixed_scan: i64,
    pub reopened_evaluation: Option<i64>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Audit {
    pub id: i64,
    pub principal: String,
    pub request_method: String,
    pub route_template: String,
    pub date: i64,
    pub http_status: Option<i64>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Delivery {
    pub id: i64,
    pub target: i64,
    pub evaluation: i64,
    pub remediation: Option<i64>,
    pub state: String,
    pub destination: String,
    pub date: i64,
}

macro_rules! epoch {
    (sqlite, $field:literal) => {
        concat!("unixepoch(", $field, ")")
    };
    (postgres, $field:literal) => {
        concat!(
            "floor(extract(epoch FROM ",
            $field,
            "::timestamptz))::bigint"
        )
    };
    (mysql, $field:literal) => {
        concat!("CAST(floor(UNIX_TIMESTAMP(", $field, ")) AS SIGNED)")
    };
}

macro_rules! utf8 {
    (mysql, $field:literal) => {
        concat!("CONVERT(", $field, " USING utf8mb4)")
    };
    ($other:ident, $field:literal) => {
        $field
    };
}

macro_rules! restrict {
    ($query:ident, $scope:expr, $column:literal) => {
        if let Some(ids) = $scope {
            if ids.is_empty() {
                $query.push(" AND 1=0");
            } else {
                $query.push(concat!(" AND ", $column, " IN ("));
                let mut separated = $query.separated(",");
                for id in ids {
                    separated.push_bind(*id);
                }
                $query.push(")");
            }
        }
    };
}

macro_rules! read {
    ($self:expr, $db:ident, $operation:block) => {
        match $self {
            AdvisoryStore::Sqlite($db) => read!(sqlite, $operation),
            AdvisoryStore::Postgres($db) => read!(postgres, $operation),
            AdvisoryStore::Mysql($db) => read!(mysql, $operation),
        }
    };
    ($dialect:ident, $operation:block) => {{
        #[allow(unused_macros)]
        macro_rules! db_epoch {
            ($field:literal) => {
                epoch!($dialect, $field)
            };
        }
        #[allow(unused_macros)]
        macro_rules! db_text {
            ($field:literal) => {
                utf8!($dialect, $field)
            };
        }
        $operation
    }};
}

impl AdvisoryStore<'_> {
    pub(crate) async fn portfolio_projects(self, scope: Option<&[i64]>) -> Result<Vec<Project>> {
        Ok(read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "SELECT t.id,t.name,t.source,t.owner,",
                db_epoch!("t.created_at"),
                " AS date,
                 h.observation_id AS observation,h.refreshed_at,s.enabled,s.next_due_at,
                 s.interval_seconds,s.last_succeeded_at,s.consecutive_failures AS failures
                 FROM targets t LEFT JOIN inventory_heads h ON h.target_id=t.id
                 LEFT JOIN evaluation_schedules s ON s.target_id=t.id WHERE 1=1"
            ));
            restrict!(query, scope, "t.id");
            query
                .push(" ORDER BY t.id DESC LIMIT ")
                .push_bind((TARGET_LIMIT + 1) as i64);
            query.build_query_as().fetch_all(&db.pool).await?
        }))
    }

    pub(crate) async fn portfolio_current_inventories(
        self,
        ids: &[i64],
        known: &[(i64, [u8; 32])],
        mut visit: impl FnMut(i64, Option<[u8; 32]>, Option<Vec<u8>>) -> bool,
    ) -> Result<()> {
        read!(self, db, {
            let mut query = QueryBuilder::new("SELECT s.id,s.digest,");
            if known.is_empty() {
                query.push("s.raw");
            } else {
                query.push("CASE WHEN ");
                let mut keys = query.separated(" OR ");
                for (id, digest) in known {
                    keys.push("(s.id = ")
                        .push_bind_unseparated(*id)
                        .push_unseparated(" AND s.digest = ")
                        .push_bind_unseparated(digest.as_slice())
                        .push_unseparated(")");
                }
                query.push(" THEN NULL ELSE s.raw END");
            }
            query.push(
                " FROM inventory_heads h
                  JOIN inventory_observations o ON o.id=h.observation_id
                  JOIN inventory_snapshots s ON s.id=o.snapshot_id AND s.target_id=h.target_id
                  WHERE 1=1",
            );
            restrict!(query, Some(ids), "s.target_id");
            query
                .push(" ORDER BY o.id DESC LIMIT ")
                .push_bind((RECORD_LIMIT + 1) as i64);
            let mut rows = query
                .build_query_as::<(i64, Vec<u8>, Option<Vec<u8>>)>()
                .fetch(&db.pool);
            while let Some((id, digest, raw)) = rows.try_next().await? {
                if !visit(
                    id,
                    digest.try_into().ok(),
                    raw.map(inventory_blob::decode_owned).transpose()?,
                ) {
                    break;
                }
            }
        });
        Ok(())
    }

    pub(crate) async fn portfolio_observations(
        self,
        ids: &[i64],
        selection: ObservationSelection,
        load_inventory: bool,
        mut visit: impl FnMut(Observation) -> bool,
    ) -> Result<()> {
        read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "SELECT o.id,s.target_id AS target,o.snapshot_id AS snapshot,",
                db_text!("o.context"),
                " AS context,",
                db_text!("o.origin"),
                " AS origin,",
                db_epoch!("o.first_recorded_at"),
                " AS date,
                 CASE WHEN h.observation_id=o.id THEN TRUE ELSE FALSE END AS current,
                 s.component_count,"
            ));
            query
                .push(if load_inventory { "s.raw" } else { "NULL" })
                .push(
                    " AS raw FROM inventory_observations o
                       JOIN inventory_snapshots s ON s.id=o.snapshot_id
                       LEFT JOIN inventory_heads h ON h.target_id=s.target_id WHERE 1=1",
                );
            match selection {
                ObservationSelection::Exact(id) => {
                    query.push(" AND o.id=").push_bind(id);
                }
                ObservationSelection::Portfolio if load_inventory => {
                    query.push(" AND h.observation_id=o.id");
                }
                ObservationSelection::Portfolio => (),
                ObservationSelection::Recent => {
                    query.push(concat!(
                        " AND o.id IN (SELECT id FROM (SELECT id FROM (SELECT o.id,",
                        db_epoch!("o.first_recorded_at"),
                        " AS date FROM inventory_observations o
                          JOIN inventory_snapshots s ON s.id=o.snapshot_id WHERE 1=1"
                    ));
                    restrict!(query, Some(ids), "s.target_id");
                    query
                        .push(" ORDER BY o.id DESC LIMIT ")
                        .push_bind(RECORD_LIMIT as i64)
                        .push(") bounded ORDER BY date DESC, ")
                        .push(match self {
                            AdvisoryStore::Sqlite(_) | AdvisoryStore::Postgres(_) => {
                                "CAST(id AS TEXT)"
                            }
                            AdvisoryStore::Mysql(_) => "CAST(id AS CHAR)",
                        })
                        .push(" LIMIT ")
                        .push_bind(RECENT_ACTIVITY_LIMIT as i64)
                        .push(") recent)");
                }
            }
            restrict!(query, Some(ids), "s.target_id");
            query
                .push(" ORDER BY o.id DESC LIMIT ")
                .push_bind((RECORD_LIMIT + 1) as i64);
            let mut rows = query.build_query_as::<Observation>().fetch(&db.pool);
            while let Some(mut row) = rows.try_next().await? {
                row.raw = row
                    .raw
                    .take()
                    .map(inventory_blob::decode_owned)
                    .transpose()?;
                if !visit(row) {
                    break;
                }
            }
        });
        Ok(())
    }

    pub(crate) async fn portfolio_evaluations(
        self,
        ids: &[i64],
        lookup: Option<i64>,
        load_reports: bool,
        mut visit: impl FnMut(Evaluation) -> bool,
    ) -> Result<()> {
        read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "SELECT e.id,i.target_id AS target,s.id AS scan,s.observation_id AS observation,",
                db_text!("s.provider"),
                " AS provider,",
                db_text!("o.context"),
                " AS context,",
                db_epoch!("e.evaluated_at"),
                " AS date,",
                db_epoch!("s.completed_at"),
                " AS scanned_at,
                 CASE WHEN s.observation_id=h.observation_id THEN TRUE ELSE FALSE END AS current_inventory,
                 CASE WHEN s.observation_id=h.observation_id AND NOT EXISTS (
                   SELECT 1 FROM provider_scans newer WHERE newer.observation_id=s.observation_id
                     AND newer.provider=s.provider AND newer.id>s.id
                 ) AND NOT EXISTS (
                   SELECT 1 FROM advisory_evaluations newer WHERE newer.scan_id=s.id AND newer.id>e.id
                 ) THEN TRUE ELSE FALSE END AS current,"
            ));
            query
                .push(if load_reports {
                    "CASE WHEN s.provider='grype' THEN s.report ELSE e.report END"
                } else {
                    "NULL"
                })
                .push(" AS report,")
                .push(if load_reports {
                    "CASE WHEN s.provider='OSV' THEN s.report ELSE NULL END"
                } else {
                    "NULL"
                })
                .push(
                    " AS osv_matches FROM advisory_evaluations e
                       JOIN provider_scans s ON s.id=e.scan_id
                       JOIN inventory_snapshots i ON i.id=s.snapshot_id
                       JOIN inventory_observations o ON o.id=s.observation_id
                       LEFT JOIN inventory_heads h ON h.target_id=i.target_id WHERE 1=1",
                );
            if let Some(id) = lookup {
                query.push(" AND e.id=").push_bind(id);
            } else if load_reports {
                query.push(" AND (s.provider<>'grype' OR e.id=(SELECT MAX(latest.id) FROM advisory_evaluations latest WHERE latest.scan_id=s.id))");
            }
            restrict!(query, Some(ids), "i.target_id");
            query
                .push(" ORDER BY e.id DESC LIMIT ")
                .push_bind((RECORD_LIMIT + 1) as i64);
            let mut rows = query.build_query_as().fetch(&db.pool);
            while let Some(row) = rows.try_next().await? {
                if !visit(row) {
                    break;
                }
            }
        });
        Ok(())
    }

    pub(crate) async fn portfolio_occurrences(
        self,
        ids: &[i64],
        limit: usize,
    ) -> Result<Vec<Occurrence>> {
        Ok(read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "SELECT o.id,o.target_id AS target,",
                db_text!("o.advisory_id"),
                " AS advisory,",
                db_text!("o.purl"),
                " AS purl,",
                db_text!("o.provider"),
                " AS provider,",
                db_text!("o.state"),
                " AS state,o.first_evaluation_id AS first_evaluation,
                 o.last_match_evaluation_id AS last_evaluation,o.state_evaluation_id AS state_evaluation,
                 s.id AS last_scan,s.observation_id AS observation,",
                db_text!("obs.context"),
                " AS context,",
                db_epoch!("first_e.evaluated_at"),
                " AS date,",
                db_epoch!("first_scan.completed_at"),
                " AS first_seen,",
                db_epoch!("s.completed_at"),
                " AS last_seen,",
                db_epoch!("e.evaluated_at"),
                " AS last_evaluated_at,
                 CASE WHEN h.observation_id=s.observation_id THEN TRUE ELSE FALSE END AS selected_observation,"
            ));
            query.push(super::exposure::CLASSIFICATION)
                .push(" AS classification FROM advisory_occurrences o
                    JOIN advisory_evaluations first_e ON first_e.id=o.first_evaluation_id
                    JOIN provider_scans first_scan ON first_scan.id=first_e.scan_id
                    JOIN advisory_evaluations e ON e.id=o.last_match_evaluation_id
                    JOIN provider_scans s ON s.id=e.scan_id
                    JOIN inventory_observations obs ON obs.id=s.observation_id
                    LEFT JOIN inventory_heads h ON h.target_id=o.target_id
                    LEFT JOIN advisory_remediations r ON r.id=(
                        SELECT MAX(history.id) FROM advisory_remediations history WHERE history.occurrence_id=o.id)
                    WHERE 1=1");
            restrict!(query, Some(ids), "o.target_id");
            query
                .push(" ORDER BY o.id DESC LIMIT ")
                .push_bind((limit + 1) as i64);
            query.build_query_as().fetch_all(&db.pool).await?
        }))
    }

    pub(crate) async fn portfolio_remediations(self, ids: &[i64]) -> Result<Vec<Remediation>> {
        Ok(read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "SELECT r.id,a.target_id AS target,a.id AS occurrence,", db_text!("a.advisory_id"),
                " AS advisory,", db_text!("a.purl"), " AS purl,", db_text!("a.provider"),
                " AS provider,", db_epoch!("r.resolved_at"), " AS date,
                 r.fixed_scan_id AS fixed_scan,r.reopened_evaluation_id AS reopened_evaluation
                 FROM advisory_remediations r JOIN advisory_occurrences a ON r.occurrence_id=a.id WHERE 1=1"
            ));
            restrict!(query, Some(ids), "a.target_id");
            query
                .push(" ORDER BY r.id DESC LIMIT ")
                .push_bind((RECORD_LIMIT + 1) as i64);
            query.build_query_as().fetch_all(&db.pool).await?
        }))
    }

    pub(crate) async fn portfolio_audit(self) -> Result<Vec<Audit>> {
        Ok(read!(self, db, {
            sqlx::query_as(concat!(
                "SELECT id,",
                db_text!("principal"),
                " AS principal,",
                db_text!("request_method"),
                " AS request_method,",
                db_text!("route_template"),
                " AS route_template, started_at AS date,http_status
                FROM api_audit ORDER BY id DESC LIMIT 101"
            ))
            .fetch_all(&db.pool)
            .await?
        }))
    }

    pub(crate) async fn portfolio_deliveries(self, ids: &[i64]) -> Result<Vec<Delivery>> {
        Ok(read!(self, db, {
            let mut query = QueryBuilder::new(concat!(
                "SELECT d.id,i.target_id AS target,d.evaluation_id AS evaluation,d.remediation_id AS remediation,",
                db_text!("d.state"),
                " AS state,",
                db_text!("d.destination"),
                " AS destination,
                 COALESCE(d.finished_at,d.last_attempt_at,d.queued_at) AS date
                 FROM notification_deliveries d
                 JOIN advisory_evaluations e ON e.id=d.evaluation_id
                 JOIN provider_scans s ON s.id=e.scan_id
                 JOIN inventory_snapshots i ON i.id=s.snapshot_id WHERE 1=1"
            ));
            restrict!(query, Some(ids), "i.target_id");
            query.push(" ORDER BY d.id DESC LIMIT 101");
            query.build_query_as().fetch_all(&db.pool).await?
        }))
    }
}
