use std::collections::BTreeMap;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::json;

use crate::parse_inventory;

use super::{PAGE_SIZE, Row, date, findings};
use crate::api::{ApiResult, Shared, access::Session, stored};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::api) enum EvidenceKind {
    Inventory,
    Evaluation,
}

#[derive(Deserialize)]
pub(in crate::api) struct EvidenceQuery {
    target: i64,
    page: Option<usize>,
}

pub(in crate::api) async fn view_evidence(
    State(app): State<Shared>,
    Extension(session): Extension<Session>,
    Path((kind, record)): Path<(EvidenceKind, i64)>,
    Query(query): Query<EvidenceQuery>,
) -> ApiResult {
    let page = query.page.unwrap_or(1);
    if query.target <= 0 || record <= 0 || page == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    if session
        .target_scope()
        .is_some_and(|ids| !ids.contains(&query.target))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = app.db.advisory();
    let (kind, status, time, description, details, total, rows) = match kind {
        EvidenceKind::Inventory => {
            let mut found = None;
            store
                .portfolio_observations(
                    &[query.target],
                    super::ObservationSelection::Exact(record),
                    true,
                    |row| {
                        found = Some(row);
                        false
                    },
                )
                .await
                .map_err(stored)?;
            let row = found.ok_or(StatusCode::NOT_FOUND)?;
            let raw = row.raw.ok_or(StatusCode::NOT_FOUND)?;
            let inventory = parse_inventory(&raw).map_err(stored)?;
            let dependencies = inventory.dependencies.as_deref().unwrap_or_default();
            let mut edges_by_component = BTreeMap::<_, Vec<_>>::new();
            for edge in dependencies {
                edges_by_component
                    .entry(edge.source_ref.as_str())
                    .or_default()
                    .push(edge);
            }
            let total = inventory.components.len() + usize::from(inventory.subject.is_some());
            let offset = offset(page, total);
            let rows: Vec<_> = inventory
                .components_including_subject()
                .enumerate()
                .skip(offset)
                .take(PAGE_SIZE)
                .map(|(index, component)| Row {
                    id: format!("component-{}", index + 1),
                    title: component.name.clone(),
                    description: component.version.clone().unwrap_or_default(),
                    kind: "Component",
                    status: if component.coverage_warning.is_some() {
                        "Coverage warning"
                    } else if component.purl.is_some() {
                        "Versioned package identity"
                    } else {
                        "No package identity"
                    },
                    target_id: None,
                    target_name: None,
                    date: None,
                    filters: vec![],
                    details: json!({"purl":component.purl,"reported_purl":component.reported_purl,
                        "version":component.version,"type":component.component_type,"ref":component.bom_ref,
                        "parent_ref":component.parent_ref,"licenses":component.licenses,
                        "coverage":component.coverage_warning,"dependencies":component.bom_ref.as_deref()
                            .and_then(|reference| edges_by_component.get(reference))}),
                })
                .collect();
            (
                "Inventory",
                if row.current { "Current" } else { "Historical" },
                row.date,
                format!(
                    "{} components · {} provenance",
                    row.component_count, row.context
                ),
                json!({"snapshot":row.snapshot,"observation":row.id,"format":inventory.format,
                    "context":row.context,"origin":row.origin,"dependency_records":dependencies.len()}),
                total,
                rows,
            )
        }
        EvidenceKind::Evaluation => {
            let mut found = None;
            store
                .portfolio_evaluations(&[query.target], Some(record), true, |row| {
                    found = Some(row);
                    false
                })
                .await
                .map_err(stored)?;
            let row = found.ok_or(StatusCode::NOT_FOUND)?;
            let report = row.report.as_deref().ok_or(StatusCode::NOT_FOUND)?;
            let (rows, coverage) = findings::evaluation_rows(&row, report).map_err(stored)?;
            let total = rows.len();
            let rows = rows
                .into_iter()
                .skip(offset(page, total))
                .take(PAGE_SIZE)
                .collect();
            (
                "Evaluation",
                row.status(),
                row.date,
                format!("{} evaluation #{}", row.provider, row.id),
                json!({"evaluation":row.id,"provider":row.provider,"scan":row.scan,
                    "observation":row.observation,"context":row.context,"current":row.current,
                    "current_inventory":row.current_inventory,"coverage":coverage}),
                total,
                rows,
            )
        }
    };
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    Ok(Json(json!({
        "kind":kind,"status":status,"date":date(time),"description":description,
        "details":details,"rows":rows,"page":page.min(pages),"pages":pages,"total":total
    })))
}

fn offset(page: usize, total: usize) -> usize {
    (page.min(total.div_ceil(PAGE_SIZE).max(1)) - 1) * PAGE_SIZE
}
