use std::collections::BTreeMap;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;

use crate::parse_inventory;

use super::{PAGE_SIZE, Row, date, evidence_list::evidence_freshness, findings, project_name};
use crate::api::{Shared, access::Session, stored};
use crate::store::{advisory::AdvisoryStore, portfolio::ObservationSelection};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::api) enum EvidenceKind {
    Inventory,
    Evaluation,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawEvidence {
    Inventory,
    Evaluation,
    Provider,
}

#[derive(Deserialize)]
pub(in crate::api) struct EvidenceQuery {
    target: Option<i64>,
    page: Option<usize>,
    advisory: Option<String>,
    summary: Option<bool>,
    raw: Option<RawEvidence>,
}

pub(in crate::api) async fn view_evidence(
    State(app): State<Shared>,
    Extension(session): Extension<Session>,
    Path((kind, record)): Path<(EvidenceKind, i64)>,
    Query(query): Query<EvidenceQuery>,
) -> Result<Response, StatusCode> {
    let page = query.page.unwrap_or(1);
    if query.target.is_some_and(|target| target <= 0)
        || record <= 0
        || page == 0
        || query
            .advisory
            .as_ref()
            .is_some_and(|value| value.len() > 512)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let inventory = matches!(kind, EvidenceKind::Inventory);
    if query
        .raw
        .is_some_and(|raw| inventory != matches!(raw, RawEvidence::Inventory))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let scope = session.target_scope();
    let store = app.db.advisory();
    let target = match query.target {
        Some(target) if scope.is_some_and(|ids| !ids.contains(&target)) => {
            return Err(StatusCode::FORBIDDEN);
        }
        Some(target) => target,
        None => store
            .evidence_target(inventory, record, scope)
            .await
            .map_err(stored)?
            .ok_or(StatusCode::NOT_FOUND)?,
    };
    if let Some(raw) = query.raw.filter(|_| !inventory) {
        let saved = store
            .saved_evaluation(target, record)
            .await
            .map_err(stored)?
            .ok_or(StatusCode::NOT_FOUND)?;
        let bytes = match raw {
            RawEvidence::Provider => saved.scan_report,
            _ => saved.evaluation_report,
        };
        return Ok(raw_response(bytes));
    }
    if inventory {
        inventory_detail(store, target, record, page, &query).await
    } else {
        evaluation_detail(store, target, record, page, &query).await
    }
}

async fn inventory_detail(
    store: AdvisoryStore<'_>,
    target: i64,
    record: i64,
    page: usize,
    query: &EvidenceQuery,
) -> Result<Response, StatusCode> {
    let mut found = None;
    store
        .portfolio_observations(
            &[target],
            ObservationSelection::Exact(record),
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
    if query.raw.is_some() {
        return Ok(raw_response(raw));
    }
    let summary = query.summary == Some(true);
    let inventory = parse_inventory(&raw).ok();
    let dependencies = inventory
        .as_ref()
        .and_then(|value| value.dependencies.as_deref());
    let total = inventory.as_ref().map_or(0, |value| {
        value.components.len() + usize::from(value.subject.is_some())
    });
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = page.min(pages);
    let rows: Vec<Row> = if let Some(inventory) = inventory.as_ref().filter(|_| !summary) {
        let mut edges_by_component = BTreeMap::<_, Vec<_>>::new();
        for edge in dependencies.unwrap_or_default() {
            edges_by_component
                .entry(edge.source_ref.as_str())
                .or_default()
                .push(edge);
        }
        inventory
            .components_including_subject()
            .enumerate()
            .skip((page - 1) * PAGE_SIZE)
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
            .collect()
    } else {
        vec![]
    };
    let mut related = if summary || page == 1 {
        store
            .assessments_for_observation(target, row.id, (PAGE_SIZE + 1) as i64)
            .await
            .map_err(stored)?
    } else {
        vec![]
    };
    let more = related.len() > PAGE_SIZE;
    related.truncate(PAGE_SIZE);
    let related: Vec<_> = related
        .into_iter()
        .map(|entry| {
            json!({
                "evaluation":entry.evaluation,"provider":entry.provider,"date":date(entry.date)
            })
        })
        .collect();
    Ok(Json(json!({
        "kind":"Inventory",
        "status":if row.current { "Current" } else { "Historical" },
        "date":date(row.date),"target_id":target,"target_name":row.target_name.as_deref().map(project_name),
        "description":format!("{} components · {} provenance",row.component_count,row.context),
        "details":{
            "snapshot":row.snapshot,"observation":row.id,
            "format":inventory.as_ref().map(|value| value.format.as_str()),
            "spec_version":inventory.as_ref().map(|value| value.spec_version.as_str()),
            "collected_at":inventory.as_ref().and_then(|value| value.timestamp.as_deref()),
            "generators":inventory.as_ref().map(|value| &value.generators),
            "context":row.context,"origin":row.origin,"current":row.current,
            "provider":(row.origin == "syft").then_some("syft"),
            "dependency_records":dependencies.map(<[_]>::len),
            "component_count":row.component_count,"digest":row.digest.map(hex::encode),
            "available":inventory.is_some(),
            "related_assessments":related,"more_related_assessments":more
        },
        "rows":rows,"page":page,"pages":pages,"total":total
    })).into_response())
}

async fn evaluation_detail(
    store: AdvisoryStore<'_>,
    target: i64,
    record: i64,
    page: usize,
    query: &EvidenceQuery,
) -> Result<Response, StatusCode> {
    let mut found = None;
    store
        .portfolio_evaluations(&[target], Some(record), true, false, |row| {
            found = Some(row);
            false
        })
        .await
        .map_err(stored)?;
    let row = found.ok_or(StatusCode::NOT_FOUND)?;
    let summary = query.summary == Some(true);
    let mut projection = row.report.as_deref().and_then(|report| {
        findings::evaluation_records(&row, report, query.advisory.as_deref(), page, summary).ok()
    });
    if row.provider == "OSV"
        && row.current
        && let Some(view) = projection.as_mut()
    {
        let advisories: Vec<_> = view.rows.iter().map(|entry| entry.id.as_str()).collect();
        let occurrences = store
            .occurrences_for_evidence(target, row.id, &advisories)
            .await
            .map_err(stored)?;
        let occurrences: BTreeMap<_, _> = occurrences
            .iter()
            .map(|entry| ((entry.advisory.as_str(), entry.purl.as_str()), entry.id))
            .collect();
        for entry in &mut view.rows {
            if let Some(packages) = entry.details["matched_packages"].as_array_mut() {
                for package in packages {
                    if let Some(id) = package["purl"]
                        .as_str()
                        .and_then(|purl| occurrences.get(&(entry.id.as_str(), purl)))
                    {
                        package["vulnerability_id"] = json!(format!("occurrence-{id}"));
                    }
                }
            }
        }
    }
    let coverage = projection.as_ref().and_then(|view| view.coverage.as_ref());
    let coverage_status = match (
        coverage.and_then(|value| value["status"].as_str()),
        row.provider.as_str(),
    ) {
        (Some("partial"), _) => "partial",
        (Some("queried"), _) => "queried",
        (_, "grype") => coverage
            .and_then(|value| value["provider_ignored_matches"].as_u64())
            .map(crate::doctor::scan_health::grype_coverage)
            .unwrap_or("unavailable"),
        _ => "unavailable",
    };
    let mut remediation = if summary || page == 1 {
        store
            .remediations_for_evidence(target, row.id, row.scan, (PAGE_SIZE + 1) as i64)
            .await
            .map_err(stored)?
    } else {
        vec![]
    };
    let more = remediation.len() > PAGE_SIZE;
    remediation.truncate(PAGE_SIZE);
    let now = crate::runtime::unix_seconds().map_err(stored)?;
    Ok(Json(json!({
        "kind":"Evaluation","status":row.status(),"date":date(row.date),"target_id":target,
        "target_name":row.target_name.as_deref().map(project_name),
        "description":format!("{} evaluation #{}",row.provider,row.id),
        "details":{
            "evaluation":row.id,"provider":row.provider,"scan":row.scan,
            "observation":row.observation,"context":row.context,"current":row.current,
            "current_inventory":row.current_inventory,"coverage":coverage,"coverage_status":coverage_status,
            "snapshot":row.snapshot,"component_count":row.component_count,"digest":row.digest.map(hex::encode),
            "scanned_at":date(row.scanned_at),"freshness":evidence_freshness(Some(row.scanned_at),now),
            "available":projection.is_some(),
            "provider_metadata":projection.as_ref().and_then(|view| view.metadata.as_ref()),
            "related_remediations":remediation,"more_related_remediations":more
        },
        "rows":projection.as_ref().map_or(&[][..], |view| &view.rows),
        "page":projection.as_ref().map_or(1, |view| view.page),
        "pages":projection.as_ref().map_or(1, |view| view.pages),
        "total":projection.as_ref().map_or(0, |view| view.total)
    })).into_response())
}

fn raw_response(raw: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
        raw,
    )
        .into_response()
}
