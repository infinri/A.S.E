use axum::Json;
use serde_json::json;

use crate::api::{ApiResult, stored};
use crate::store::portfolio::EvidenceSearch;

use super::{AdvisoryStore, Filters, PAGE_SIZE, Row, date, project_name};

pub(super) const SORTS: &[(&str, &str)] = &[
    ("newest", "Newest first"),
    ("oldest", "Oldest first"),
    ("name", "Record name"),
];

pub(super) async fn view(
    store: AdvisoryStore<'_>,
    targets: Option<&[i64]>,
    filters: &Filters,
    requested_page: usize,
) -> ApiResult {
    let now = crate::runtime::unix_seconds().map_err(stored)?;
    let needle = filters.q.trim().to_lowercase();
    let provider = filters.provider.as_deref().map(str::to_ascii_lowercase);
    let page = store
        .evidence_page(EvidenceSearch {
            targets,
            filter: &filters.filter,
            provider: provider.as_deref().filter(|value| !value.is_empty()),
            needle: &needle,
            sort: filters.sort.as_deref().unwrap_or_default(),
            page: requested_page,
            page_size: PAGE_SIZE as i64,
        })
        .await
        .map_err(stored)?;
    let totals = &page[0];
    let summary = json!({
        "records": totals.records,
        "current_inventories": totals.current_inventories,
        "assessment_providers": totals.assessment_providers,
        "projects": totals.projects,
        "inventories": totals.inventories,
        "assessments": totals.assessments,
        "package_reviews": totals.package_reviews,
    });
    let total = totals.total as usize;
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let rows: Vec<_> = page
        .into_iter()
        .filter_map(|record| {
            let id = record.id?;
            let record_kind = record.kind.as_deref()?;
            let current_inventory = record.current_inventory.unwrap_or(false);
            let current = record.current.unwrap_or(false);
            let (kind, title, status, details) = match record_kind {
                "inventory" => (
                    "Inventory",
                    format!("Inventory observation #{id}"),
                    if current_inventory {
                        "Current"
                    } else {
                        "Historical"
                    },
                    json!({"observation":id,"snapshot":record.snapshot,"provider":record.provider,
                        "component_count":record.component_count,"context":record.context,
                        "origin":record.origin,"current":current_inventory}),
                ),
                "evaluation" => {
                    let provider = record.provider.as_deref().unwrap_or_default();
                    let label = if provider == "grype" {
                        "Grype"
                    } else {
                        provider
                    };
                    let status = if current {
                        "Latest assessment on selected inventory"
                    } else if current_inventory {
                        "Earlier assessment on selected inventory"
                    } else {
                        "Historical inventory"
                    };
                    (
                        "Evaluation",
                        format!("{label} assessment #{id}"),
                        status,
                        json!({"evaluation":id,"scan":record.scan,"observation":record.observation,
                            "provider":provider,"context":record.context,"current":current,
                            "current_inventory":current_inventory,"scanned_at":record.scanned_at.and_then(date),
                            "freshness":evidence_freshness(record.scanned_at,now)}),
                    )
                }
                _ => (
                    "Package review",
                    record.purl.clone().unwrap_or_default(),
                    "Receipt saved",
                    json!({"behavior":id,"purl":record.purl,"provider":record.provider}),
                ),
            };
            Some(Row {
                id: format!("{record_kind}-{id}"),
                title,
                description: String::new(),
                kind,
                status,
                target_id: record.target_id,
                target_name: record.target_name.as_deref().map(project_name),
                date: record
                    .recorded_at
                    .and_then(chrono::DateTime::from_timestamp_millis)
                    .map(|value| value.to_rfc3339()),
                details,
                filters: vec![],
            })
        })
        .collect();
    let filters: Vec<_> = [
        ("inventory", "Inventories"),
        ("evaluation", "Assessments"),
        ("behavior", "Package Reviews"),
    ]
    .into_iter()
    .filter(|(kind, _)| targets.is_none() || *kind != "behavior")
    .map(|(value, label)| json!({"value":value,"label":label}))
    .collect();
    Ok(Json(json!({
        "rows":rows,"summary":summary,"total":total,"pages":pages,"page":requested_page.min(pages),
        "filters":filters,"limited":false,
        "sorts":SORTS.iter().map(|(value,label)| json!({"value":value,"label":label})).collect::<Vec<_>>()
    })))
}

pub(super) fn evidence_freshness(scanned_at: Option<i64>, now: i64) -> &'static str {
    match crate::doctor::scan_health::provider_scan_freshness(scanned_at, now) {
        "invalid_timestamp" => "unknown",
        status => status,
    }
}
