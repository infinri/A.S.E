mod access;
mod auth;
mod portfolio;
mod system;

use access::{Principal, authorize, browser_headers, grants, session, view_request};
use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use anyhow::{Result, ensure};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{StatusCode, header},
    middleware,
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore};

use crate::{
    Config, InventoryContext, InventoryOrigin, MAX_SBOM_BYTES, doctor, evaluation, parse_inventory,
    runtime::Database,
    store::{package_behavior, project_purge::ProjectPurgeConflict},
};

#[derive(Clone)]
struct RequestConfig {
    config: Arc<Config>,
    revision: Option<String>,
    managed_profile_protected: bool,
}

struct App {
    db: Database,
    config: Arc<Config>,
    cached_profile: Mutex<Option<RequestConfig>>,
    profile: Option<PathBuf>,
    database_path: Option<PathBuf>,
    token_hash: Option<[u8; 32]>,
    auditor_hash: Option<[u8; 32]>,
    operator_gateway: Option<crate::operator_gateway::OperatorGateway>,
    browser_auth: Option<auth::BrowserAuth>,
    public_dashboard: bool,
    customer_gateway: Option<crate::operator_gateway::CustomerGateway>,
    projects: Vec<crate::project_access::Credential>,
    requests: Semaphore,
    service_runtime: doctor::service::Runtime,
    package_matches: package_behavior::MatchCache,
    technology_projections: portfolio::TechnologyProjections,
}

type Shared = Arc<App>;
type ApiResult<T = Value> = Result<Json<T>, StatusCode>;

fn stored(_: anyhow::Error) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn current_config(app: &Shared) -> Result<RequestConfig, StatusCode> {
    let Some(path) = app.profile.clone() else {
        return Ok(RequestConfig {
            config: app.config.clone(),
            revision: None,
            managed_profile_protected: false,
        });
    };
    let app = app.clone();
    tokio::task::spawn_blocking(move || {
        // Read on every request so atomic replacements and same-size edits take effect.
        let bytes =
            crate::input::read_limited(&path, crate::config::MAX_CONFIG_BYTES).map_err(stored)?;
        let revision = crate::input::sha256_hex(&bytes);
        let mut cache = app
            .cached_profile
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if let Some(current) = cache.as_ref()
            && current.revision.as_ref() == Some(&revision)
        {
            let mut current = current.clone();
            current.managed_profile_protected = current.config.project_api.enabled
                && crate::project_access::check_managed_profile(&path).is_ok();
            return Ok(current);
        }
        let config = Config::parse(&bytes, &path).map_err(stored)?;
        config
            .check_database(&app.config)
            .map_err(|_| StatusCode::CONFLICT)?;
        let current = RequestConfig {
            managed_profile_protected: config.project_api.enabled
                && crate::project_access::check_managed_profile(&path).is_ok(),
            config: Arc::new(config),
            revision: Some(revision),
        };
        *cache = Some(current.clone());
        Ok(current)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
}

async fn health(
    State(app): State<Shared>,
    Extension(RequestConfig { config, .. }): Extension<RequestConfig>,
) -> Json<doctor::Report> {
    Json(doctor::inspect(&config, app.database_path.as_deref()).await)
}

async fn operations_health(
    State(app): State<Shared>,
    Extension(RequestConfig { config, .. }): Extension<RequestConfig>,
) -> Json<doctor::OperationsReport> {
    Json(doctor::inspect_operations(&config, app.database_path.as_deref()).await)
}

async fn dashboard_health(
    State(app): State<Shared>,
    Extension(RequestConfig { config, .. }): Extension<RequestConfig>,
) -> Json<doctor::service::DashboardReport> {
    Json(
        app.service_runtime
            .inspect(
                &config,
                app.database_path.as_deref(),
                app.profile.as_deref(),
            )
            .await,
    )
}

async fn profile(Extension(current): Extension<RequestConfig>) -> Json<Value> {
    Json(match current.revision {
        Some(revision) => crate::profile::describe(&current.config, &revision),
        None => Value::Null,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileChange {
    revision: String,
    change: crate::profile::Change,
}

async fn update_profile(State(app): State<Shared>, Json(input): Json<ProfileChange>) -> ApiResult {
    let path = app.profile.clone().ok_or(StatusCode::CONFLICT)?;
    if let crate::profile::Change::CreateProjectCredential {
        name,
        sha256,
        targets,
    } = &input.change
    {
        let digest =
            crate::project_access::parse_digest(sha256).ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
        if app
            .token_hash
            .is_some_and(|hash| bool::from(hash.ct_eq(&digest)))
            || app
                .auditor_hash
                .is_some_and(|hash| bool::from(hash.ct_eq(&digest)))
            || app
                .operator_gateway
                .as_ref()
                .is_some_and(|gateway| gateway.matches(&digest))
            || app
                .projects
                .iter()
                .any(|project| project.name == *name || project.matches(&digest))
        {
            return Err(StatusCode::CONFLICT);
        }
        if targets.is_empty() || targets.len() > 128 || targets.iter().any(|id| *id < 1) {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let registered = app.db.advisory().list_targets().await.map_err(stored)?;
        if targets
            .iter()
            .any(|id| !registered.iter().any(|row| row.id == *id))
        {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
    }
    let command = crate::profile::ProfileEdit::Manage(input.change);
    let result = tokio::task::spawn_blocking(move || {
        crate::profile::update(&path, Some(&input.revision), Some(&app.config), command)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(result.map_err(|error| {
        if error.is::<crate::profile::Conflict>() {
            StatusCode::CONFLICT
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        }
    })?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RiskSimulation {
    signals: crate::priority::Signals,
    policy: Box<serde_json::value::RawValue>,
    context: Box<serde_json::value::RawValue>,
    ssvc_record: Option<Box<serde_json::value::RawValue>>,
    govulncheck: Option<String>,
}

async fn simulate_risk(Json(input): Json<RiskSimulation>) -> ApiResult {
    let baseline =
        crate::priority::assess(input.signals).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    crate::risk_policy::simulate(
        input.policy.get().as_bytes(),
        input.context.get().as_bytes(),
        input.ssvc_record.as_ref().map(|r| r.get().as_bytes()),
        input.govulncheck.as_deref().map(str::as_bytes),
        baseline,
    )
    .map(Json)
    .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn targets(State(app): State<Shared>) -> ApiResult<Vec<crate::store::Target>> {
    app.db
        .advisory()
        .list_targets()
        .await
        .map(Json)
        .map_err(stored)
}

#[derive(serde::Serialize)]
struct ListedTarget {
    #[serde(flatten)]
    target: crate::store::Target,
    display_name: String,
}

async fn listed_targets(State(app): State<Shared>) -> ApiResult<Vec<ListedTarget>> {
    let Json(targets) = targets(State(app)).await?;
    Ok(Json(
        targets
            .into_iter()
            .map(|target| ListedTarget {
                display_name: crate::grype_triage::project_name(&target.name),
                target,
            })
            .collect(),
    ))
}

async fn register(
    State(app): State<Shared>,
    Json(input): Json<crate::enrollment::Registration>,
) -> ApiResult<crate::store::Target> {
    let target = input
        .register(app.db.advisory(), None, false)
        .await
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Json(target))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PurgeConfirmation {
    confirm: String,
}

async fn purge_project(
    State(app): State<Shared>,
    Extension(Principal(principal)): Extension<Principal>,
    Path(target): Path<i64>,
    Json(input): Json<PurgeConfirmation>,
) -> Result<StatusCode, StatusCode> {
    if target <= 0 || input.confirm != target.to_string() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let purged = app
        .db
        .advisory()
        .purge_project(target, &principal)
        .await
        .map_err(|error| {
            if error.is::<ProjectPurgeConflict>() {
                StatusCode::CONFLICT
            } else {
                stored(error)
            }
        })?;
    if !purged {
        return Err(StatusCode::NOT_FOUND);
    }
    app.technology_projections.clear();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    owner: String,
}

async fn assign_owner(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Json(input): Json<Assignment>,
) -> ApiResult {
    if input.owner.trim().is_empty() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    if !app
        .db
        .advisory()
        .assign_owner(target, &input.owner)
        .await
        .map_err(stored)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(json!({"target":target, "owner":input.owner})))
}

#[derive(Serialize)]
struct InventoryResponse {
    snapshot: crate::store::Snapshot,
    inventory: crate::inventory::Inventory,
}

async fn current_inventory(app: &App, target: i64) -> Result<InventoryResponse, StatusCode> {
    let db = app.db.advisory();
    let (snapshot, raw) = db
        .current_inventory(target)
        .await
        .map_err(stored)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(InventoryResponse {
        snapshot,
        inventory: parse_inventory(&raw).map_err(stored)?,
    })
}

async fn inventory(
    State(app): State<Shared>,
    Path(target): Path<i64>,
) -> ApiResult<InventoryResponse> {
    current_inventory(&app, target).await.map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryPolicyRequest {
    policy: String,
    as_of: chrono::NaiveDate,
    gate: Option<crate::inventory_policy::Gate>,
}

async fn simulate_inventory_policy(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Json(input): Json<InventoryPolicyRequest>,
) -> ApiResult {
    let current = current_inventory(&app, target).await?;
    crate::inventory_policy::evaluate(
        &current.snapshot,
        &current.inventory,
        input.policy.as_bytes(),
        input.as_of,
        input.gate,
    )
    .map(Json)
    .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn graph(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(query): Query<crate::graph::Query>,
) -> Result<Response, StatusCode> {
    #[derive(Serialize)]
    struct GraphResponse<'a> {
        snapshot: crate::store::Snapshot,
        graph: crate::graph::Report<'a>,
    }
    let current = current_inventory(&app, target).await?;
    let graph = crate::graph::analyze(&current.inventory, &query)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Json(GraphResponse {
        snapshot: current.snapshot,
        graph,
    })
    .into_response())
}

async fn import(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    raw: Bytes,
) -> ApiResult<crate::store::Snapshot> {
    let count = parse_inventory(&raw)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?
        .components
        .len();
    let db = app.db.advisory();
    db.target_source(target).await.map_err(|error| {
        if matches!(
            error.downcast_ref::<sqlx::Error>(),
            Some(sqlx::Error::RowNotFound)
        ) {
            StatusCode::NOT_FOUND
        } else {
            stored(error)
        }
    })?;
    let snapshot = db
        .import_inventory(
            target,
            &raw,
            count,
            InventoryOrigin::Import,
            InventoryContext::Unknown,
        )
        .await
        .map_err(stored)?;
    Ok(Json(snapshot))
}

#[derive(Default, Deserialize)]
struct Page {
    #[serde(default)]
    after: i64,
}

fn checked_cursor(after: i64) -> Result<i64, StatusCode> {
    if after < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(after)
}

async fn audit_events(State(app): State<Shared>, Query(page): Query<Page>) -> ApiResult {
    app.db
        .advisory()
        .audit_events(checked_cursor(page.after)?)
        .await
        .map(Json)
        .map_err(stored)
}

async fn java_reachability(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(selector): Query<crate::deployed_reachability::Selector>,
) -> ApiResult {
    crate::java_reachability::show(app.db.advisory(), target, &selector)
        .await
        .map(Json)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn function_reachability(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(selector): Query<crate::deployed_reachability::Selector>,
) -> ApiResult {
    crate::function_reachability::show(app.db.advisory(), target, &selector)
        .await
        .map(Json)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn risk_history(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(page): Query<Page>,
) -> ApiResult {
    if target < 1 {
        return Err(StatusCode::BAD_REQUEST);
    }
    app.db
        .advisory()
        .risk_history(target, checked_cursor(page.after)?)
        .await
        .map(Json)
        .map_err(stored)
}

#[derive(Deserialize)]
struct LifecyclePage {
    #[serde(default)]
    after: i64,
    report: Option<bool>,
    limit: Option<u16>,
    occurrence: Option<i64>,
}

#[derive(Deserialize)]
struct EvidenceQuery {
    evaluation: i64,
    finding: Option<usize>,
    group: Option<usize>,
    critical: Option<u8>,
    #[serde(default)]
    after: usize,
}

async fn evaluation_evidence(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(query): Query<EvidenceQuery>,
) -> ApiResult {
    use crate::finding_evidence::{Severity, load};
    if query.evaluation <= 0
        || [
            query.finding.is_some(),
            query.group.is_some(),
            query.critical.is_some(),
        ]
        .into_iter()
        .filter(|selected| *selected)
        .count()
            > 1
        || query.critical.is_some_and(|value| value != 1)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let evidence = load(app.db.advisory(), target, query.evaluation)
        .await
        .map_err(stored)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let group = if let Some(index) = query.group {
        Some(
            evidence
                .findings
                .iter()
                .find(|row| row.index == index)
                .and_then(|row| row.group_key())
                .ok_or(StatusCode::NOT_FOUND)?,
        )
    } else {
        None
    };
    if let Some(index) = query.finding
        && !evidence.findings.iter().any(|row| row.index == index)
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut rows = evidence
        .findings
        .iter()
        .filter(|row| {
            row.index > query.after
                && query.finding.is_none_or(|index| row.index == index)
                && group.is_none_or(|key| row.group_key() == Some(key))
                && (query.critical.is_none() || row.severity == Severity::Critical)
        })
        .take(51)
        .collect::<Vec<_>>();
    let next = if rows.len() == 51 {
        rows.pop();
        rows.last().map(|row| row.index)
    } else {
        None
    };
    let rows = rows
        .into_iter()
        .map(|row| evidence.match_json(row))
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "project": evidence.project, "scan": evidence.scan, "evaluation": query.evaluation,
        "counts": evidence.counts, "findings": rows, "next_after": next,
    })))
}

async fn lifecycle(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(page): Query<LifecyclePage>,
) -> ApiResult {
    let after = checked_cursor(page.after)?;
    if let Some(occurrence) = page.occurrence {
        if target <= 0 || occurrence <= 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        return app
            .db
            .advisory()
            .occurrence_history(target, occurrence, after)
            .await
            .map(Json)
            .map_err(stored);
    }
    evaluation::lifecycle(
        app.db.advisory(),
        target,
        after,
        page.limit.unwrap_or(100).clamp(1, 100),
        page.report.unwrap_or(true),
    )
    .await
    .map(Json)
    .map_err(stored)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrypeTriageQuery {
    evaluation: i64,
    finding: Option<usize>,
    severity: Option<crate::grype_triage::Severity>,
    #[serde(default)]
    all: bool,
    #[serde(default)]
    review: bool,
    #[serde(default)]
    after: usize,
}

async fn grype_triage(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(query): Query<GrypeTriageQuery>,
) -> ApiResult {
    if target <= 0
        || query.evaluation <= 0
        || query.finding == Some(0)
        || (query.all && (query.severity.is_some() || query.finding.is_some() || query.review))
        || (query.review && query.finding.is_some())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let triage = crate::grype_triage::load(app.db.advisory(), target, query.evaluation, None)
        .await
        .map_err(stored)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let severity = (!query.all).then_some(
        query
            .severity
            .unwrap_or(crate::grype_triage::Severity::Critical),
    );
    let selected = |group: &&Vec<crate::grype_triage::Match>| {
        severity.is_none_or(|severity| group[0].severity == severity)
    };
    let all_rows = if let Some(id) = query.finding {
        triage
            .groups
            .iter()
            .filter(selected)
            .find(|group| group.iter().any(|row| row.id == id))
            .ok_or(StatusCode::NOT_FOUND)?
            .iter()
            .collect::<Vec<_>>()
    } else {
        triage
            .groups
            .iter()
            .filter(selected)
            .flatten()
            .filter(|row| {
                !query.review
                    || row.applicability != crate::inventory::Applicability::InactiveTestData
            })
            .collect()
    };
    let rows = all_rows
        .iter()
        .skip(query.after)
        .take(25)
        .collect::<Vec<_>>();
    let after = query.after.saturating_add(rows.len());
    let next = (after < all_rows.len()).then_some(after);
    Ok(Json(json!({
        "project": triage.project, "target": target, "evaluation": triage.evaluation,
        "scan": triage.scan, "observation": triage.observation, "context": triage.context,
        "source": triage.source, "counts": triage.counts, "matches": rows, "next_after": next,
        "severity": severity, "match_count": all_rows.len(), "languages": triage.languages, "frameworks": triage.frameworks
    })))
}

async fn schedule(
    State(app): State<Shared>,
    Path(target): Path<i64>,
) -> ApiResult<Option<crate::store::schedule::EvaluationSchedule>> {
    app.db
        .advisory()
        .evaluation_schedule(target)
        .await
        .map(Json)
        .map_err(stored)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineSchedule {
    every_seconds: u32,
}

async fn schedule_offline(
    app: State<Shared>,
    target: Path<i64>,
    Json(input): Json<OfflineSchedule>,
) -> ApiResult<crate::store::schedule::EvaluationSchedule> {
    set_schedule(
        app,
        target,
        Json(crate::schedule::Settings::offline(input.every_seconds)),
    )
    .await
}

async fn set_schedule(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Json(settings): Json<crate::schedule::Settings>,
) -> ApiResult<crate::store::schedule::EvaluationSchedule> {
    settings
        .apply(app.db.advisory(), target)
        .await
        .map(Json)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn pause(State(app): State<Shared>, Path(target): Path<i64>) -> ApiResult {
    crate::schedule::pause(app.db.advisory(), target)
        .await
        .map(Json)
        .map_err(stored)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Queue {
    destinations: Vec<String>,
}

async fn enqueue(
    State(app): State<Shared>,
    Extension(RequestConfig { config, .. }): Extension<RequestConfig>,
    Path(evaluation): Path<i64>,
    Json(queue): Json<Queue>,
) -> ApiResult {
    crate::notify::enqueue(
        app.db.advisory(),
        &config.notifications,
        evaluation,
        queue.destinations,
    )
    .await
    .map(Json)
    .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn deliveries(
    State(app): State<Shared>,
    Path(evaluation): Path<i64>,
) -> ApiResult<Vec<crate::store::notifications::DeliveryStatus>> {
    app.db
        .advisory()
        .notification_deliveries(evaluation)
        .await
        .map(Json)
        .map_err(stored)
}

#[derive(Deserialize)]
struct BehaviorImport {
    provider: package_behavior::Provider,
    purl: String,
}

#[derive(Deserialize)]
struct BehaviorPage {
    #[serde(default)]
    after_target: i64,
    #[serde(default)]
    after_event: i64,
}

async fn behavior_list(State(app): State<Shared>, Query(page): Query<Page>) -> ApiResult {
    package_behavior::list(app.db.advisory(), page.after)
        .await
        .map(Json)
        .map_err(stored)
}

async fn behavior_import(
    State(app): State<Shared>,
    Extension(principal): Extension<Principal>,
    Query(input): Query<BehaviorImport>,
    raw: Bytes,
) -> ApiResult {
    package_behavior::import(
        app.db.advisory(),
        input.provider,
        &input.purl,
        &raw,
        &principal.0,
    )
    .await
    .map(Json)
    .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn behavior_show(
    State(app): State<Shared>,
    Extension(RequestConfig { config, .. }): Extension<RequestConfig>,
    Path(evidence): Path<i64>,
    Query(page): Query<BehaviorPage>,
) -> ApiResult {
    if evidence <= 0 || page.after_target < 0 || page.after_event < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    package_behavior::show(
        app.db.advisory(),
        &config,
        evidence,
        page.after_target,
        page.after_event,
        &app.package_matches,
    )
    .await
    .map_err(stored)?
    .map(Json)
    .ok_or(StatusCode::NOT_FOUND)
}

async fn behavior_decide(
    State(app): State<Shared>,
    Extension(principal): Extension<Principal>,
    Path(evidence): Path<i64>,
    Json(input): Json<package_behavior::Decision>,
) -> ApiResult {
    package_behavior::decide(app.db.advisory(), evidence, input, &principal.0)
        .await
        .map(Json)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn behavior_queue(
    State(app): State<Shared>,
    Extension(RequestConfig { config, .. }): Extension<RequestConfig>,
    Path(evidence): Path<i64>,
    Query(page): Query<BehaviorPage>,
) -> ApiResult {
    package_behavior::queue(
        app.db.advisory(),
        &config,
        evidence,
        page.after_target,
        &app.package_matches,
    )
    .await
    .map(Json)
    .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn exposure(
    State(app): State<Shared>,
    Extension(RequestConfig { config, .. }): Extension<RequestConfig>,
    Query(query): Query<crate::store::exposure::Query>,
) -> ApiResult {
    crate::store::exposure::report(app.db.advisory(), &query, config.remediation_sla.as_ref())
        .await
        .map(Json)
        .map_err(stored)
}

async fn remediation_plan(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(selection): Query<crate::remediation_plan::Selection>,
) -> ApiResult {
    crate::remediation_plan::build(app.db.advisory(), target, &selection)
        .await
        .map(Json)
        .map_err(stored)
}

async fn correlation(State(app): State<Shared>, Path(target): Path<i64>) -> ApiResult {
    crate::correlation::correlate(app.db.advisory(), target)
        .await
        .map(Json)
        .map_err(stored)
}

async fn destinations(
    Extension(RequestConfig { config, .. }): Extension<RequestConfig>,
) -> Json<Vec<String>> {
    Json(config.notifications.keys().cloned().collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    for_seconds: u32,
    actor: String,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditFields {
    actor: String,
    reason: String,
}

async fn grant_exception(
    State(app): State<Shared>,
    Path((target, occurrence)): Path<(i64, i64)>,
    Json(input): Json<Grant>,
) -> ApiResult {
    let command = crate::store::exceptions::ExceptionCommand::Grant {
        target,
        occurrence,
        for_seconds: input.for_seconds,
        actor: input.actor,
        reason: input.reason,
    };
    crate::store::exceptions::execute(app.db.advisory(), command)
        .await
        .map(Json)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn revoke_exception(
    State(app): State<Shared>,
    Path((target, exception)): Path<(i64, i64)>,
    Json(input): Json<AuditFields>,
) -> ApiResult {
    let command = crate::store::exceptions::ExceptionCommand::Revoke {
        target,
        exception,
        actor: input.actor,
        reason: input.reason,
    };
    crate::store::exceptions::execute(app.db.advisory(), command)
        .await
        .map(Json)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn exceptions(
    State(app): State<Shared>,
    Path((target, occurrence)): Path<(i64, i64)>,
    Query(page): Query<Page>,
) -> ApiResult {
    let command = crate::store::exceptions::ExceptionCommand::List {
        target,
        occurrence,
        after: checked_cursor(page.after)?,
        limit: 100,
    };
    crate::store::exceptions::execute(app.db.advisory(), command)
        .await
        .map(Json)
        .map_err(stored)
}

#[derive(Deserialize)]
struct RemediationHistoryQuery {
    after: Option<i64>,
    verification: Option<i64>,
}

async fn history(
    State(app): State<Shared>,
    Path((target, occurrence)): Path<(i64, i64)>,
    Query(query): Query<RemediationHistoryQuery>,
) -> ApiResult {
    let store = app.db.advisory();
    let report = if let Some(verification) = query.verification {
        if verification <= 0 || query.after.is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        store
            .remediation_verification(target, occurrence, verification)
            .await
    } else {
        store
            .remediation_history(
                target,
                occurrence,
                checked_cursor(query.after.unwrap_or_default())?,
            )
            .await
    };
    report.map(Json).map_err(stored)
}

pub async fn serve(
    config: Config,
    database_path: Option<PathBuf>,
    profile_path: Option<PathBuf>,
    port: u16,
) -> Result<()> {
    let token_hash = match std::env::var("ASE_API_TOKEN") {
        Ok(token) => {
            ensure!(
                crate::input::is_api_token(&token),
                "ASE_API_TOKEN requires 32 to 1024 visible ASCII characters"
            );
            Some(<[u8; 32]>::from(Sha256::digest(token.as_bytes())))
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let auditor_hash = match std::env::var("ASE_AUDITOR_TOKEN") {
        Ok(auditor) => {
            ensure!(
                crate::input::is_api_token(&auditor),
                "ASE_AUDITOR_TOKEN requires a distinct token of 32 to 1024 visible ASCII characters"
            );
            let hash: [u8; 32] = Sha256::digest(auditor.as_bytes()).into();
            ensure!(
                token_hash != Some(hash),
                "ASE_AUDITOR_TOKEN requires a distinct token of 32 to 1024 visible ASCII characters"
            );
            Some(hash)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let mut reserved: Vec<_> = token_hash.into_iter().collect();
    reserved.extend(auditor_hash);
    let operator_gateway = std::env::var_os("ASE_OPERATOR_GATEWAY_CONFIG")
        .map(|path| {
            crate::operator_gateway::OperatorGateway::load(std::path::Path::new(&path), &reserved)
        })
        .transpose()?;
    reserved.extend(operator_gateway.as_ref().map(|gateway| gateway.digest));
    let customer_gateway = std::env::var_os("ASE_CUSTOMER_GATEWAY_CONFIG")
        .map(|path| {
            crate::operator_gateway::CustomerGateway::load(std::path::Path::new(&path), &reserved)
        })
        .transpose()?;
    reserved.extend(
        customer_gateway
            .as_ref()
            .map(|gateway| gateway.identity.digest),
    );
    let projects = std::env::var_os("ASE_PROJECT_ACCOUNTS")
        .map(|path| crate::project_access::Credential::load(std::path::Path::new(&path), &reserved))
        .transpose()?
        .unwrap_or_default();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let address = listener.local_addr()?;
    let multi_user = operator_gateway.is_some()
        || customer_gateway.is_some()
        || auditor_hash.is_some()
        || std::env::var_os("ASE_PROJECT_ACCOUNTS").is_some()
        || auth::has_managed_project_accounts(&config);
    let monitoring_path = config
        .is_sqlite()
        .then(|| database_path.as_deref().unwrap_or(config.database_path()));
    let browser_auth =
        auth::BrowserAuth::from_environment(address, multi_user, monitoring_path, &config).await?;
    let public_dashboard = token_hash.is_none()
        && auditor_hash.is_none()
        && operator_gateway.is_none()
        && customer_gateway.is_none()
        && projects.is_empty()
        && browser_auth.is_none()
        && !auth::has_managed_project_accounts(&config);
    let db = Database::open(&config, database_path.as_deref()).await?;
    let app = Arc::new(App {
        db,
        config: Arc::new(config),
        cached_profile: Mutex::default(),
        profile: profile_path,
        database_path,
        auditor_hash,
        operator_gateway,
        customer_gateway,
        token_hash,
        browser_auth,
        public_dashboard,
        projects,
        requests: Semaphore::new(8),
        service_runtime: doctor::service::Runtime::start().await,
        package_matches: Default::default(),
        technology_projections: Default::default(),
    });
    let router = router(app, address);
    let _ = writeln!(
        std::io::stderr(),
        "A.S.E. dashboard listening at http://{address}"
    );
    axum::serve(listener, router).await?;
    Ok(())
}

pub async fn auth_user_add(
    path: &std::path::Path,
    username: &str,
    email: Option<&str>,
    password: &str,
    role: &str,
    targets: &[i64],
    initial: bool,
) -> Result<()> {
    auth::user_add(path, username, email, password, role, targets, initial).await
}

pub async fn auth_password_reset(
    path: &std::path::Path,
    username: &str,
    password: &str,
) -> Result<()> {
    auth::password_reset(path, username, password).await
}

pub async fn auth_recovery_code(path: &std::path::Path, username: &str) -> Result<String> {
    auth::recovery_code(path, username).await
}

pub async fn auth_local_activation(path: &std::path::Path, port: u16) -> Result<String> {
    auth::local_activation(path, port).await
}

async fn dashboard_targets(State(app): State<Shared>) -> ApiResult {
    let Json(targets) = targets(State(app)).await?;
    Ok(Json(Value::Array(
        targets.iter().map(|target| {
            json!({"id": target.id, "name": crate::finding_evidence::project_name(&target.name)})
        }).collect()
    )))
}

fn router(app: Shared, address: SocketAddr) -> Router {
    let api = Router::new()
        .route("/session", get(session))
        .route("/access", get(grants))
        .route("/health", get(health))
        .route("/health/operations", get(operations_health))
        .route("/health/dashboard", get(dashboard_health))
        .route("/portfolio/{page}", get(portfolio::view))
        .route(
            "/portfolio/vulnerabilities/detail",
            get(portfolio::view_vulnerability),
        )
        .route(
            "/portfolio/technologies/detail",
            get(portfolio::view_technology),
        )
        .route(
            "/portfolio/evidence/{kind}/{id}",
            get(portfolio::view_evidence),
        )
        .route(
            "/portfolio/activity/detail/{event}",
            get(portfolio::view_activity_detail),
        )
        .route("/audit", get(audit_events))
        .route("/exposure", get(exposure))
        .route(
            "/package-behavior",
            get(behavior_list).post(behavior_import),
        )
        .route("/package-behavior/{evidence}", get(behavior_show))
        .route(
            "/package-behavior/{evidence}/review",
            post(behavior_decide).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/package-behavior/{evidence}/notifications",
            post(behavior_queue),
        )
        .route(
            "/risk/simulate",
            post(simulate_risk).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/profile",
            get(profile)
                .post(update_profile)
                .layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/targets",
            get(listed_targets)
                .post(register)
                .layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/targets/{target}",
            delete(purge_project).layer(DefaultBodyLimit::max(1024)),
        )
        .route("/targets/{target}/graph", get(graph))
        .route(
            "/targets/{target}/inventory-policy",
            post(simulate_inventory_policy).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/targets/{target}/inventory", get(inventory).post(import))
        .route("/targets/{target}/lifecycle", get(lifecycle))
        .route("/targets/{target}/grype-triage", get(grype_triage))
        .route(
            "/targets/{target}/evaluation-evidence",
            get(evaluation_evidence),
        )
        .route(
            "/targets/{target}/function-reachability",
            get(function_reachability),
        )
        .route("/targets/{target}/risk-history", get(risk_history))
        .route(
            "/targets/{target}/java-reachability",
            get(java_reachability),
        )
        .route(
            "/targets/{target}/owner",
            post(assign_owner).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/targets/{target}/schedule",
            get(schedule)
                .post(set_schedule)
                .layer(DefaultBodyLimit::max(8192)),
        )
        .route("/targets/{target}/schedule/offline", post(schedule_offline))
        .route("/targets/{target}/schedule/pause", post(pause))
        .route("/destinations", get(destinations))
        .route("/system-integrations", get(system::integrations))
        .route("/targets/{target}/remediation-plan", get(remediation_plan))
        .route("/targets/{target}/correlation", get(correlation))
        .route(
            "/targets/{target}/exceptions/{occurrence}",
            get(exceptions)
                .post(grant_exception)
                .layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/targets/{target}/exception-records/{exception}/revoke",
            post(revoke_exception).layer(DefaultBodyLimit::max(8192)),
        )
        .route("/targets/{target}/remediations/{occurrence}", get(history))
        .route(
            "/evaluations/{evaluation}/deliveries",
            get(deliveries).post(enqueue),
        )
        .layer(DefaultBodyLimit::max(MAX_SBOM_BYTES))
        .merge(auth::protected_routes())
        .route_layer(middleware::from_fn_with_state(app.clone(), authorize))
        .merge(auth::public_routes());
    let hosts = Arc::new([address.to_string(), format!("localhost:{}", address.port())]);
    let browser = Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../dashboard/index.html")) }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    include_str!("../dashboard/app.js"),
                )
            }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css")],
                    include_str!("../dashboard/app.css"),
                )
            }),
        )
        .route(
            "/system.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    include_str!("../dashboard/system.js"),
                )
            }),
        )
        .route(
            "/infinri-mark.svg",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/svg+xml")],
                    include_str!("../dashboard/infinri-mark.svg"),
                )
            }),
        )
        .route(
            "/infinri-logo-champagne.webp",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/webp")],
                    include_bytes!("../dashboard/infinri-logo-champagne.webp").as_slice(),
                )
            }),
        )
        .route(
            "/fonts/cinzel-variable.woff2",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "font/woff2")],
                    include_bytes!("../dashboard/fonts/cinzel-variable.woff2").as_slice(),
                )
            }),
        )
        .route(
            "/fonts/sourcesans3-variable.woff2",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "font/woff2")],
                    include_bytes!("../dashboard/fonts/sourcesans3-variable.woff2").as_slice(),
                )
            }),
        )
        .route(
            "/fonts/jetbrainsmono-variable.woff2",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "font/woff2")],
                    include_bytes!("../dashboard/fonts/jetbrainsmono-variable.woff2").as_slice(),
                )
            }),
        );
    let view = Router::new()
        .route("/targets", get(dashboard_targets))
        .route("/targets/{target}/graph", get(graph))
        .route("/targets/{target}/inventory", get(inventory))
        .route("/targets/{target}/lifecycle", get(lifecycle))
        .route("/targets/{target}/grype-triage", get(grype_triage))
        .route(
            "/targets/{target}/evaluation-evidence",
            get(evaluation_evidence),
        )
        .route(
            "/targets/{target}/function-reachability",
            get(function_reachability),
        )
        .route(
            "/targets/{target}/java-reachability",
            get(java_reachability),
        )
        .route("/targets/{target}/risk-history", get(risk_history))
        .route("/targets/{target}/remediation-plan", get(remediation_plan))
        .route("/targets/{target}/correlation", get(correlation))
        .route_layer(middleware::from_fn_with_state(app.clone(), view_request));
    browser
        .nest("/api", api)
        .nest("/view-api", view)
        .with_state(app)
        .layer(middleware::from_fn_with_state(hosts, browser_headers))
}
