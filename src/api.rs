use std::{
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, MatchedPath, Path, Query, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore};

use crate::{
    Config, InventoryContext, InventoryOrigin, MAX_SBOM_BYTES, doctor, evaluation, parse_inventory,
    runtime::Database, store::package_behavior,
};

#[derive(Clone)]
struct RequestConfig {
    config: Arc<Config>,
    revision: Option<String>,
}

struct App {
    db: Database,
    config: Arc<Config>,
    cached_profile: Mutex<Option<RequestConfig>>,
    profile: Option<PathBuf>,
    database_path: Option<PathBuf>,
    token_hash: [u8; 32],
    auditor_hash: Option<[u8; 32]>,
    operator_gateway: Option<crate::operator_gateway::OperatorGateway>,
    projects: Vec<crate::project_access::Credential>,
    requests: Semaphore,
    package_matches: package_behavior::MatchCache,
}

#[derive(Clone, serde::Serialize)]
struct Session {
    role: &'static str,
    targets: Vec<i64>,
}

async fn grants(State(app): State<Shared>) -> ApiResult {
    Ok(Json(
        json!({"project_accounts":app.projects.iter().map(|p| p.grant()).collect::<Vec<_>>(),
        "instance_auditor_enabled":app.auditor_hash.is_some()}),
    ))
}

async fn session(Extension(session): Extension<Session>) -> Json<Session> {
    Json(session)
}

type Shared = Arc<App>;
type ApiResult<T = Value> = Result<Json<T>, StatusCode>;

fn stored(_: anyhow::Error) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn authorize(State(app): State<Shared>, mut request: Request, next: Next) -> Response {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    let Some(token) = token else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let digest = Sha256::digest(token.as_bytes());
    let mut allowed = true;
    let write = !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    );
    let (principal, session) = if bool::from(app.token_hash.ct_eq(&digest)) {
        (
            "operator".to_owned(),
            Session {
                role: "operator",
                targets: vec![],
            },
        )
    } else if app
        .auditor_hash
        .is_some_and(|hash| bool::from(hash.ct_eq(&digest)))
    {
        allowed = !write;
        (
            "auditor".to_owned(),
            Session {
                role: "auditor",
                targets: vec![],
            },
        )
    } else if let Some(gateway) = app.operator_gateway.as_ref().filter(|g| g.matches(&digest)) {
        let Some(principal) = gateway.principal(request.headers()) else {
            return StatusCode::FORBIDDEN.into_response();
        };
        allowed = !write || gateway.allows_write(request.headers());
        (
            principal,
            Session {
                role: "operator",
                targets: vec![],
            },
        )
    } else if let Some(project) = app.projects.iter().find(|account| account.matches(&digest)) {
        allowed = !write && project.allows(request.uri().path());
        (
            format!("project:{}", project.name),
            Session {
                role: "project_auditor",
                targets: project.target_ids(),
            },
        )
    } else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !write && !allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(_permit) = app.requests.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let store = app.db.advisory();
    let intent = if write {
        let route = request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str)
            .unwrap_or("unknown");
        let ids = route
            .split('/')
            .rev()
            .zip(request.uri().path().split('/').rev())
            .filter_map(|(slot, raw)| {
                let field = slot.strip_prefix('{')?.strip_suffix('}')?;
                let id = raw.parse::<i64>().ok().filter(|id| *id > 0)?;
                Some((field, id))
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        let method = match request.method().as_str() {
            "POST" => "POST",
            "PUT" => "PUT",
            "PATCH" => "PATCH",
            "DELETE" => "DELETE",
            _ => "OTHER",
        };
        match store
            .audit_intent(&principal, method, route, &json!(ids).to_string())
            .await
        {
            Ok(id) => Some(id),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    } else {
        None
    };
    let result = if !allowed {
        StatusCode::FORBIDDEN.into_response()
    } else {
        match current_config(&app).await {
            Ok(config) => {
                request.extensions_mut().insert(session);
                request.extensions_mut().insert(Principal(principal));
                request.extensions_mut().insert(config);
                next.run(request).await
            }
            Err(status) => status.into_response(),
        }
    };
    if let Some(id) = intent
        && store
            .audit_outcome(id, result.status().as_u16())
            .await
            .is_err()
    {
        eprintln!("A.S.E. could not record HTTP outcome for API audit intent {id}");
    }
    result
}

async fn current_config(app: &Shared) -> Result<RequestConfig, StatusCode> {
    let Some(path) = app.profile.clone() else {
        return Ok(RequestConfig {
            config: app.config.clone(),
            revision: None,
        });
    };
    let app = app.clone();
    tokio::task::spawn_blocking(move || {
        // Read on every request so atomic replacements and same-size edits take effect.
        let bytes =
            crate::input::read_limited(&path, crate::config::MAX_CONFIG_BYTES).map_err(stored)?;
        let revision = crate::profile::revision(&bytes);
        let mut cache = app
            .cached_profile
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if let Some(current) = cache.as_ref()
            && current.revision.as_ref() == Some(&revision)
        {
            return Ok(current.clone());
        }
        let config = Config::parse(&bytes, &path).map_err(stored)?;
        config
            .check_database(&app.config)
            .map_err(|_| StatusCode::CONFLICT)?;
        let current = RequestConfig {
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
) -> Result<Json<doctor::Report>, StatusCode> {
    Ok(Json(
        doctor::inspect(&config, app.database_path.as_deref()).await,
    ))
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
    let command = crate::profile::ProfileCommand::Manage(input.change);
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
    Ok(Json(
        app.db.advisory().list_targets().await.map_err(stored)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    source: String,
    name: Option<String>,
    owner: Option<String>,
    version: Option<String>,
}

async fn register(
    State(app): State<Shared>,
    Json(input): Json<Registration>,
) -> ApiResult<crate::store::Target> {
    let target = crate::register_inventory_target(
        app.db.advisory(),
        &input.source,
        input.name.as_deref(),
        input.owner.as_deref(),
        input.version.as_deref(),
        None,
        false,
    )
    .await
    .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Json(target))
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

async fn current_inventory(
    app: &App,
    target: i64,
) -> Result<(crate::store::Snapshot, crate::inventory::Inventory), StatusCode> {
    let db = app.db.advisory();
    let snapshot = db
        .current_snapshot(target)
        .await
        .map_err(stored)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let raw = db
        .inventory_for_snapshot(snapshot.id)
        .await
        .map_err(stored)?;
    Ok((snapshot, parse_inventory(&raw).map_err(stored)?))
}

#[derive(Serialize)]
struct InventoryResponse {
    snapshot: crate::store::Snapshot,
    inventory: crate::inventory::Inventory,
}

async fn inventory(
    State(app): State<Shared>,
    Path(target): Path<i64>,
) -> ApiResult<InventoryResponse> {
    let (snapshot, inventory) = current_inventory(&app, target).await?;
    Ok(Json(InventoryResponse {
        snapshot,
        inventory,
    }))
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
    let (snapshot, inventory) = current_inventory(&app, target).await?;
    crate::inventory_policy::evaluate(
        &snapshot,
        &inventory,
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
    let (snapshot, inventory) = current_inventory(&app, target).await?;
    let graph =
        crate::graph::analyze(&inventory, &query).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Json(GraphResponse { snapshot, graph }).into_response())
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
    db.target_source(target)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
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

async fn audit_events(State(app): State<Shared>, Query(page): Query<Page>) -> ApiResult {
    if page.after < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    app.db
        .advisory()
        .audit_events(page.after)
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
    if target < 1 || page.after < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    app.db
        .advisory()
        .risk_history(target, page.after)
        .await
        .map(Json)
        .map_err(stored)
}

#[derive(Deserialize)]
struct LifecyclePage {
    #[serde(default)]
    after: i64,
    report: Option<bool>,
}

async fn lifecycle(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(page): Query<LifecyclePage>,
) -> ApiResult {
    if page.after < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(
        evaluation::lifecycle(
            app.db.advisory(),
            target,
            page.after,
            100,
            page.report.unwrap_or(true),
        )
        .await
        .map_err(stored)?,
    ))
}

async fn schedule(
    State(app): State<Shared>,
    Path(target): Path<i64>,
) -> ApiResult<Option<crate::store::schedule::EvaluationSchedule>> {
    Ok(Json(
        app.db
            .advisory()
            .evaluation_schedule(target)
            .await
            .map_err(stored)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineSchedule {
    every_seconds: u32,
}

async fn schedule_offline(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Json(input): Json<OfflineSchedule>,
) -> ApiResult {
    if !(300..=604_800).contains(&input.every_seconds) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let schedule = crate::ScheduleCommand::Set {
        target,
        every_seconds: input.every_seconds,
        scan_grype: true,
        refresh_inventory: false,
        allow_source_lookup: false,
        rematch: false,
        allow_provider_upload: false,
        allow_advisory_lookup: false,
    };
    Ok(Json(
        crate::schedule::configure(app.db.advisory(), schedule)
            .await
            .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleSettings {
    every_seconds: u32,
    #[serde(default)]
    scan_grype: bool,
    #[serde(default)]
    refresh_inventory: bool,
    #[serde(default)]
    allow_source_lookup: bool,
    #[serde(default)]
    rematch: bool,
    #[serde(default)]
    allow_provider_upload: bool,
    #[serde(default)]
    allow_advisory_lookup: bool,
}

async fn set_schedule(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Json(settings): Json<ScheduleSettings>,
) -> ApiResult {
    let command = crate::ScheduleCommand::Set {
        target,
        every_seconds: settings.every_seconds,
        scan_grype: settings.scan_grype,
        refresh_inventory: settings.refresh_inventory,
        allow_source_lookup: settings.allow_source_lookup,
        rematch: settings.rematch,
        allow_provider_upload: settings.allow_provider_upload,
        allow_advisory_lookup: settings.allow_advisory_lookup,
    };
    Ok(Json(
        crate::schedule::configure(app.db.advisory(), command)
            .await
            .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?,
    ))
}

async fn pause(State(app): State<Shared>, Path(target): Path<i64>) -> ApiResult {
    Ok(Json(
        crate::schedule::configure(app.db.advisory(), crate::ScheduleCommand::Pause { target })
            .await
            .map_err(stored)?,
    ))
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
    Ok(Json(
        crate::notify::enqueue(
            app.db.advisory(),
            &config.notifications,
            evaluation,
            queue.destinations,
        )
        .await
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?,
    ))
}

async fn deliveries(
    State(app): State<Shared>,
    Path(evaluation): Path<i64>,
) -> ApiResult<Vec<crate::store::notifications::DeliveryStatus>> {
    Ok(Json(
        app.db
            .advisory()
            .notification_deliveries(evaluation)
            .await
            .map_err(stored)?,
    ))
}

#[derive(Clone)]
struct Principal(String);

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
    Ok(Json(
        crate::correlation::correlate(app.db.advisory(), target)
            .await
            .map_err(stored)?,
    ))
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
    Ok(Json(
        crate::store::exceptions::execute(app.db.advisory(), command)
            .await
            .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?,
    ))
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
    Ok(Json(
        crate::store::exceptions::execute(app.db.advisory(), command)
            .await
            .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?,
    ))
}

async fn exceptions(
    State(app): State<Shared>,
    Path((target, occurrence)): Path<(i64, i64)>,
    Query(page): Query<Page>,
) -> ApiResult {
    if page.after < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let command = crate::store::exceptions::ExceptionCommand::List {
        target,
        occurrence,
        after: page.after,
        limit: 100,
    };
    Ok(Json(
        crate::store::exceptions::execute(app.db.advisory(), command)
            .await
            .map_err(stored)?,
    ))
}

async fn history(
    State(app): State<Shared>,
    Path((target, occurrence)): Path<(i64, i64)>,
    Query(page): Query<Page>,
) -> ApiResult {
    if page.after < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(
        app.db
            .advisory()
            .remediation_history(target, occurrence, page.after)
            .await
            .map_err(stored)?,
    ))
}

pub async fn serve(
    config: Config,
    database_path: Option<PathBuf>,
    profile_path: Option<PathBuf>,
    port: u16,
) -> Result<()> {
    let token = std::env::var("ASE_API_TOKEN")
        .context("set ASE_API_TOKEN to a random bearer token of at least 32 ASCII characters")?;
    ensure!(
        (32..=1024).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic()),
        "ASE_API_TOKEN requires 32 to 1024 visible ASCII characters"
    );
    let auditor_hash = match std::env::var("ASE_AUDITOR_TOKEN") {
        Ok(auditor) => {
            ensure!(
                (32..=1024).contains(&auditor.len())
                    && auditor.bytes().all(|b| b.is_ascii_graphic())
                    && auditor != token,
                "ASE_AUDITOR_TOKEN requires a distinct token of 32 to 1024 visible ASCII characters"
            );
            Some(Sha256::digest(auditor.as_bytes()).into())
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let token_hash = Sha256::digest(token.as_bytes()).into();
    let mut reserved = vec![token_hash];
    reserved.extend(auditor_hash);
    let operator_gateway = std::env::var_os("ASE_OPERATOR_GATEWAY_CONFIG")
        .map(|path| {
            crate::operator_gateway::OperatorGateway::load(std::path::Path::new(&path), &reserved)
        })
        .transpose()?;
    reserved.extend(operator_gateway.as_ref().map(|gateway| gateway.digest));
    let projects = std::env::var_os("ASE_PROJECT_ACCOUNTS")
        .map(|path| crate::project_access::Credential::load(std::path::Path::new(&path), &reserved))
        .transpose()?
        .unwrap_or_default();
    let db = Database::open(&config, database_path.as_deref()).await?;
    let app = Arc::new(App {
        db,
        config: Arc::new(config),
        cached_profile: Mutex::default(),
        profile: profile_path,
        database_path,
        auditor_hash,
        operator_gateway,
        token_hash,
        projects,
        requests: Semaphore::new(8),
        package_matches: Default::default(),
    });
    let api = Router::new()
        .route("/session", get(session))
        .route("/access", get(grants))
        .route("/health", get(health))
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
            get(targets)
                .post(register)
                .layer(DefaultBodyLimit::max(8192)),
        )
        .route("/targets/{target}/graph", get(graph))
        .route(
            "/targets/{target}/inventory-policy",
            post(simulate_inventory_policy).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/targets/{target}/inventory", get(inventory).post(import))
        .route("/targets/{target}/lifecycle", get(lifecycle))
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
        .route_layer(middleware::from_fn_with_state(app.clone(), authorize));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let address = listener.local_addr()?;
    let router = Router::new()
        .route("/", get(|| async { Html(include_str!("../dashboard/index.html")) }))
        .route("/app.js", get(|| async { ([(header::CONTENT_TYPE,"text/javascript")],include_str!("../dashboard/app.js")) }))
        .route("/app.css", get(|| async { ([(header::CONTENT_TYPE,"text/css")],include_str!("../dashboard/app.css")) }))
        .route("/infinri-mark.svg", get(|| async { ([(header::CONTENT_TYPE,"image/svg+xml")],include_str!("../dashboard/infinri-mark.svg")) }))
        .nest("/api", api).with_state(app)
        .layer(middleware::from_fn(move |request: Request, next: Next| async move {
            let host = request.headers().get(header::HOST).and_then(|h| h.to_str().ok());
            if host != Some(address.to_string().as_str()) && host != Some(format!("localhost:{}", address.port()).as_str()) {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let mut response = next.run(request).await;
            let h = response.headers_mut();
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
            response
        }));
    eprintln!("A.S.E. dashboard listening at http://{address}");
    axum::serve(listener, router).await?;
    Ok(())
}
