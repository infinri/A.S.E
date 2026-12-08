use std::{net::Ipv4Addr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore};

use crate::{
    Config, InventoryContext, InventoryOrigin, MAX_SBOM_BYTES, doctor, evaluation, parse_inventory,
    runtime::Database,
};

struct App {
    db: Database,
    config: Config,
    profile: Option<PathBuf>,
    database_path: Option<PathBuf>,
    token_hash: [u8; 32],
    requests: Semaphore,
}

type Shared = Arc<App>;
type ApiResult = Result<Json<Value>, StatusCode>;

fn stored(_: anyhow::Error) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn authorize(State(app): State<Shared>, mut request: Request, next: Next) -> Response {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    if !token.is_some_and(|s| bool::from(app.token_hash.ct_eq(&Sha256::digest(s.as_bytes())))) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(_permit) = app.requests.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let config = match current_config(&app) {
        Ok(config) => config,
        Err(status) => return status.into_response(),
    };
    request.extensions_mut().insert(Arc::new(config));
    next.run(request).await
}

fn current_config(app: &App) -> Result<Config, StatusCode> {
    let config = Config::load(app.profile.as_deref()).map_err(stored)?;
    config
        .check_database(&app.config)
        .map_err(|_| StatusCode::CONFLICT)?;
    Ok(config)
}

async fn health(
    State(app): State<Shared>,
    Extension(config): Extension<Arc<Config>>,
) -> Result<Json<doctor::Report>, StatusCode> {
    Ok(Json(
        doctor::inspect(&config, app.database_path.as_deref()).await,
    ))
}

async fn profile(State(app): State<Shared>) -> ApiResult {
    let Some(path) = app.profile.as_deref() else {
        return Ok(Json(Value::Null));
    };
    Ok(Json(
        crate::profile::show(path, Some(&app.config)).map_err(|_| StatusCode::CONFLICT)?,
    ))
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

async fn targets(State(app): State<Shared>) -> ApiResult {
    Ok(Json(json!(
        app.db.inventory().list_targets().await.map_err(stored)?
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    source: String,
    name: Option<String>,
    owner: Option<String>,
    version: Option<String>,
}

async fn register(State(app): State<Shared>, Json(input): Json<Registration>) -> ApiResult {
    let target = crate::register_inventory_target(
        app.db.inventory(),
        &input.source,
        input.name.as_deref(),
        input.owner.as_deref(),
        input.version.as_deref(),
        None,
        false,
    )
    .await
    .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Json(json!(target)))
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
        .inventory()
        .assign_owner(target, &input.owner)
        .await
        .map_err(stored)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(json!({"target":target, "owner":input.owner})))
}

async fn inventory(State(app): State<Shared>, Path(target): Path<i64>) -> ApiResult {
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
    Ok(Json(
        json!({"snapshot":snapshot, "inventory":parse_inventory(&raw).map_err(stored)?}),
    ))
}

async fn graph(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(query): Query<crate::graph::Query>,
) -> ApiResult {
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
    let inventory = parse_inventory(&raw).map_err(stored)?;
    let graph =
        crate::graph::analyze(&inventory, &query).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Json(json!({"snapshot": snapshot, "graph": graph})))
}

async fn import(State(app): State<Shared>, Path(target): Path<i64>, raw: Bytes) -> ApiResult {
    let inventory = parse_inventory(&raw).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let db = app.db.inventory();
    db.target_source(target)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let snapshot = db
        .import_inventory(
            target,
            &raw,
            inventory.components.len(),
            InventoryOrigin::Import,
            InventoryContext::Unknown,
        )
        .await
        .map_err(stored)?;
    Ok(Json(json!(snapshot)))
}

#[derive(Default, Deserialize)]
struct Page {
    #[serde(default)]
    after: i64,
}

async fn lifecycle(
    State(app): State<Shared>,
    Path(target): Path<i64>,
    Query(page): Query<Page>,
) -> ApiResult {
    if page.after < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(
        evaluation::lifecycle(app.db.advisory(), target, page.after, 100, true)
            .await
            .map_err(stored)?,
    ))
}

async fn schedule(State(app): State<Shared>, Path(target): Path<i64>) -> ApiResult {
    Ok(Json(json!(
        app.db
            .advisory()
            .evaluation_schedule(target)
            .await
            .map_err(stored)?
    )))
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
    Extension(config): Extension<Arc<Config>>,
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

async fn deliveries(State(app): State<Shared>, Path(evaluation): Path<i64>) -> ApiResult {
    Ok(Json(json!(
        app.db
            .advisory()
            .notification_deliveries(evaluation)
            .await
            .map_err(stored)?
    )))
}

async fn correlation(State(app): State<Shared>, Path(target): Path<i64>) -> ApiResult {
    Ok(Json(
        crate::correlation::correlate(app.db.advisory(), target)
            .await
            .map_err(stored)?,
    ))
}

async fn destinations(Extension(config): Extension<Arc<Config>>) -> Json<Vec<String>> {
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
    let db = Database::open(&config, database_path.as_deref()).await?;
    let app = Arc::new(App {
        db,
        config,
        profile: profile_path,
        database_path,
        token_hash: Sha256::digest(token.as_bytes()).into(),
        requests: Semaphore::new(8),
    });
    let api = Router::new()
        .route("/health", get(health))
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
        .route("/targets/{target}/inventory", get(inventory).post(import))
        .route("/targets/{target}/lifecycle", get(lifecycle))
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
            h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
            response
        }));
    eprintln!("A.S.E. dashboard listening at http://{address}");
    axum::serve(listener, router).await?;
    Ok(())
}
