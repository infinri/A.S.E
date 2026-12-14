use std::{collections::HashMap, path::PathBuf, sync::Mutex};

use anyhow::{Context, Result, ensure};
use clap::{Subcommand, ValueEnum};
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::QueryBuilder;

use super::notifications::{
    DeliveryLease, LEASE_SECONDS, MAX_ATTEMPTS, push_due_filter, validate_timestamp,
};
use crate::{Config, inventory::usable_purl, store::advisory::AdvisoryStore};

#[derive(Clone, Copy, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Guarddog,
    Openssf,
}

impl Provider {
    fn name(self) -> &'static str {
        match self {
            Self::Guarddog => "guarddog",
            Self::Openssf => "openssf_package_analysis",
        }
    }
}

#[derive(Clone, Copy, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Escalate,
    Dismiss,
    Reopen,
    Except,
    Revoke,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Escalate => "escalate",
            Self::Dismiss => "dismiss",
            Self::Reopen => "reopen",
            Self::Except => "except",
            Self::Revoke => "revoke",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub action: Action,
    pub reason: String,
    pub for_seconds: Option<i64>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Import a local provider receipt for an exact package release.
    Import {
        #[arg(long)]
        provider: Provider,
        #[arg(long)]
        purl: String,
        #[arg(long)]
        report: PathBuf,
    },
    /// List saved evidence for this organization.
    List {
        #[arg(long, default_value_t = 0)]
        after: i64,
    },
    /// Evaluate saved evidence against current selected inventories.
    Show {
        #[arg(long)]
        evidence: i64,
        #[arg(long, default_value_t = 0)]
        after_target: i64,
        #[arg(long, default_value_t = 0)]
        after_event: i64,
    },
    /// Queue eligible notifications for one page of matching targets.
    Queue {
        #[arg(long)]
        evidence: i64,
        #[arg(long, default_value_t = 0)]
        after_target: i64,
    },
    /// Record a review or a temporary notification exception.
    Decide {
        #[arg(long)]
        evidence: i64,
        #[arg(long)]
        action: Action,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        for_seconds: Option<i64>,
        #[arg(long)]
        actor: String,
    },
}

// All backends use the same queries except where their identifier or upsert conventions differ.
macro_rules! on_database {
    ($store:expr, $query:ident) => {
        match $store {
            AdvisoryStore::Sqlite(db) => $query!(&db.pool, Sqlite),
            AdvisoryStore::Postgres(db) => $query!(&db.pool, Postgres),
            AdvisoryStore::Mysql(db) => $query!(&db.pool, MySql),
        }
    };
}

#[derive(Serialize, sqlx::FromRow)]
struct Receipt {
    id: i64,
    purl: String,
    provider: String,
    recorded_at: i64,
    principal: String,
}

#[derive(Serialize, sqlx::FromRow)]
struct Event {
    id: i64,
    action: String,
    recorded_at: i64,
    principal: String,
    reason: String,
    expires_at: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
struct Selection {
    target_id: i64,
    owner: Option<String>,
    snapshot_id: i64,
    observation_id: i64,
    context: String,
}

fn registry_key(purl: &packageurl::PackageUrl<'_>) -> (String, String, String) {
    let name = purl.namespace().map_or_else(
        || purl.name().to_owned(),
        |namespace| format!("{namespace}/{}", purl.name()),
    );
    (
        purl.ty().to_owned(),
        crate::remediation_plan::registry_name(purl.ty(), &name).into_owned(),
        purl.version().unwrap_or_default().to_owned(),
    )
}

fn exact_release(purl: &str) -> Result<packageurl::PackageUrl<'static>> {
    ensure!(purl.len() <= 2048, "package URL is too long");
    let package = usable_purl(Some(purl), None, false).map_err(anyhow::Error::msg)?;
    ensure!(
        package.qualifiers().is_empty() && package.subpath().is_none(),
        "package behavior requires an unqualified release URL"
    );
    Ok(package)
}

pub async fn import(
    store: AdvisoryStore<'_>,
    provider: Provider,
    purl: &str,
    raw: &[u8],
    principal: &str,
) -> Result<Value> {
    let package = exact_release(purl)?;
    let evidence = match provider {
        Provider::Guarddog => serde_json::to_value(crate::behavior::inspect(raw, purl)?)?,
        Provider::Openssf => crate::package_observations::inspect(raw, purl)?,
    };
    // Retain a minimized provider receipt, including the original file digest.
    // Raw traces can contain secrets and should stay with their custodian.
    let normalized = serde_json::to_vec(&evidence)?;
    ensure!(
        normalized.len() <= 256 * 1024,
        "normalized provider receipt is too large"
    );
    let purl = package.to_string();
    let release_key = crate::input::sha256_hex(serde_json::to_vec(&registry_key(&package))?);
    let hash_input = serde_json::to_vec(&(
        provider.name(),
        registry_key(&package),
        &evidence["report_sha256"],
    ))?;
    let key = crate::input::sha256_hex(hash_input);
    let recorded_at = crate::runtime::unix_seconds()?;

    macro_rules! save {
        ($pool:expr, $driver:ident) => {{
            let mut tx = $pool.begin().await?;
            let mut insert = QueryBuilder::new(
                "INSERT INTO package_behavior_evidence (evidence_key,release_key,purl,provider,report,recorded_at,principal) ",
            );
            insert.push_values([()], |mut row, ()| {
                row.push_bind(&key)
                    .push_bind(&release_key)
                    .push_bind(&purl)
                    .push_bind(provider.name())
                    .push_bind(&normalized)
                    .push_bind(recorded_at)
                    .push_bind(principal);
            });
            insert.push(if stringify!($driver) == "MySql" {
                " ON DUPLICATE KEY UPDATE evidence_key = package_behavior_evidence.evidence_key"
            } else {
                " ON CONFLICT (evidence_key) DO NOTHING"
            });
            insert.build().execute(&mut *tx).await?;
            let mut query = QueryBuilder::new(
                "SELECT id FROM package_behavior_evidence WHERE evidence_key = ",
            );
            query.push_bind(&key);
            let id = query.build_query_scalar::<i64>().fetch_one(&mut *tx).await?;
            tx.commit().await?;
            id
        }};
    }
    let id = on_database!(store, save);
    Ok(json!({"id":id, "purl":purl, "evidence":evidence}))
}

pub async fn list(store: AdvisoryStore<'_>, after: i64) -> Result<Value> {
    ensure!(after >= 0, "invalid evidence cursor");
    macro_rules! read {
        ($pool:expr, $driver:ident) => {{
            let mut query = QueryBuilder::new(
                "SELECT id,purl,provider,recorded_at,principal FROM package_behavior_evidence WHERE id > ",
            );
            query.push_bind(after).push(" ORDER BY id LIMIT 51");
            query.build_query_as::<Receipt>().fetch_all($pool).await?
        }};
    }
    let mut rows = on_database!(store, read);
    let next = (rows.len() > 50).then(|| rows[49].id);
    rows.truncate(50);
    Ok(json!({"scope":"selected_database", "evidence":rows, "next_after":next}))
}

pub async fn decide(
    store: AdvisoryStore<'_>,
    id: i64,
    decision: Decision,
    principal: &str,
) -> Result<Value> {
    let reason = decision.reason.trim();
    ensure!(
        id > 0
            && !reason.is_empty()
            && reason.len() <= 1024
            && !principal.trim().is_empty()
            && principal.len() <= 512
            && !reason.chars().any(char::is_control)
            && !principal.chars().any(char::is_control),
        "a valid evidence ID, actor and reason are required"
    );
    let at = crate::runtime::unix_seconds()?;
    let expiration = match (decision.action, decision.for_seconds) {
        (Action::Except, Some(seconds @ 1..=31_536_000)) => Some(at + seconds),
        (Action::Except, _) => {
            anyhow::bail!("exception duration must be between one second and one year")
        }
        (_, None) => None,
        _ => anyhow::bail!("only an exception has a duration"),
    };
    let action = decision.action.name();
    macro_rules! append {
        ($pool:expr, $driver:ident) => {{
            let mut query = QueryBuilder::new(
                "INSERT INTO package_behavior_events (evidence_id,recorded_at,principal,action,reason,expires_at) SELECT id,",
            );
            query.push_bind(at).push(",").push_bind(principal).push(",").push_bind(action)
                .push(",").push_bind(reason).push(",").push_bind(expiration)
                .push(" FROM package_behavior_evidence WHERE id = ").push_bind(id);
            query.build().execute($pool).await?.rows_affected()
        }};
    }
    ensure!(
        on_database!(store, append) == 1,
        "package behavior evidence does not exist"
    );
    Ok(json!({"evidence_id":id, "action":action, "recorded_at":at, "expires_at":expiration}))
}

struct Exposure {
    selected_inventories: u64,
    matched: u64,
    deployed: u64,
    targets: Vec<Selection>,
    next: Option<i64>,
}

type DigestPair = ([u8; 32], [u8; 32]);

// Only cache immutable membership, never ownership, deployment, decisions or routes.
#[derive(Default)]
pub(crate) struct MatchCache(Mutex<HashMap<DigestPair, bool>>);

impl MatchCache {
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<DigestPair, bool>> {
        // Independent immutable entries remain valid if another request panicked.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // Pin a bounded set of positive and negative answers for this statement.
    // Concurrent eviction cannot invalidate rows whose raw bytes we omit.
    fn known(&self, release: [u8; 32]) -> HashMap<[u8; 32], bool> {
        self.entries()
            .iter()
            .filter_map(|(&(package, digest), &found)| {
                (package == release).then_some((digest, found))
            })
            .take(128)
            .collect()
    }

    fn contains(&self, id: DigestPair, key: &(String, String, String), raw: &[u8]) -> Result<bool> {
        if let Some(found) = self.entries().get(&id).copied() {
            return Ok(found);
        }
        let inventory = crate::parse_inventory(raw)?;
        let found = inventory
            .subject
            .iter()
            .chain(&inventory.components)
            .filter_map(|component| component.purl.as_deref())
            .filter_map(|purl| exact_release(purl).ok())
            .any(|package| registry_key(&package) == *key);
        let mut cache = self.entries();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(id, found);
        Ok(found)
    }
}

async fn correlate(
    store: AdvisoryStore<'_>,
    purl: &str,
    after_target: i64,
    cache: &MatchCache,
) -> Result<Exposure> {
    let key = registry_key(&exact_release(purl)?);
    let release = Sha256::digest(purl.as_bytes()).into();
    let known = cache.known(release);
    let mut out = Exposure {
        selected_inventories: 0,
        matched: 0,
        deployed: 0,
        targets: Vec::new(),
        next: None,
    };
    macro_rules! correlate {
        ($pool:expr, $driver:ident) => {{
            let context = if stringify!($driver) == "MySql" {
                "CONVERT(o.context USING utf8mb4) AS context"
            } else {
                "o.context"
            };
            let join = if stringify!($driver) == "Sqlite" {
                "i.target_id = h.target_id AND i.digest = h.digest"
            } else {
                "i.id = h.snapshot_id AND i.target_id = h.target_id"
            };
            let mut query = QueryBuilder::new(
                "SELECT t.id AS target_id,t.owner,i.id AS snapshot_id,o.id AS observation_id,i.digest,",
            );
            if known.is_empty() {
                query.push("i.raw,");
            } else {
                query.push("CASE WHEN i.digest IN (");
                let mut digests = query.separated(",");
                for digest in known.keys() {
                    digests.push_bind(digest.as_slice());
                }
                query.push(") THEN NULL ELSE i.raw END AS raw,");
            }
            query.push(context).push(" FROM inventory_heads h JOIN targets t ON t.id = h.target_id
                JOIN inventory_snapshots i ON ").push(join)
                .push(" JOIN inventory_observations o ON o.id = h.observation_id AND o.snapshot_id = i.id ORDER BY t.id");
            let mut rows = query.build().fetch($pool);
            while let Some(row) = rows.try_next().await? {
                use sqlx::{FromRow, Row};
                // All importers persist SHA-256 alongside the immutable snapshot bytes.
                let digest: &[u8] = row.try_get("digest")?;
                let digest = digest.try_into().context("invalid inventory digest")?;
                let found = match known.get(&digest) {
                    Some(&found) => found,
                    None => cache.contains((release, digest), &key, row.try_get("raw")?)?,
                };
                let selection = Selection::from_row(&row)?;
                out.selected_inventories += 1;
                if found {
                    out.matched += 1;
                    out.deployed += u64::from(selection.context == "deployed");
                    if selection.target_id > after_target {
                        if out.targets.len() < 50 {
                            out.targets.push(selection);
                        } else {
                            out.next = out.targets.last().map(|entry| entry.target_id);
                        }
                    }
                }
            }
        }};
    }
    on_database!(store, correlate);
    Ok(out)
}

struct Assessment {
    receipt: Receipt,
    release_key: String,
    evidence: Value,
    exposure: Exposure,
    status: &'static str,
    priority: &'static str,
    automatic_review_priority: bool,
    review: Option<Event>,
    exception: Option<Event>,
}

impl Assessment {
    fn destinations<'a>(&self, config: &'a Config, target: &Selection) -> Vec<&'a str> {
        if self.exception.is_some() || self.priority != "P1" || target.context != "deployed" {
            return Vec::new();
        }
        target
            .owner
            .as_ref()
            .and_then(|owner| config.notification_routes.get(owner))
            .map(|route| {
                route
                    .thresholds()
                    .into_iter()
                    .filter_map(|(name, threshold)| (threshold <= 1).then_some(name))
                    .collect()
            })
            .unwrap_or_default()
    }
}

// Preview and enqueue must use the same live decisions. Only preview needs history.
async fn assess(
    store: AdvisoryStore<'_>,
    id: i64,
    after_target: i64,
    cache: &MatchCache,
) -> Result<Option<Assessment>> {
    ensure!(id > 0 && after_target >= 0, "invalid evidence ID or cursor");
    macro_rules! read {
        ($pool:expr, $driver:ident) => {{
            use sqlx::{FromRow, Row};
            let mut query = QueryBuilder::new(
                "SELECT id,purl,provider,recorded_at,principal,report,release_key FROM package_behavior_evidence WHERE id = ",
            );
            query.push_bind(id);
            let Some(row) = query.build().fetch_optional($pool).await? else {
                return Ok(None);
            };
            let receipt = Receipt::from_row(&row)?;
            let report: Vec<u8> = row.try_get("report")?;
            let release_key: String = row.try_get("release_key")?;
            let mut state = QueryBuilder::new(
                "SELECT id,action,recorded_at,principal,reason,expires_at FROM package_behavior_events WHERE evidence_id = ",
            );
            state.push_bind(id).push(" AND id IN (SELECT MAX(id) FROM package_behavior_events WHERE evidence_id = ")
                .push_bind(id).push(" GROUP BY CASE WHEN action IN ('except','revoke') THEN 1 ELSE 0 END)");
            let latest = state.build_query_as::<Event>().fetch_all($pool).await?;
            (receipt, serde_json::from_slice::<Value>(&report)?, latest, release_key)
        }};
    }
    let (receipt, evidence, latest, release_key) = on_database!(store, read);
    let current_time = crate::runtime::unix_seconds()?;
    let mut review = None;
    let mut exception = None;
    for event in latest {
        match event.action.as_str() {
            "except" if event.expires_at.is_some_and(|end| end > current_time) => {
                exception = Some(event)
            }
            "except" | "revoke" => {}
            _ => review = Some(event),
        }
    }
    let exposure = correlate(store, &receipt.purl, after_target, cache).await?;
    let release_named_by_provider = evidence["subject_scope"] == "package_release_identifier_only";
    let status = match evidence["status"].as_str() {
        Some("heuristic_signals" | "heuristic_signals_with_errors") => "heuristic_signals",
        Some("no_signals_in_reported_rules") => "no_signals_in_reported_rules",
        _ if receipt.provider == "openssf_package_analysis" => {
            let phases = evidence["phases"]
                .as_object()
                .context("missing observation phases")?;
            let observed = phases.values().filter_map(Value::as_object).any(|phase| {
                [
                    "file_records",
                    "socket_records",
                    "command_records",
                    "dns_records",
                ]
                .iter()
                .any(|field| {
                    phase
                        .get(*field)
                        .and_then(Value::as_u64)
                        .is_some_and(|count| count > 0)
                })
            });
            if observed {
                "dynamic_observations"
            } else {
                "unknown"
            }
        }
        _ => "unknown",
    };
    let automatic_review_priority = status == "heuristic_signals" && release_named_by_provider;
    let priority = match (
        review.as_ref().map(|event| event.action.as_str()),
        status,
        exposure.deployed,
    ) {
        (Some("dismiss"), _, _) => "dismissed",
        (Some("escalate"), _, 1..) => "P1",
        (_, "heuristic_signals", 1..) if automatic_review_priority => "P1",
        (Some("escalate"), _, _) | (_, "heuristic_signals" | "dynamic_observations", _) => "P2",
        _ => "unknown",
    };
    Ok(Some(Assessment {
        receipt,
        evidence,
        release_key,
        exposure,
        status,
        priority,
        automatic_review_priority,
        review,
        exception,
    }))
}

pub async fn show(
    store: AdvisoryStore<'_>,
    config: &Config,
    id: i64,
    after_target: i64,
    after_event: i64,
    cache: &MatchCache,
) -> Result<Option<Value>> {
    ensure!(after_event >= 0, "invalid evidence ID or cursor");
    let Some(assessment) = assess(store, id, after_target, cache).await? else {
        return Ok(None);
    };
    macro_rules! history {
        ($pool:expr, $driver:ident) => {{
            let mut related = QueryBuilder::new(
                "SELECT id,purl,provider,recorded_at,principal FROM package_behavior_evidence WHERE release_key = ",
            );
            related.push_bind(&assessment.release_key).push(" AND id <> ").push_bind(id).push(" ORDER BY id DESC LIMIT 50");
            let related = related.build_query_as::<Receipt>().fetch_all($pool).await?;
            let mut history = QueryBuilder::new(
                "SELECT id,action,recorded_at,principal,reason,expires_at FROM package_behavior_events WHERE evidence_id = ",
            );
            history.push_bind(id).push(" AND id > ").push_bind(after_event)
                .push(" ORDER BY id LIMIT 51");
            let events = history.build_query_as::<Event>().fetch_all($pool).await?;
            (events, related)
        }};
    }
    let (mut events, related) = on_database!(store, history);
    let next_event = (events.len() > 50).then(|| events[49].id);
    events.truncate(50);
    let routes = assessment.exposure.targets.iter().map(|target| {
        json!({"target_id":target.target_id,"eligible_destinations":assessment.destinations(config, target)})
    }).collect::<Vec<_>>();
    let Assessment {
        receipt,
        evidence,
        exposure,
        status,
        priority,
        automatic_review_priority,
        review,
        exception,
        ..
    } = assessment;
    let deliveries = delivery_status(store, id).await?;
    Ok(Some(json!({
        "receipt":receipt, "evidence":evidence, "related_receipts":related, "scope":"selected_database",
        "correlation":{
            "basis":"exact_registry_release_coordinate",
            "artifact_binding":"unknown",
            "selected_inventories":exposure.selected_inventories,
            "matched_targets":exposure.matched,
            "matched_deployed_targets":exposure.deployed,
            "targets":exposure.targets, "next_after_target":exposure.next,
        },
        "policy":{
            "version":"package-behavior-1", "priority":priority, "provider_status":status,
            "maliciousness":"unconfirmed", "review":review, "active_exception":exception,
            "route_preview":routes, "automatic_review_priority":automatic_review_priority,
        },
        "events":events, "next_after_event":next_event, "deliveries":deliveries,
    })))
}

pub async fn execute(store: AdvisoryStore<'_>, config: &Config, command: Command) -> Result<Value> {
    match command {
        Command::Import {
            provider,
            purl,
            report,
        } => {
            let raw = crate::input::read_limited(&report, crate::MAX_SBOM_BYTES)?;
            import(store, provider, &purl, &raw, "local_cli").await
        }
        Command::List { after } => list(store, after).await,
        Command::Show {
            evidence,
            after_target,
            after_event,
        } => show(
            store,
            config,
            evidence,
            after_target,
            after_event,
            &MatchCache::default(),
        )
        .await?
        .context("package behavior evidence does not exist"),
        Command::Queue {
            evidence,
            after_target,
        } => {
            queue(
                store,
                config,
                evidence,
                after_target,
                &MatchCache::default(),
            )
            .await
        }
        Command::Decide {
            evidence,
            action,
            reason,
            for_seconds,
            actor,
        } => {
            decide(
                store,
                evidence,
                Decision {
                    action,
                    reason,
                    for_seconds,
                },
                &actor,
            )
            .await
        }
    }
}

#[derive(Serialize, sqlx::FromRow)]
struct Delivery {
    id: i64,
    target_id: i64,
    observation_id: i64,
    destination: String,
    state: String,
    attempts: i32,
    last_outcome: Option<String>,
}

async fn delivery_status(store: AdvisoryStore<'_>, id: i64) -> Result<Vec<Delivery>> {
    macro_rules! read {
        ($pool:expr, $driver:ident) => {{
            let mut query = QueryBuilder::new(
                "SELECT id,target_id,observation_id,destination,state,attempts,last_outcome
                 FROM package_behavior_deliveries WHERE evidence_id = ",
            );
            query.push_bind(id).push(" ORDER BY id DESC LIMIT 100");
            query.build_query_as().fetch_all($pool).await?
        }};
    }
    Ok(on_database!(store, read))
}

pub async fn queue(
    store: AdvisoryStore<'_>,
    config: &Config,
    id: i64,
    after_target: i64,
    cache: &MatchCache,
) -> Result<Value> {
    let assessment = assess(store, id, after_target, cache)
        .await?
        .context("package behavior evidence does not exist")?;
    let at = crate::runtime::unix_seconds()?;
    let requires_review = i32::from(!assessment.automatic_review_priority);
    let mut inserted = 0;
    let mut jobs = Vec::new();
    for target in &assessment.exposure.targets {
        for destination in assessment.destinations(config, target) {
            if config.notifications.contains_key(destination) {
                jobs.push((target.target_id, target.observation_id, destination));
            }
        }
    }
    macro_rules! enqueue {
        ($pool:expr, $driver:ident) => {{
            let mut tx = $pool.begin().await?;
            for &(target, observation, destination) in &jobs {
                let mut insert = QueryBuilder::new(
                    "INSERT INTO package_behavior_deliveries
                     (evidence_id,target_id,observation_id,requires_review,destination,queued_at,next_attempt_at) SELECT ",
                );
                insert.push_bind(id).push(",").push_bind(target).push(",").push_bind(observation)
                    .push(",").push_bind(requires_review).push(",").push_bind(destination).push(",").push_bind(at)
                    .push(",").push_bind(at).push(" FROM inventory_heads WHERE target_id = ")
                    .push_bind(target).push(" AND observation_id = ").push_bind(observation)
                    .push(if stringify!($driver) == "MySql" {
                        " ON DUPLICATE KEY UPDATE idempotency_key = package_behavior_deliveries.idempotency_key"
                    } else {
                        " ON CONFLICT (evidence_id,target_id,observation_id,destination) DO NOTHING"
                    });
                if stringify!($driver) == "MySql" {
                    let mut lock = QueryBuilder::new("SELECT target_id FROM inventory_heads WHERE target_id = ");
                    lock.push_bind(target).push(" FOR UPDATE");
                    lock.build_query_scalar::<i64>().fetch_optional(&mut *tx).await?;
                    let mut existing = QueryBuilder::new("SELECT id FROM package_behavior_deliveries WHERE evidence_id = ");
                    existing.push_bind(id).push(" AND target_id = ").push_bind(target)
                        .push(" AND observation_id = ").push_bind(observation)
                        .push(" AND destination = ").push_bind(destination).push(" FOR UPDATE");
                    if existing.build_query_scalar::<i64>().fetch_optional(&mut *tx).await?.is_some() {
                        continue;
                    }
                }
                inserted += insert.build().execute(&mut *tx).await?.rows_affected();
            }
            tx.commit().await?;
        }};
    }
    if !jobs.is_empty() {
        on_database!(store, enqueue);
    }
    Ok(json!({"evidence_id":id,"queued":inserted,"next_after_target":assessment.exposure.next}))
}

pub(crate) fn authorized_routes<'a>(
    destinations: &[String],
    routes: &'a crate::config::NotificationRoutes,
) -> Vec<(&'a str, &'a str)> {
    routes
        .iter()
        .flat_map(|(owner, route)| {
            route
                .p1
                .iter()
                .filter(|destination| destinations.contains(destination))
                .map(move |destination| (owner.as_str(), destination.as_str()))
        })
        .collect()
}

fn push_claim_filter<'a, DB: sqlx::Database>(
    query: &mut QueryBuilder<DB>,
    routes: &[(&'a str, &'a str)],
    at: i64,
    binary_owner: bool,
) where
    i32: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
    i64: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
    &'a str: sqlx::Encode<'a, DB> + sqlx::Type<DB>,
{
    push_due_filter(query, at);
    query.push(
        " AND EXISTS (
            SELECT 1 FROM inventory_heads h JOIN targets t ON t.id = h.target_id
            WHERE h.target_id = package_behavior_deliveries.target_id
              AND h.observation_id = package_behavior_deliveries.observation_id
              AND (",
    );
    let mut slots = query.separated(" OR ");
    for &(owner, destination) in routes {
        slots.push(if binary_owner {
            "(CAST(t.owner AS BINARY) = CAST("
        } else {
            "(t.owner = "
        });
        slots.push_bind_unseparated(owner);
        if binary_owner {
            slots.push_unseparated(" AS BINARY)");
        }
        slots
            .push_unseparated(" AND package_behavior_deliveries.destination = ")
            .push_bind_unseparated(destination)
            .push_unseparated(")");
    }
    slots.push_unseparated(
        ")) AND NOT EXISTS (
            SELECT 1 FROM package_behavior_events x
            WHERE x.evidence_id = package_behavior_deliveries.evidence_id
              AND x.action = 'except' AND x.id = (SELECT MAX(y.id) FROM package_behavior_events y
                  WHERE y.evidence_id = x.evidence_id AND y.action IN ('except','revoke'))
              AND x.expires_at > ",
    );
    query.push_bind(at).push(
        ") AND NOT EXISTS (
            SELECT 1 FROM package_behavior_events x
            WHERE x.evidence_id = package_behavior_deliveries.evidence_id
              AND x.action = 'dismiss' AND x.id = (SELECT MAX(y.id) FROM package_behavior_events y
                  WHERE y.evidence_id = x.evidence_id AND y.action IN ('dismiss','escalate','reopen'))
        ) AND (package_behavior_deliveries.requires_review = 0 OR EXISTS (
            SELECT 1 FROM package_behavior_events x
            WHERE x.evidence_id = package_behavior_deliveries.evidence_id
              AND x.action = 'escalate' AND x.id = (SELECT MAX(y.id) FROM package_behavior_events y
                  WHERE y.evidence_id = x.evidence_id AND y.action IN ('dismiss','escalate','reopen'))
        ))",
    );
}

fn claim_update<'a, DB: sqlx::Database>(
    id: i64,
    attempts: i32,
    routes: &[(&'a str, &'a str)],
    at: i64,
    binary_owner: bool,
) -> QueryBuilder<DB>
where
    i32: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
    i64: sqlx::Encode<'static, DB> + sqlx::Type<DB>,
    &'a str: sqlx::Encode<'a, DB> + sqlx::Type<DB>,
{
    let mut update = QueryBuilder::new(
        "UPDATE package_behavior_deliveries SET state = 'leased', attempts = attempts + 1,
         next_attempt_at = NULL, lease_expires_at = ",
    );
    update
        .push_bind(at + LEASE_SECONDS)
        .push(" WHERE id = ")
        .push_bind(id)
        .push(" AND attempts = ")
        .push_bind(attempts)
        .push(" AND ");
    push_claim_filter(&mut update, routes, at, binary_owner);
    update
}

pub(crate) async fn claim(
    store: AdvisoryStore<'_>,
    authorized_routes: &[(&str, &str)],
    at: i64,
) -> Result<Option<DeliveryLease>> {
    #[derive(sqlx::FromRow)]
    struct Candidate {
        id: i64,
        evidence_id: i64,
        target_id: i64,
        destination: String,
        idempotency_key: String,
        attempts: i32,
    }
    validate_timestamp(at)?;

    // Recheck the current inventory, route and review state at the lease boundary.
    macro_rules! claim {
        ($pool:expr, $driver:ident) => {{
            let mut terminal = QueryBuilder::new(
                "UPDATE package_behavior_deliveries SET state = 'failed', finished_at = lease_expires_at,
                 lease_expires_at = NULL, last_outcome = 'lease_expired'
                 WHERE state = 'leased' AND attempts = ",
            );
            terminal.push_bind(MAX_ATTEMPTS).push(" AND lease_expires_at <= ").push_bind(at);
            terminal.build().execute($pool).await?;
            if authorized_routes.is_empty() {
                return Ok(None);
            }
            let binary_owner = stringify!($driver) == "MySql";
            let mut select = QueryBuilder::new(
                "SELECT id,evidence_id,target_id,destination,idempotency_key,attempts
                 FROM package_behavior_deliveries WHERE ",
            );
            push_claim_filter(&mut select, authorized_routes, at, binary_owner);
            select.push(" ORDER BY COALESCE(next_attempt_at,lease_expires_at),id LIMIT 1");
            let Some(candidate) = select.build_query_as::<Candidate>().fetch_optional($pool).await? else {
                return Ok(None);
            };
            let changed = claim_update(candidate.id, candidate.attempts, authorized_routes, at, binary_owner)
                .build().execute($pool).await?.rows_affected();
            (changed == 1).then(|| DeliveryLease {
                id: candidate.id, destination: candidate.destination, evaluation_id: candidate.evidence_id,
                target_id: candidate.target_id, attempt: candidate.attempts + 1, expires_at: at + LEASE_SECONDS,
                idempotency_key: candidate.idempotency_key, urgent_priority: Some(1),
            })
        }};
    }
    Ok(on_database!(store, claim))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin, Store};

    #[tokio::test]
    async fn claim_update_rechecks_current_owner_and_review_state() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("behavior.db")).await?;
        let target = store
            .add_target("Project", "test", Some("original"))
            .await?;
        let snapshot = store
            .import_inventory(
                target.id,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        sqlx::query(
            "INSERT INTO package_behavior_evidence
             (id,evidence_key,release_key,purl,provider,report,recorded_at,principal)
             VALUES (1,'evidence','release','pkg:cargo/example@1','guarddog',X'7b7d',1,'reviewer')",
        )
        .execute(&store.pool)
        .await?;
        sqlx::query(
            "INSERT INTO package_behavior_deliveries
             (id,evidence_id,target_id,observation_id,requires_review,destination,queued_at,next_attempt_at)
             VALUES (1,1,?,?,0,'ops',1,1)",
        )
        .bind(target.id)
        .bind(snapshot.provenance.id)
        .execute(&store.pool)
        .await?;

        let routes = [("original", "ops")];
        let mut changed_owner = claim_update::<sqlx::Sqlite>(1, 0, &routes, 2, false);
        store.assign_owner(target.id, "new-owner").await?;
        assert_eq!(
            changed_owner
                .build()
                .execute(&store.pool)
                .await?
                .rows_affected(),
            0
        );

        store.assign_owner(target.id, "original").await?;
        let mut dismissed = claim_update::<sqlx::Sqlite>(1, 0, &routes, 2, false);
        sqlx::query(
            "INSERT INTO package_behavior_events
             (evidence_id,recorded_at,principal,action,reason)
             VALUES (1,2,'reviewer','dismiss','dismissed before claim')",
        )
        .execute(&store.pool)
        .await?;
        assert_eq!(
            dismissed
                .build()
                .execute(&store.pool)
                .await?
                .rows_affected(),
            0
        );

        sqlx::query(
            "INSERT INTO package_behavior_events
             (evidence_id,recorded_at,principal,action,reason)
             VALUES (1,3,'reviewer','reopen','resumed review')",
        )
        .execute(&store.pool)
        .await?;
        let lease = claim((&store).into(), &routes, 3)
            .await?
            .context("expected an eligible delivery after reopening")?;
        assert_eq!(lease.attempt, 1);
        assert_eq!(lease.target_id, target.id);
        Ok(())
    }
}
