use std::{collections::HashMap, path::PathBuf, sync::Mutex};

use anyhow::{Context, Result, ensure};
use clap::{Subcommand, ValueEnum};
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::QueryBuilder;

use crate::{
    Config,
    inventory::{
        Applicability, DependencyScope, classify_dependency_use, qualified_name, usable_purl,
    },
    store::advisory::AdvisoryStore,
};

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

mod outbox;
pub use outbox::queue;
pub(crate) use outbox::{authorized_routes, claim, notification_review};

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

#[derive(Serialize)]
struct Selection {
    target_id: i64,
    owner: Option<String>,
    snapshot_id: i64,
    observation_id: i64,
    context: String,
    dependency_scope: DependencyScope,
    applicability: Applicability,
}

impl Selection {
    fn eligible_deployment(&self) -> bool {
        eligible_deployment(&self.context, self.dependency_scope, self.applicability)
    }
}

fn eligible_deployment(
    context: &str,
    scope: DependencyScope,
    applicability: Applicability,
) -> bool {
    context == "deployed"
        && applicability != Applicability::InactiveTestData
        && !matches!(
            scope,
            DependencyScope::DevelopmentOnly | DependencyScope::Excluded
        )
}

fn registry_key<'a>(purl: &'a packageurl::PackageUrl<'_>) -> (&'a str, String, &'a str) {
    let name = qualified_name(purl);
    (
        purl.ty(),
        crate::inventory::registry_name(purl.ty(), &name).into_owned(),
        purl.version().unwrap_or_default(),
    )
}

fn release_digest(key: &(&str, String, &str)) -> Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(key)?).into())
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
    let release = registry_key(&package);
    let release_key = hex::encode(release_digest(&release)?);
    let hash_input = serde_json::to_vec(&(provider.name(), release, &evidence["report_sha256"]))?;
    let key = crate::input::sha256_hex(hash_input);
    let recorded_at = crate::runtime::unix_seconds()?;

    let id = with_store!(store, db, {
        let mut tx = db.pool.begin().await?;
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
        insert.push(if matches!(store, AdvisoryStore::Mysql(_)) {
            " ON DUPLICATE KEY UPDATE evidence_key = package_behavior_evidence.evidence_key"
        } else {
            " ON CONFLICT (evidence_key) DO NOTHING"
        });
        insert.build().execute(&mut *tx).await?;
        let mut query =
            QueryBuilder::new("SELECT id FROM package_behavior_evidence WHERE evidence_key = ");
        query.push_bind(&key);
        let id = query
            .build_query_scalar::<i64>()
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        id
    });
    Ok(json!({"id":id, "purl":purl, "evidence":evidence}))
}

pub async fn list(store: AdvisoryStore<'_>, after: i64) -> Result<Value> {
    ensure!(after >= 0, "invalid evidence cursor");
    let mut rows = with_store!(store, db, {
        let mut query = QueryBuilder::new(
            "SELECT id,purl,provider,recorded_at,principal FROM package_behavior_evidence WHERE id > ",
        );
        query.push_bind(after).push(" ORDER BY id LIMIT 51");
        query
            .build_query_as::<Receipt>()
            .fetch_all(&db.pool)
            .await?
    });
    let next = super::page_cursor(&mut rows, 50, |row| row.id);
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
    ensure!(
        with_store!(store, db, {
            let mut query = QueryBuilder::new(
                "INSERT INTO package_behavior_events (evidence_id,recorded_at,principal,action,reason,expires_at) SELECT id,",
            );
            query
                .push_bind(at)
                .push(",")
                .push_bind(principal)
                .push(",")
                .push_bind(action)
                .push(",")
                .push_bind(reason)
                .push(",")
                .push_bind(expiration)
                .push(" FROM package_behavior_evidence WHERE id = ")
                .push_bind(id);
            query.build().execute(&db.pool).await?.rows_affected()
        }) == 1,
        "package behavior evidence does not exist"
    );
    Ok(json!({"evidence_id":id, "action":action, "recorded_at":at, "expires_at":expiration}))
}

struct Exposure {
    selected_inventories: u64,
    matched: u64,
    deployed: u64,
    eligible_deployed: u64,
    targets: Vec<Selection>,
    next: Option<i64>,
}

type DigestPair = ([u8; 32], [u8; 32]);

#[derive(Clone, Copy)]
struct DependencyUse {
    scope: DependencyScope,
    applicability: Applicability,
}

// Only cache immutable membership and dependency scope for each inventory digest.
#[derive(Default)]
pub(crate) struct MatchCache(Mutex<HashMap<DigestPair, Option<DependencyUse>>>);

impl MatchCache {
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<DigestPair, Option<DependencyUse>>> {
        // Independent immutable entries remain valid if another request panicked.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // Pin a bounded set of positive and negative answers for this statement.
    // Concurrent eviction cannot invalidate rows whose raw bytes we omit.
    fn known(&self, release: [u8; 32]) -> HashMap<[u8; 32], Option<DependencyUse>> {
        self.entries()
            .iter()
            .filter_map(|(&(package, digest), &found)| {
                (package == release).then_some((digest, found))
            })
            .take(128)
            .collect()
    }

    fn scope(
        &self,
        id: DigestPair,
        key: &(&str, String, &str),
        raw: &[u8],
    ) -> Result<Option<DependencyUse>> {
        if let Some(found) = self.entries().get(&id).copied() {
            return Ok(found);
        }
        let inventory = super::inventory_blob::decode(raw)?;
        let inventory = crate::parse_inventory(&inventory)?;
        let matches = inventory
            .components_including_subject()
            .filter_map(|component| {
                let package = exact_release(component.purl.as_deref()?).ok()?;
                (registry_key(&package) == *key).then_some(component)
            })
            .collect::<Vec<_>>();
        let found = (!matches.is_empty()).then(|| {
            let scope = DependencyScope::aggregate(
                matches.iter().map(|component| component.dependency_scope()),
            );
            let mut locations = Vec::new();
            for component in &matches {
                let start = locations.len();
                locations.extend(component.dependency_locations());
                if locations.len() == start {
                    locations.push("");
                }
            }
            let mut applicability = classify_dependency_use("deployed", scope, &locations, false);
            if matches!(
                applicability,
                Applicability::InactiveTestData | Applicability::Unknown
            ) && let Some(graph) = crate::graph::dependency_report(&inventory)
                && matches.iter().any(|component| {
                    component
                        .purl
                        .as_deref()
                        .is_some_and(|purl| graph.dependency_path(purl).is_some())
                })
            {
                applicability = classify_dependency_use("deployed", scope, &locations, true);
            }
            DependencyUse {
                scope,
                applicability,
            }
        });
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
    let package = exact_release(purl)?;
    let key = registry_key(&package);
    let release = release_digest(&key)?;
    let known = cache.known(release);
    const TARGET_PAGE_SIZE: usize = 50;
    let mut out = Exposure {
        selected_inventories: 0,
        matched: 0,
        deployed: 0,
        eligible_deployed: 0,
        targets: Vec::new(),
        next: None,
    };
    with_store!(store, db, {
        let context = if matches!(store, AdvisoryStore::Mysql(_)) {
            "CONVERT(o.context USING utf8mb4) AS context"
        } else {
            "o.context"
        };
        let join = if matches!(store, AdvisoryStore::Sqlite(_)) {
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
        let mut rows = query.build().fetch(&db.pool);
        while let Some(row) = rows.try_next().await? {
            use sqlx::Row;
            // All importers persist SHA-256 alongside the immutable snapshot bytes.
            let digest: &[u8] = row.try_get("digest")?;
            let digest = digest.try_into().context("invalid inventory digest")?;
            let found = match known.get(&digest) {
                Some(&found) => found,
                None => cache.scope((release, digest), &key, row.try_get("raw")?)?,
            };
            out.selected_inventories += 1;
            if let Some(usage) = found {
                let context: String = row.try_get("context")?;
                let selection = Selection {
                    target_id: row.try_get("target_id")?,
                    owner: row.try_get("owner")?,
                    snapshot_id: row.try_get("snapshot_id")?,
                    observation_id: row.try_get("observation_id")?,
                    applicability: if context != "deployed"
                        && usage.applicability == Applicability::Production
                    {
                        Applicability::Unknown
                    } else {
                        usage.applicability
                    },
                    context,
                    dependency_scope: usage.scope,
                };
                out.matched += 1;
                out.deployed += u64::from(selection.context == "deployed");
                out.eligible_deployed += u64::from(selection.eligible_deployment());
                if selection.target_id > after_target && out.targets.len() <= TARGET_PAGE_SIZE {
                    out.targets.push(selection);
                }
            }
        }
    });
    out.next = super::page_cursor(&mut out.targets, TARGET_PAGE_SIZE, |entry| entry.target_id);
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
        if self.exception.is_some() || self.priority != "P1" || !target.eligible_deployment() {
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
    let (receipt, evidence, latest, release_key) = with_store!(store, db, {
        use sqlx::{FromRow, Row};
        let mut query = QueryBuilder::new(
            "SELECT id,purl,provider,recorded_at,principal,report,release_key FROM package_behavior_evidence WHERE id = ",
        );
        query.push_bind(id);
        let Some(row) = query.build().fetch_optional(&db.pool).await? else {
            return Ok(None);
        };
        let receipt = Receipt::from_row(&row)?;
        let report: Vec<u8> = row.try_get("report")?;
        let release_key: String = row.try_get("release_key")?;
        let mut state = QueryBuilder::new(
            "SELECT id,action,recorded_at,principal,reason,expires_at FROM package_behavior_events WHERE evidence_id = ",
        );
        state
            .push_bind(id)
            .push(" AND id IN (SELECT MAX(id) FROM package_behavior_events WHERE evidence_id = ")
            .push_bind(id)
            .push(" GROUP BY CASE WHEN action IN ('except','revoke') THEN 1 ELSE 0 END)");
        let latest = state.build_query_as::<Event>().fetch_all(&db.pool).await?;
        (
            receipt,
            serde_json::from_slice::<Value>(&report)?,
            latest,
            release_key,
        )
    });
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
        exposure.eligible_deployed,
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
    let (mut events, related) = with_store!(store, db, {
        let mut related = QueryBuilder::new(
            "SELECT id,purl,provider,recorded_at,principal FROM package_behavior_evidence WHERE release_key = ",
        );
        related
            .push_bind(&assessment.release_key)
            .push(" AND id <> ")
            .push_bind(id)
            .push(" ORDER BY id DESC LIMIT 50");
        let related = related
            .build_query_as::<Receipt>()
            .fetch_all(&db.pool)
            .await?;
        let mut history = QueryBuilder::new(
            "SELECT id,action,recorded_at,principal,reason,expires_at FROM package_behavior_events WHERE evidence_id = ",
        );
        history
            .push_bind(id)
            .push(" AND id > ")
            .push_bind(after_event)
            .push(" ORDER BY id LIMIT 51");
        let events = history
            .build_query_as::<Event>()
            .fetch_all(&db.pool)
            .await?;
        (events, related)
    });
    let next_event = super::page_cursor(&mut events, 50, |row| row.id);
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
    let deliveries = outbox::delivery_status(store, id).await?;
    Ok(Some(json!({
        "receipt":receipt, "evidence":evidence, "related_receipts":related, "scope":"selected_database",
        "correlation":{
            "basis":"exact_registry_release_coordinate",
            "artifact_binding":"unknown",
            "selected_inventories":exposure.selected_inventories,
            "matched_targets":exposure.matched,
            "matched_deployed_targets":exposure.deployed,
            "eligible_deployed_targets":exposure.eligible_deployed,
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
