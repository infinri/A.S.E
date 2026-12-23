mod evidence_detail;
mod findings;
pub(super) use evidence_detail::view_evidence;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex, PoisonError},
};

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    discovery_sources,
    grype_triage::{ecosystem, framework, project_name},
    inventory::Inventory,
    parse_inventory,
    store::{
        advisory::AdvisoryStore,
        portfolio::{
            ObservationSelection, Project, RECENT_ACTIVITY_LIMIT, RECORD_LIMIT, TARGET_LIMIT,
        },
    },
};

use super::{ApiResult, Shared, access::Session, stored};

const PAGE_SIZE: usize = 25;
const ROW_LIMIT: usize = 20_000;
const BYTE_LIMIT: usize = 64 * 1024 * 1024;
const TECHNOLOGY_LIMIT: usize = 32_000;
const INVENTORY_BYTE_LIMIT: usize = 128 * 1024 * 1024;
const DAY: i64 = 86_400;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum View {
    Overview,
    Projects,
    Technologies,
    Vulnerabilities,
    Evidence,
    Remediation,
    Activity,
}

impl View {
    fn filters(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Overview => &[],
            Self::Projects => &[
                ("active", "Active monitoring"),
                ("attention", "Needs attention"),
                ("repositories", "Repositories"),
                ("active-repositories", "Monitored repositories"),
                ("applications", "Applications and local artifacts"),
                (
                    "active-applications",
                    "Monitored applications and artifacts",
                ),
                ("infrastructure", "Infrastructure"),
                ("active-infrastructure", "Monitored infrastructure"),
                ("inactive", "Monitoring inactive"),
            ],
            Self::Technologies => &[
                ("language", "Languages"),
                ("framework", "Frameworks"),
                ("technology", "Other technologies"),
                ("package", "Packages"),
            ],
            Self::Vulnerabilities => &[
                ("current", "Current findings"),
                ("history", "Historical findings"),
                ("new", "New advisories (7 days)"),
                ("advisory", "Distinct advisory IDs"),
                ("provider-match", "Grype provider matches"),
                ("occurrence", "Tracked occurrences"),
                ("deployment-confirmed", "Confirmed deployment exposure"),
                ("deployment-potential", "Potential deployment exposure"),
                ("current-critical", "Current critical"),
                ("current-high", "Current high"),
                ("current-medium", "Current medium"),
                ("current-low", "Current low"),
                ("current-negligible", "Current negligible"),
                ("current-unknown", "Current unknown"),
                ("historical-critical", "Historical critical"),
                ("historical-high", "Historical high"),
                ("historical-medium", "Historical medium"),
                ("historical-low", "Historical low"),
                ("historical-negligible", "Historical negligible"),
                ("historical-unknown", "Historical unknown"),
            ],
            Self::Evidence => &[("inventory", "Inventory"), ("evaluation", "Evaluations")],
            Self::Remediation => &[("verified", "Verified"), ("reopened", "Reopened")],
            Self::Activity => &[
                ("inventory", "Inventory"),
                ("evaluation", "Evaluations"),
                ("remediation", "Remediation"),
                ("audit", "API audit"),
                ("notification", "Notifications"),
            ],
        }
    }
}

#[derive(Deserialize, Default)]
pub(super) struct Filters {
    #[serde(default)]
    q: String,
    #[serde(default)]
    filter: String,
    target: Option<i64>,
    page: Option<usize>,
}

#[derive(Serialize)]
struct Row {
    id: String,
    title: String,
    description: String,
    kind: &'static str,
    status: &'static str,
    target_id: Option<i64>,
    target_name: Option<String>,
    date: Option<String>,
    details: Value,
    #[serde(skip)]
    filters: Vec<&'static str>,
}

impl Row {
    fn for_project(mut self, target: i64, projects: &[Project]) -> Self {
        self.target_id = Some(target);
        self.target_name = projects
            .iter()
            .find(|project| project.id == target)
            .map(|project| project_name(&project.name));
        self
    }

    fn matches(&self, needle: &str) -> bool {
        needle.is_empty()
            || [
                self.title.as_str(),
                self.description.as_str(),
                self.kind,
                self.status,
                self.target_name.as_deref().unwrap_or_default(),
                self.details["request"].as_str().unwrap_or_default(),
                self.details["advisory"].as_str().unwrap_or_default(),
                self.details["purl"].as_str().unwrap_or_default(),
                self.details["identity"].as_str().unwrap_or_default(),
            ]
            .iter()
            .any(|value| value.to_lowercase().contains(needle))
    }
}

#[derive(Default)]
struct Dataset {
    rows: Vec<Row>,
    limited: bool,
}

fn date(value: i64) -> Option<String> {
    chrono::DateTime::from_timestamp(value, 0).map(|time| time.to_rfc3339())
}

struct Budget {
    rows: usize,
    bytes: usize,
    byte_limit: usize,
    limited: bool,
}

impl Budget {
    fn new(byte_limit: usize) -> Self {
        Self {
            rows: 0,
            bytes: 0,
            byte_limit,
            limited: false,
        }
    }

    fn take(&mut self, bytes: usize) -> bool {
        self.rows += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        self.limited = self.rows > RECORD_LIMIT || self.bytes > self.byte_limit;
        !self.limited
    }
}

fn project_kind(project: &Project) -> (&'static str, &'static str) {
    if project.source.starts_with("technology:") {
        ("Infrastructure", "infrastructure")
    } else if discovery_sources::is_remote_source(&project.source)
        && !project.source.starts_with("container:")
    {
        ("Repository", "repositories")
    } else {
        ("Application or artifact", "applications")
    }
}

fn project_rows(projects: &[Project], now: i64, scoped: bool) -> Vec<Row> {
    projects
        .iter()
        .map(|project| {
            let (kind, category) = project_kind(project);
            let details = if scoped {
                None
            } else {
                Some(json!({
                    "owner": project.owner,
                    "source": if project.source.starts_with("technology:")
                        || discovery_sources::is_remote_source(&project.source) {
                        Some(project.source.as_str())
                    } else {
                        None
                    },
                    "enabled": project.enabled == Some(true),
                    "last_success": project.last_succeeded_at.and_then(date),
                    "next_due": project.next_due_at.and_then(date),
                    "inventory_updated": project.refreshed_at.and_then(date),
                }))
            };
            let mut filters = vec![category];
            let monitored = project.enabled == Some(true);
            if !scoped {
                filters.push(if monitored { "active" } else { "inactive" });
                if monitored {
                    filters.push(match category {
                        "repositories" => "active-repositories",
                        "infrastructure" => "active-infrastructure",
                        _ => "active-applications",
                    });
                }
            }
            let attention = if project.observation.is_none() {
                Some("No inventory has been recorded")
            } else if scoped {
                None
            } else if project
                .refreshed_at
                .is_some_and(|updated| now.saturating_sub(updated) > 7 * DAY)
            {
                Some("Inventory is older than 7 days")
            } else if monitored && project.failures.unwrap_or_default() > 0 {
                Some("The scheduled check needs review")
            } else if monitored
                && project
                    .next_due_at
                    .zip(project.interval_seconds)
                    .is_some_and(|(due, interval)| now > due.saturating_add(interval))
            {
                Some("Scheduled monitoring is overdue")
            } else {
                None
            };
            if attention.is_some() {
                filters.push("attention");
            }
            let status = match (
                attention,
                scoped,
                project.enabled,
                project.last_succeeded_at,
            ) {
                (Some(_), _, _, _) => "Needs attention",
                (None, true, _, _) => "Inventory available",
                (None, false, Some(true), None) => "Awaiting first check",
                (None, false, Some(true), Some(_)) => "Active",
                (None, false, Some(false), _) => "Paused",
                _ => "Unscheduled",
            };
            let name = project_name(&project.name);
            let mut details = details.unwrap_or_else(|| json!({}));
            details["observation"] = json!(project.observation);
            details["attention"] = json!(attention);
            Row {
                id: format!("project-{}", project.id),
                title: name.clone(),
                description: attention
                    .or_else(|| (!scoped).then_some(project.owner.as_deref()).flatten())
                    .unwrap_or("")
                    .to_owned(),
                kind,
                status,
                target_id: Some(project.id),
                target_name: Some(name),
                date: date(project.date),
                details,
                filters,
            }
        })
        .collect()
}

struct Technology {
    name: String,
    kind: &'static str,
    version: Option<String>,
    projects: BTreeSet<i64>,
}

type TechnologyKey = (&'static str, String);

#[derive(Default)]
struct Technologies {
    identified: BTreeMap<TechnologyKey, Option<Technology>>,
    limited: bool,
}

impl Technologies {
    fn insert(
        &mut self,
        key: TechnologyKey,
        detail: impl FnOnce() -> Option<Technology>,
    ) -> Option<&mut Technology> {
        if self.identified.len() == TECHNOLOGY_LIMIT && !self.identified.contains_key(&key) {
            self.limited = true;
            return None;
        }
        self.identified.entry(key).or_insert_with(detail).as_mut()
    }

    fn count(&self, category: &str) -> usize {
        self.identified
            .keys()
            .filter(|(filter, _)| *filter == category)
            .count()
    }

    fn into_dataset(self, projects: &[Project]) -> Dataset {
        let rows = self
            .identified
            .into_iter()
            .filter_map(|((filter, identity), technology)| {
                let technology = technology?;
                let target =
                    (technology.projects.len() == 1).then(|| *technology.projects.first().unwrap());
                Some(Row {
                    id: format!("{filter}:{identity}"),
                    title: technology.name,
                    description: match technology.version {
                        Some(ref version) => {
                            format!("{version} · {} project(s)", technology.projects.len())
                        }
                        None => format!("{} project(s)", technology.projects.len()),
                    },
                    kind: technology.kind,
                    status: if filter == "language" {
                        "Inferred from package ecosystem"
                    } else {
                        "In inventory"
                    },
                    target_id: target,
                    target_name: target
                        .and_then(|id| projects.iter().find(|project| project.id == id))
                        .map(|project| project_name(&project.name)),
                    date: None,
                    details: json!({"identity":identity, "version":technology.version,
                    "projects":technology.projects, "category":filter}),
                    filters: vec![filter],
                })
            })
            .collect();
        Dataset {
            rows,
            limited: self.limited,
        }
    }
}

fn visit_technologies(
    inventory: &Inventory,
    mut add: impl FnMut(&'static str, &'static str, &str, String, Option<&str>),
) {
    let mut languages = BTreeSet::new();
    for component in inventory.components_including_subject() {
        let purl = component
            .purl
            .as_deref()
            .and_then(|value| value.parse::<PackageUrl>().ok());
        let inferred_language = purl
            .as_ref()
            .and_then(|purl| ecosystem(purl.ty()))
            .map(|(_, language)| language);
        let inferred_framework = purl.as_ref().and_then(framework);
        let declared_framework =
            (component.component_type == "framework").then_some(component.name.as_str());
        if let Some(language) = inferred_language
            && languages.insert(language)
        {
            add(
                "language",
                "Inferred language",
                language,
                language.to_owned(),
                None,
            );
        }
        if let Some(name) = inferred_framework.or(declared_framework) {
            add("framework", "Framework", name, name.to_owned(), None);
        }
        let version = component.version.as_deref();
        if let Some(purl) = purl {
            add(
                "package",
                "Package",
                &component.name,
                crate::inventory::canonical_registry_purl(purl).to_string(),
                version,
            );
        } else if declared_framework.is_none() {
            let identity = component.cpe.clone().unwrap_or_else(|| {
                format!(
                    "{}:{}:{}",
                    component.component_type,
                    component.name,
                    version.unwrap_or_default()
                )
            });
            add(
                "technology",
                "Technology",
                &component.name,
                identity,
                version,
            );
        }
    }
}

async fn technologies(store: AdvisoryStore<'_>, ids: &[i64]) -> anyhow::Result<Technologies> {
    let mut budget = Budget::new(INVENTORY_BYTE_LIMIT);
    let mut technologies = Technologies::default();
    let mut decode_failed = false;
    store
        .portfolio_observations(ids, ObservationSelection::Portfolio, true, |record| {
            let Some(raw) = record.raw else { return true };
            if !budget.take(raw.len()) {
                return false;
            }
            let Ok(inventory) = parse_inventory(&raw) else {
                decode_failed = true;
                return true;
            };
            visit_technologies(&inventory, |filter, kind, name, identity, version| {
                if let Some(technology) = technologies.insert((filter, identity), || {
                    Some(Technology {
                        name: name.to_owned(),
                        kind,
                        version: version.map(str::to_owned),
                        projects: BTreeSet::new(),
                    })
                }) {
                    technology.projects.insert(record.target);
                }
            });
            !technologies.limited
        })
        .await?;
    technologies.limited |= budget.limited || decode_failed;
    Ok(technologies)
}

type SnapshotKey = (i64, [u8; 32]);
const PROJECTION_BYTES: usize = 3 * 1024 * 1024;
const PROJECTION_ENTRIES: usize = 128;

struct TechnologyProjection {
    raw_bytes: usize,
    bytes: usize,
    identities: Box<[TechnologyKey]>,
}

#[derive(Default)]
pub(super) struct TechnologyProjections(Mutex<VecDeque<(SnapshotKey, Arc<TechnologyProjection>)>>);

impl TechnologyProjections {
    pub(super) fn clear(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn remember(&self, key: SnapshotKey, projection: TechnologyProjection) {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.iter().any(|(existing, _)| *existing == key) {
            return;
        }
        let mut bytes =
            entries.iter().map(|(_, entry)| entry.bytes).sum::<usize>() + projection.bytes;
        while entries.len() == PROJECTION_ENTRIES || bytes > PROJECTION_BYTES {
            bytes -= entries.pop_front().unwrap().1.bytes;
        }
        entries.push_back((key, Arc::new(projection)));
    }
}

async fn overview_technologies(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    cache: &TechnologyProjections,
) -> anyhow::Result<Technologies> {
    let pinned = cache
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let known: Vec<_> = pinned.iter().map(|(key, _)| *key).collect();
    let mut budget = Budget::new(INVENTORY_BYTE_LIMIT);
    let mut technologies = Technologies::default();
    let mut decode_failed = false;
    store
        .portfolio_current_inventories(ids, &known, |snapshot, digest, raw| {
            let key = digest.map(|digest| (snapshot, digest));
            if let Some((_, projection)) = pinned.iter().find(|(pinned, _)| Some(*pinned) == key) {
                if !budget.take(projection.raw_bytes) {
                    return false;
                }
                for identity in &projection.identities {
                    technologies.insert(identity.clone(), || None);
                }
                return !technologies.limited;
            }
            let Some(raw) = raw else { return true };
            if !budget.take(raw.len()) {
                return false;
            }
            let Ok(inventory) = parse_inventory(&raw) else {
                decode_failed = true;
                return true;
            };
            let mut bytes = 0;
            let mut identities = key
                .filter(|(_, digest)| *digest == <[u8; 32]>::from(Sha256::digest(&raw)))
                .map(|_| Vec::new());
            visit_technologies(&inventory, |filter, _, _, identity, _| {
                let identity = (filter, identity);
                if let Some(saved) = &mut identities {
                    bytes += size_of::<TechnologyKey>() + identity.1.len();
                    if bytes > PROJECTION_BYTES {
                        identities = None;
                    } else {
                        saved.push(identity.clone());
                    }
                }
                technologies.insert(identity, || None);
            });
            if let (Some(key), Some(identities)) = (key, identities) {
                cache.remember(
                    key,
                    TechnologyProjection {
                        raw_bytes: raw.len(),
                        bytes,
                        identities: identities.into_boxed_slice(),
                    },
                );
            }
            !technologies.limited
        })
        .await?;
    technologies.limited |= budget.limited || decode_failed;
    Ok(technologies)
}

async fn evidence(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    observation_selection: ObservationSelection,
) -> anyhow::Result<Dataset> {
    let mut data = Dataset::default();
    let mut budget = Budget::new(BYTE_LIMIT);
    store.portfolio_observations(ids, observation_selection, false, |observation| {
        if !budget.take(0) {
            return false;
        }
        data.rows.push(Row {
            id: format!("inventory-{}", observation.id),
            title: format!("Inventory observation #{}", observation.id),
            description: format!("{} components · {} provenance", observation.component_count, observation.context),
            kind: "Inventory",
            status: if observation.current { "Current" } else { "Historical" },
            target_id: None, target_name: None,
            date: date(observation.date),
            details: json!({"observation":observation.id, "snapshot":observation.snapshot,
                "context":observation.context, "origin":observation.origin, "current":observation.current}),
            filters: vec!["inventory"],
        }.for_project(observation.target, projects));
        true
    }).await?;
    data.limited |= budget.limited;
    let mut budget = Budget::new(BYTE_LIMIT);
    store.portfolio_evaluations(ids, None, false, |evaluation| {
        if !budget.take(0) {
            return false;
        }
        data.rows.push(Row {
            id: format!("evaluation-{}", evaluation.id),
            title: format!("{} evaluation #{}", evaluation.provider, evaluation.id),
            description: format!("Recorded scan #{} against observation #{}", evaluation.scan, evaluation.observation),
            kind: "Evaluation",
            status: evaluation.status(),
            target_id: None, target_name: None,
            date: date(evaluation.date),
            details: json!({"evaluation":evaluation.id, "scan":evaluation.scan, "observation":evaluation.observation,
                "provider":evaluation.provider, "context":evaluation.context,
                "current":evaluation.current,"current_inventory":evaluation.current_inventory}),
            filters: vec!["evaluation"],
        }.for_project(evaluation.target, projects));
        true
    }).await?;
    data.limited |= budget.limited;
    Ok(data)
}

async fn remediations(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    scoped: bool,
) -> anyhow::Result<Dataset> {
    if scoped {
        let mut records = store.portfolio_occurrences(ids, RECORD_LIMIT).await?;
        let limited = records.len() > RECORD_LIMIT;
        records.truncate(RECORD_LIMIT);
        let rows = records
            .into_iter()
            .filter(|record| record.classification == "verified_resolved")
            .map(|record| {
                Row {
                    id: format!("verified-occurrence-{}", record.id),
                    title: record.advisory,
                    description: record.purl,
                    kind: "Remediation",
                    status: "Verified remediation",
                    target_id: None,
                    target_name: None,
                    date: None,
                    details: json!({"occurrence":record.id, "provider":record.provider}),
                    filters: vec!["verified"],
                }
                .for_project(record.target, projects)
            })
            .collect();
        return Ok(Dataset { rows, limited });
    }
    let mut records = store.portfolio_remediations(ids).await?;
    let limited = records.len() > RECORD_LIMIT;
    records.truncate(RECORD_LIMIT);
    let rows = records
        .into_iter()
        .map(|record| {
            let reopened = record.reopened_evaluation.is_some();
            Row {
                id: format!("remediation-{}", record.id),
                title: record.advisory,
                description: record.purl,
                kind: "Remediation",
                status: if reopened {
                    "Reopened after verification"
                } else {
                    "Verified remediation"
                },
                target_id: None,
                target_name: None,
                date: date(record.date),
                details: json!({"remediation":record.id, "occurrence":record.occurrence,
                "provider":record.provider, "fixed_scan":record.fixed_scan,
                "reopened_evaluation":record.reopened_evaluation}),
                filters: vec![if reopened { "reopened" } else { "verified" }],
            }
            .for_project(record.target, projects)
        })
        .collect();
    Ok(Dataset { rows, limited })
}

async fn activity(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    can_read_audit: bool,
    can_read_deliveries: bool,
    remediation: Dataset,
    observation_selection: ObservationSelection,
) -> anyhow::Result<Dataset> {
    let mut data = evidence(store, ids, projects, observation_selection).await?;
    for mut row in remediation
        .rows
        .into_iter()
        .filter(|row| row.date.is_some())
    {
        row.filters = vec!["remediation"];
        data.rows.push(row);
    }
    data.limited |= remediation.limited;
    if can_read_audit {
        let audit = store.portfolio_audit().await?;
        data.limited |= audit.len() > 100;
        data.rows
            .extend(audit.into_iter().take(100).map(|event| Row {
                id: format!("audit-{}", event.id),
                title: audit_title(&event.route_template).into(),
                description: event.principal,
                kind: "API change",
                status: match event.http_status {
                    Some(code) if code < 400 => "Completed",
                    Some(_) => "Failed or denied",
                    None => "Outcome pending",
                },
                target_id: None,
                target_name: None,
                date: date(event.date),
                details: json!({"http_status":event.http_status,
                    "request":format!("{} {}", event.request_method, event.route_template)}),
                filters: vec!["audit"],
            }));
    }
    if can_read_deliveries {
        let deliveries = store.portfolio_deliveries(ids).await?;
        data.limited |= deliveries.len() > 100;
        data.rows
            .extend(deliveries.into_iter().take(100).map(|delivery| {
                Row {
                    id: format!("delivery-{}", delivery.id),
                    title: format!("Notification to {}", delivery.destination),
                    description: delivery.remediation.map_or_else(
                        || format!("Evaluation #{}", delivery.evaluation),
                        |id| format!("Verified remediation #{id}"),
                    ),
                    kind: "Notification",
                    status: match delivery.state.as_str() {
                        "delivered" => "Accepted",
                        "failed" => "Failed",
                        "retry_wait" => "Retry scheduled",
                        "leased" => "Sending",
                        _ => "Queued",
                    },
                    target_id: None,
                    target_name: None,
                    date: date(delivery.date),
                    details: json!({"evaluation":delivery.evaluation, "delivery":delivery.id,
                        "remediation":delivery.remediation}),
                    filters: vec!["notification"],
                }
                .for_project(delivery.target, projects)
            }));
    }
    order_activity(&mut data.rows);
    Ok(data)
}

fn audit_title(route: &str) -> &'static str {
    match route.strip_prefix("/api").unwrap_or(route) {
        "/targets" => "Project registration",
        "/targets/{target}/owner" => "Project ownership change",
        "/targets/{target}/schedule" | "/targets/{target}/schedule/offline" => {
            "Monitoring schedule change"
        }
        "/targets/{target}/schedule/pause" => "Monitoring schedule pause",
        "/targets/{target}/inventory" => "Inventory import",
        "/targets/{target}/inventory-policy" => "Inventory policy assessment",
        "/targets/{target}/exceptions/{occurrence}" => "Finding exception request",
        "/targets/{target}/exception-records/{exception}/revoke" => "Finding exception revocation",
        "/profile" => "System profile change",
        "/risk/simulate" => "Risk simulation",
        "/package-behavior" => "Package behavior evidence import",
        "/package-behavior/{evidence}/review" => "Package behavior review",
        "/package-behavior/{evidence}/notifications" | "/evaluations/{evaluation}/deliveries" => {
            "Notification queue request"
        }
        _ => "API change",
    }
}

fn order_activity(rows: &mut [Row]) {
    rows.sort_by(|left, right| {
        right
            .date
            .cmp(&left.date)
            .then_with(|| left.id.cmp(&right.id))
    });
}

pub(super) async fn view(
    State(app): State<Shared>,
    Extension(session): Extension<Session>,
    Path(view): Path<View>,
    Query(query): Query<Filters>,
) -> ApiResult {
    let page = query.page.unwrap_or(1);
    if query.q.len() > 200
        || page == 0
        || query.target.is_some_and(|target| target <= 0)
        || (!query.filter.is_empty()
            && query.filter != "all"
            && !view
                .filters()
                .iter()
                .any(|(value, _)| *value == query.filter))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let scope = session.target_scope();
    let filter_target = query.target.map(|target| [target]);
    if let Some([target]) = filter_target
        && scope.is_some_and(|scope| !scope.contains(&target))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = app.db.advisory();
    let now = crate::runtime::unix_seconds().map_err(stored)?;
    let mut projects = store
        .portfolio_projects(filter_target.as_ref().map(|ids| ids.as_slice()).or(scope))
        .await
        .map_err(stored)?;
    let project_limit = projects.len() > TARGET_LIMIT;
    projects.truncate(TARGET_LIMIT);
    let ids: Vec<_> = projects.iter().map(|project| project.id).collect();
    let scoped = scope.is_some();
    if view == View::Overview {
        let technologies = overview_technologies(store, &ids, &app.technology_projections)
            .await
            .map_err(stored)?;
        let findings = findings::read(store, &ids, &projects, now, false)
            .await
            .map_err(stored)?;
        let summary = findings.summary();
        let project_rows = project_rows(&projects, now, scope.is_some());
        let fixes = remediations(store, &ids, &projects, scope.is_some())
            .await
            .map_err(stored)?;
        let verified = count(&fixes.rows, "verified");
        let limited = project_limit || technologies.limited || findings.limited || fixes.limited;
        let activity = activity(
            store,
            &ids,
            &projects,
            scope.is_none() && query.target.is_none(),
            !scoped,
            fixes,
            ObservationSelection::Recent,
        )
        .await
        .map_err(stored)?;
        let monitored_count = |filter| (!scoped).then(|| count(&project_rows, filter));
        let mut counts = json!({
            "projects": project_rows.len(), "active_projects": monitored_count("active"),
            "repositories": count(&project_rows, "repositories"),
            "applications": count(&project_rows, "applications"),
            "infrastructure": count(&project_rows, "infrastructure"),
            "monitored_repositories": monitored_count("active-repositories"),
            "monitored_applications": monitored_count("active-applications"),
            "monitored_infrastructure": monitored_count("active-infrastructure"),
            "languages": technologies.count("language"),
            "frameworks": technologies.count("framework"),
            "technologies": technologies.count("technology"),
            "packages": technologies.count("package"),
            "attention_projects": count(&project_rows, "attention"),
            "remediations": verified,
        });
        counts.as_object_mut().unwrap().extend(summary);
        return Ok(Json(json!({
            "counts": counts,
            "recent_activity": activity.rows.into_iter().take(RECENT_ACTIVITY_LIMIT).collect::<Vec<_>>(),
            "limited": limited,
            "unassessed_projects": findings.unassessed_projects(&projects),
            "new_window_days": 7,
        })));
    }
    let mut unassessed_projects = None;
    let mut dataset = match view {
        View::Projects => Dataset {
            rows: project_rows(&projects, now, scope.is_some()),
            limited: false,
        },
        View::Technologies => technologies(store, &ids)
            .await
            .map_err(stored)?
            .into_dataset(&projects),
        View::Vulnerabilities => {
            let findings = findings::read(store, &ids, &projects, now, true)
                .await
                .map_err(stored)?;
            unassessed_projects = findings.unassessed_projects(&projects);
            findings.dataset(&query.filter)
        }
        View::Evidence => evidence(store, &ids, &projects, ObservationSelection::Portfolio)
            .await
            .map_err(stored)?,
        View::Remediation => remediations(store, &ids, &projects, scope.is_some())
            .await
            .map_err(stored)?,
        View::Activity => {
            let fixes = remediations(store, &ids, &projects, scope.is_some())
                .await
                .map_err(stored)?;
            activity(
                store,
                &ids,
                &projects,
                scope.is_none() && query.target.is_none(),
                !scoped,
                fixes,
                ObservationSelection::Portfolio,
            )
            .await
            .map_err(stored)?
        }
        View::Overview => unreachable!(),
    };
    let needle = query.q.trim().to_lowercase();
    dataset.rows.retain(|row| {
        row.matches(&needle)
            && (query.filter.is_empty()
                || query.filter == "all"
                || row.filters.contains(&query.filter.as_str()))
    });
    let total = dataset.rows.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = page.min(pages);
    let rows: Vec<_> = dataset
        .rows
        .into_iter()
        .skip((page - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .collect();
    let filters: Vec<_> = view
        .filters()
        .iter()
        .filter(|(value, _)| {
            !scoped
                || !matches!(
                    *value,
                    "audit"
                        | "notification"
                        | "remediation"
                        | "reopened"
                        | "active"
                        | "inactive"
                        | "active-repositories"
                        | "active-applications"
                        | "active-infrastructure"
                )
        })
        .map(|(value, label)| json!({"value":value, "label":label}))
        .collect();
    Ok(Json(json!({
        "rows": rows, "total":total,"pages":pages,"page":page,
        "filters":filters, "limited": project_limit || dataset.limited,
        "unassessed_projects":unassessed_projects
    })))
}

fn count(rows: &[Row], filter: &str) -> usize {
    rows.iter()
        .filter(|row| row.filters.contains(&filter))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn technologies_group_registry_spellings_and_keep_distinct_versions() -> anyhow::Result<()>
    {
        use crate::store::{InventoryContext, InventoryOrigin, Store};

        let directory = tempfile::tempdir()?;
        let backing = Store::open(&directory.path().join("technology.db")).await?;
        let store = AdvisoryStore::from(&backing);
        let mut ids = Vec::new();
        for (project_name, packages) in [
            (
                "first",
                vec![
                    ("Fixture.Lib", "1.0.0", "pkg:nuget/Fixture.Lib@1.0.0"),
                    ("Fixture.Lib", "2.0.0", "pkg:nuget/Fixture.Lib@2.0.0"),
                ],
            ),
            (
                "second",
                vec![("fixture.lib", "1.0.0", "pkg:nuget/fixture.lib@1.0.0")],
            ),
        ] {
            let target = backing
                .add_target(project_name, project_name, None)
                .await?
                .id;
            let components: Vec<_> = packages
                .iter()
                .map(|(name, version, purl)| json!({"type":"library","name":name,"version":version,"purl":purl}))
                .collect();
            let raw = serde_json::to_vec(&json!({
                "bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":components,
            }))?;
            backing
                .import_inventory(
                    target,
                    &raw,
                    components.len(),
                    InventoryOrigin::Import,
                    InventoryContext::Declared,
                )
                .await?;
            ids.push(target);
        }
        let projects = store.portfolio_projects(Some(&ids)).await?;
        let cache = TechnologyProjections::default();
        let aggregate = overview_technologies(store, &ids, &cache).await?;
        let pinned: Vec<_> = cache
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|(key, _)| *key)
            .collect();
        assert_eq!(pinned.len(), 2);
        let wrong_pair = [(pinned[0].0, pinned[1].1)];
        let mut fetched = 0;
        store
            .portfolio_current_inventories(&ids, &wrong_pair, |_, _, raw| {
                assert!(raw.is_some());
                fetched += 1;
                true
            })
            .await?;
        assert_eq!(fetched, 2);
        fetched = 0;
        store
            .portfolio_current_inventories(&ids, &pinned, |_, _, raw| {
                assert!(raw.is_none());
                fetched += 1;
                true
            })
            .await?;
        assert_eq!(fetched, 2);
        let warm = overview_technologies(store, &ids, &cache).await?;
        assert!(aggregate.identified.keys().eq(warm.identified.keys()));
        assert_eq!(aggregate.limited, warm.limited);
        let dataset = technologies(store, &ids).await?.into_dataset(&projects);
        assert_eq!(aggregate.limited, dataset.limited);
        let rows = dataset.rows;
        for category in ["language", "framework", "technology", "package"] {
            assert_eq!(aggregate.count(category), count(&rows, category));
        }
        assert_eq!(count(&rows, "package"), 2);
        for (version, expected) in [("1.0.0", &ids[..]), ("2.0.0", &ids[..1])] {
            let id = format!("package:pkg:nuget/fixture.lib@{version}");
            assert_eq!(
                rows.iter().find(|record| record.id == id).unwrap().details["projects"],
                json!(expected)
            );
        }
        let empty = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}"#;
        backing
            .import_inventory(
                ids[0],
                empty,
                0,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let updated = overview_technologies(store, &ids, &cache).await?;
        let scoped = overview_technologies(store, &ids[..1], &cache).await?;
        assert_eq!(updated.count("package"), 1);
        assert_eq!(scoped.count("package"), 0);
        Ok(())
    }

    #[test]
    fn retained_technology_projections_respect_entry_and_byte_limits() {
        let cache = TechnologyProjections::default();
        let key = |id| (id, [0; 32]);
        let remember = |id, bytes| {
            cache.remember(
                key(id),
                TechnologyProjection {
                    raw_bytes: bytes,
                    bytes,
                    identities: Box::new([]),
                },
            );
        };
        for id in 0..=PROJECTION_ENTRIES as i64 {
            remember(id, 1);
        }
        {
            let entries = cache.0.lock().unwrap();
            assert_eq!(entries.len(), PROJECTION_ENTRIES);
            assert_eq!(entries.front().unwrap().0, key(1));
        }
        let full_size_id = PROJECTION_ENTRIES as i64 + 1;
        remember(full_size_id, PROJECTION_BYTES);
        {
            let entries = cache.0.lock().unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries.front().unwrap().0, key(full_size_id));
            assert_eq!(entries.front().unwrap().1.bytes, PROJECTION_BYTES);
        }
        remember(full_size_id + 1, 1);
        let entries = cache.0.lock().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries.front().unwrap().0, key(full_size_id + 1));
    }

    #[test]
    fn scoped_project_projection_omits_operator_metadata() {
        let project = Project {
            id: 7,
            name: r"C:\business\catalog".into(),
            source: "github:agency/catalog".into(),
            owner: Some("private-owner".into()),
            date: 10,
            observation: Some(4),
            refreshed_at: Some(11),
            enabled: Some(true),
            next_due_at: Some(13),
            interval_seconds: Some(300),
            last_succeeded_at: Some(12),
            failures: Some(2),
        };

        let projects = [project];
        let owner = &project_rows(&projects, 50, false)[0];
        assert_eq!(owner.details["owner"], "private-owner");
        assert!(owner.filters.contains(&"active"));
        assert!(owner.filters.contains(&"attention"));

        let auditor = &project_rows(&projects, 50, true)[0];
        assert_eq!(auditor.title, "catalog");
        assert_eq!(auditor.status, "Inventory available");
        assert_eq!(auditor.details, json!({"observation":4,"attention":null}));
        assert_eq!(auditor.filters, vec!["repositories"]);
    }
}
