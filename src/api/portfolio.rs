mod activity;
pub(super) use activity::view_activity_detail;
mod evidence_detail;
mod evidence_list;
mod findings;
mod technology_detail;
mod vulnerabilities;
pub(super) use evidence_detail::view_evidence;
pub(super) use findings::view_vulnerability;
pub(super) use technology_detail::view_technology;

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
    Config, discovery_sources,
    doctor::readiness,
    grype_triage::{ecosystem, framework, project_name},
    inventory::Inventory,
    parse_inventory,
    store::{
        advisory::AdvisoryStore,
        portfolio::{
            ObservationSelection, Project, RECENT_ACTIVITY_LIMIT, RECORD_LIMIT, Remediation,
            TARGET_LIMIT,
        },
    },
};

use super::{ApiResult, RequestConfig, Shared, access::Session, stored};

const PAGE_SIZE: usize = 25;
const ROW_LIMIT: usize = 20_000;
const BYTE_LIMIT: usize = 64 * 1024 * 1024;
const TECHNOLOGY_LIMIT: usize = 32_000;
const INVENTORY_BYTE_LIMIT: usize = 128 * 1024 * 1024;
const DAY: i64 = 86_400;
const CHANGE_DAYS: usize = 90;

fn portfolio_batch_size(projects: usize) -> usize {
    if projects > TARGET_LIMIT {
        100
    } else {
        TARGET_LIMIT
    }
}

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
                ("active", "Scheduled"),
                ("paused", "Paused"),
                ("unscheduled", "Unscheduled"),
                ("attention", "Schedule or inventory issue"),
                ("assessment-current", "Current assessment"),
                ("assessment-failed", "Latest run failed"),
                ("assessment-incomplete", "Incomplete assessment"),
                ("assessment-unavailable", "Assessment unavailable"),
                ("freshness-outdated", "Out-of-date information"),
                ("has-critical", "Critical findings"),
                ("has-high", "High findings"),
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
                ("priority-p0", "P0 priority"),
                ("priority-p1", "P1 priority"),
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
                ("security", "Security findings and evidence"),
                ("inventory", "Inventory"),
                ("evaluation", "Assessments"),
                ("remediation", "Remediation"),
                ("audit", "Administrative requests"),
                ("notification", "Notifications"),
            ],
        }
    }
}

const PROJECT_SORTS: &[(&str, &str)] = &[
    ("name", "Project name"),
    ("last-assessment", "Last assessment"),
    ("critical", "Most critical findings"),
    ("high", "Most high findings"),
];

fn assessment_filter(filter: &str) -> bool {
    filter.starts_with("assessment-")
        || matches!(filter, "freshness-outdated" | "has-critical" | "has-high")
}

fn project_matches(row: &Row, filter: &str) -> bool {
    let assessment = &row.details["assessment"];
    match filter {
        "freshness-outdated" => assessment["freshness"] == "outdated",
        "has-critical" => assessment["critical"]
            .as_u64()
            .is_some_and(|count| count > 0),
        "has-high" => assessment["high"].as_u64().is_some_and(|count| count > 0),
        _ => assessment["status"].as_str() == filter.strip_prefix("assessment-"),
    }
}

fn sort_projects(rows: &mut [Row], sort: &str) {
    match sort {
        "name" => rows.sort_by_cached_key(|row| row.title.to_lowercase()),
        "last-assessment" => rows.sort_by_cached_key(|row| {
            std::cmp::Reverse(
                row.details["assessment"]["last_success"]
                    .as_str()
                    .map(str::to_owned),
            )
        }),
        "critical" | "high" => rows
            .sort_by_cached_key(|row| std::cmp::Reverse(row.details["assessment"][sort].as_u64())),
        _ => {}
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
    sort: Option<String>,
    #[serde(default)]
    grouped: bool,
    purl: Option<String>,
    assessment: Option<bool>,
    scope: Option<String>,
    severity: Option<String>,
    priority: Option<String>,
    deployment: Option<String>,
    fix: Option<String>,
    provider: Option<String>,
    advisory: Option<String>,
    software: Option<String>,
    detected_since: Option<String>,
    exception: Option<String>,
    exploitation: Option<String>,
    group_by: Option<String>,
    from: Option<String>,
    to: Option<String>,
    actor: Option<String>,
    outcome: Option<String>,
    delivery_state: Option<String>,
    destination: Option<String>,
    item: Option<String>,
    #[serde(skip)]
    remediation_review: bool,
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
                self.details["owner"].as_str().unwrap_or_default(),
                self.details["source_category"].as_str().unwrap_or_default(),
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

fn project_rows(projects: &[Project], now: i64, scoped: bool, config: &Config) -> Vec<Row> {
    projects
        .iter()
        .map(|project| {
            let (kind, category) = project_kind(project);
            let schedule = &project.schedule;
            let monitored = schedule.enabled == Some(true);
            let (inventory_status, inventory_issue) =
                readiness::inventory(project.observation, project.refreshed_at, now);
            let (schedule_status, schedule_issue) = if scoped {
                (None, None)
            } else {
                let (status, issue) =
                    schedule.readiness(now, config, &project.source, project.observation);
                (Some(status), issue)
            };
            let issues: Vec<_> = [
                inventory_issue.filter(|issue| !scoped || issue.code == "missing"),
                schedule_issue,
            ]
            .into_iter()
            .flatten()
            .collect();
            let attention = issues.first();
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
                    "enabled": monitored,
                    "last_success": schedule.last_succeeded_at.and_then(date),
                    "last_failure": schedule.last_failed_at.and_then(date),
                    "next_due": schedule.next_due_at.and_then(date),
                    "consecutive_failures": schedule.consecutive_failures,
                    "configured_tasks": schedule.task_names().collect::<Vec<_>>(),
                    "schedule_status": schedule_status,
                    "inventory_status": inventory_status,
                    "inventory_updated": project.refreshed_at.and_then(date),
                }))
            };
            let mut filters = vec![category];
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
            if attention.is_some() {
                filters.push("attention");
            }
            let status = match (
                attention,
                scoped,
                schedule.enabled,
                schedule.last_succeeded_at,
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
            details["attention"] = json!(attention.map(|issue| issue.reason));
            if let Some(issue) = attention {
                details["attention_action"] = json!(issue.action);
                details["issues"] = json!(issues);
            }
            Row {
                id: format!("project-{}", project.id),
                title: name.clone(),
                description: attention
                    .map(|issue| issue.reason)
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

type TechnologyKey = (&'static str, String);

#[derive(Default)]
struct Technologies {
    identified: BTreeSet<TechnologyKey>,
    limited: bool,
}

impl Technologies {
    fn insert(&mut self, key: TechnologyKey) {
        if self.identified.len() == TECHNOLOGY_LIMIT && !self.identified.contains(&key) {
            self.limited = true;
            return;
        }
        self.identified.insert(key);
    }

    fn count(&self, category: &str) -> usize {
        self.identified
            .iter()
            .filter(|(filter, _)| *filter == category)
            .count()
    }

    fn counts(&self) -> Value {
        json!({
            "languages":self.count("language"), "frameworks":self.count("framework"),
            "technologies":self.count("technology"), "packages":self.count("package"),
        })
    }
}

fn visit_technologies(
    inventory: &Inventory,
    mut add: impl FnMut(&'static str, &'static str, &str, String, Option<&str>),
) {
    let mut languages = BTreeSet::new();
    for component in inventory.components_including_subject() {
        visit_technology_component(component, |filter, kind, name, identity, version| {
            if filter != "language" || languages.insert(identity.clone()) {
                add(filter, kind, name, identity, version);
            }
        });
    }
}

fn visit_technology_component(
    component: &crate::inventory::Component,
    mut add: impl FnMut(&'static str, &'static str, &str, String, Option<&str>),
) {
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
    if let Some(language) = inferred_language {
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
                    technologies.insert(identity.clone());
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
                technologies.insert(identity);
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
    store.portfolio_evaluations(ids, None, false, false, |evaluation| {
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
    changes: Option<&mut Changes>,
) -> anyhow::Result<Dataset> {
    if scoped {
        let mut records = store
            .portfolio_occurrences(ids, RECORD_LIMIT, false)
            .await?;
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
    if let Some(changes) = changes {
        changes.limited |= limited;
        for record in &records {
            changes.record_verification(record);
        }
    }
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

#[derive(Serialize)]
struct ChangeDay {
    date: String,
    new: usize,
    changed: usize,
    reopened: Option<usize>,
    verified_resolved: Option<usize>,
}

#[derive(Serialize)]
struct Changes {
    days: Vec<ChangeDay>,
    limited: bool,
    #[serde(skip)]
    since: i64,
    #[serde(skip)]
    now: i64,
}

impl Changes {
    fn new(now: i64, scoped: bool) -> Self {
        let since = now.div_euclid(DAY) * DAY - (CHANGE_DAYS as i64 - 1) * DAY;
        let days = (0..CHANGE_DAYS)
            .map(|offset| ChangeDay {
                date: chrono::DateTime::from_timestamp(since + offset as i64 * DAY, 0)
                    .expect("a UTC day near the current time")
                    .date_naive()
                    .to_string(),
                new: 0,
                changed: 0,
                reopened: (!scoped).then_some(0),
                verified_resolved: (!scoped).then_some(0),
            })
            .collect();
        Self {
            days,
            limited: false,
            since,
            now,
        }
    }

    fn day(&mut self, recorded: i64) -> Option<&mut ChangeDay> {
        (self.since..=self.now)
            .contains(&recorded)
            .then(|| &mut self.days[((recorded - self.since) / DAY) as usize])
    }

    fn record_verification(&mut self, record: &Remediation) {
        if let Some(verified) = self
            .day(record.date)
            .and_then(|day| day.verified_resolved.as_mut())
        {
            *verified += 1;
        }
        if let Some(reopened) = record
            .reopened_at
            .and_then(|time| self.day(time))
            .and_then(|day| day.reopened.as_mut())
        {
            *reopened += 1;
        }
    }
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
        "/targets/{target}" => "Project deletion request",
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
    Extension(RequestConfig { config, .. }): Extension<RequestConfig>,
    Path(view): Path<View>,
    Query(mut query): Query<Filters>,
) -> ApiResult {
    let page = query.page.unwrap_or(1);
    let sort = query.sort.as_deref().unwrap_or_default();
    if query.q.len() > 200
        || page == 0
        || (view == View::Projects
            && !sort.is_empty()
            && !PROJECT_SORTS.iter().any(|(value, _)| *value == sort))
        || (view == View::Technologies
            && query.grouped
            && !sort.is_empty()
            && !technology_detail::SORTS
                .iter()
                .any(|(value, _)| *value == sort))
        || (view == View::Evidence
            && query.grouped
            && ((!sort.is_empty()
                && !evidence_list::SORTS.iter().any(|(value, _)| *value == sort))
                || query
                    .provider
                    .as_ref()
                    .is_some_and(|provider| provider.len() > 64)))
        || query.target.is_some_and(|target| target <= 0)
        || (!query.filter.is_empty()
            && query.filter != "all"
            && !(view == View::Remediation
                && query.grouped
                && matches!(query.filter.as_str(), "review" | "plans"))
            && !(view == View::Evidence && query.grouped && query.filter == "behavior")
            && !view
                .filters()
                .iter()
                .any(|(value, _)| *value == query.filter))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let exact_package = if view == View::Vulnerabilities {
        query
            .purl
            .as_ref()
            .map(|purl| {
                if purl.len() > 2048 {
                    return Err(StatusCode::BAD_REQUEST);
                }
                purl.parse::<PackageUrl>()
                    .map(crate::inventory::canonical_registry_purl)
                    .map(|purl| purl.to_string())
                    .map_err(|_| StatusCode::BAD_REQUEST)
            })
            .transpose()?
    } else {
        None
    };
    let scope = session.target_scope();
    let filter_target = query.target.map(|target| [target]);
    if let Some([target]) = filter_target
        && scope.is_some_and(|scope| !scope.contains(&target))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = app.db.advisory();
    let authorized = filter_target.as_ref().map(|ids| ids.as_slice()).or(scope);
    if view == View::Remediation
        && let Some(item) = query.item.as_deref()
    {
        return legacy_remediation(store, authorized, scope.is_some(), item).await;
    }
    if view == View::Activity {
        return activity::view(store, scope, &query, page).await;
    }
    if view == View::Evidence && query.grouped {
        if query.filter == "behavior" && scope.is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
        return evidence_list::view(store, authorized, &query, page).await;
    }
    let now = crate::runtime::unix_seconds().map_err(stored)?;
    query.remediation_review = view == View::Remediation
        && query.grouped
        && (matches!(query.filter.as_str(), "" | "all" | "review" | "plans")
            || scope.is_some() && query.filter == "reopened");
    let mut projects = store.portfolio_projects(authorized).await.map_err(stored)?;
    let large = projects.len() > TARGET_LIMIT;
    if large
        && view == View::Vulnerabilities
        && query.scope.is_none()
        && (matches!(
            query.filter.as_str(),
            "current"
                | "history"
                | "occurrence"
                | "provider-match"
                | "deployment-confirmed"
                | "deployment-potential"
                | "priority-p0"
                | "priority-p1"
        ) || query.filter.starts_with("current-")
            || query.filter.starts_with("historical-"))
    {
        query.scope = Some("current".into());
    }
    let complete_projects = view == View::Overview
        || view == View::Vulnerabilities && query.scope.is_some()
        || query.remediation_review
        || view == View::Projects
            && !assessment_filter(&query.filter)
            && !matches!(sort, "last-assessment" | "critical" | "high");
    let project_limit = large && !complete_projects;
    if project_limit {
        projects.truncate(TARGET_LIMIT);
    } else if large {
        let batch_size = portfolio_batch_size(projects.len());
        while let Some(last) = projects.last() {
            let mut page = store
                .portfolio_project_page(authorized, Some(last.id), batch_size)
                .await
                .map_err(stored)?;
            let complete = page.len() < batch_size;
            projects.append(&mut page);
            if complete {
                break;
            }
        }
    }
    let ids: Vec<_> = projects.iter().map(|project| project.id).collect();
    let scoped = scope.is_some();
    if query.remediation_review {
        return vulnerabilities::view_list(store, &ids, &projects, query, now, false, None).await;
    }
    if view == View::Vulnerabilities && query.scope.is_some() {
        return vulnerabilities::view_list(
            store,
            &ids,
            &projects,
            query,
            now,
            project_limit,
            exact_package,
        )
        .await;
    }
    if view == View::Technologies && query.grouped {
        return technology_detail::view_list(store, &ids, &projects, query, now, project_limit)
            .await;
    }
    if view == View::Overview {
        let ancillary_ids = &ids[..ids.len().min(TARGET_LIMIT)];
        let technologies = overview_technologies(store, ancillary_ids, &app.technology_projections)
            .await
            .map_err(stored)?;
        let mut changes = Changes::new(now, scoped);
        let findings = findings::overview(store, &ids, &projects, now, &mut changes)
            .await
            .map_err(stored)?;
        let assessed_projects = findings.assessments;
        let project_rows = project_rows(&projects, now, scoped, &config);
        changes.limited = findings.partial_reasons.contains("tracked_finding_limit");
        let mut change_history_limit = false;
        for batch in ids.chunks(portfolio_batch_size(ids.len())) {
            let state_changes = store
                .portfolio_occurrence_changes(batch, changes.since)
                .await
                .map_err(stored)?;
            change_history_limit |= state_changes.len() > RECORD_LIMIT;
            for time in state_changes.into_iter().take(RECORD_LIMIT) {
                if let Some(day) = changes.day(time) {
                    day.changed += 1;
                }
            }
        }
        changes.limited |= change_history_limit;
        let fixes = remediations(store, ancillary_ids, &projects, scoped, Some(&mut changes))
            .await
            .map_err(stored)?;
        let mut verified = count(&fixes.rows, "verified") as i64;
        if large {
            verified = 0;
            for batch in ids.chunks(portfolio_batch_size(ids.len())) {
                verified += store
                    .portfolio_verified_fix_count(batch)
                    .await
                    .map_err(stored)?;
            }
            changes.limited = true;
        }
        let limited =
            large || technologies.limited || !findings.partial_reasons.is_empty() || fixes.limited;
        let mut partial_reasons = findings.partial_reasons;
        for (limited, reason) in [
            (large || technologies.limited, "technology_evidence"),
            (large, "activity_project_scope"),
            (fixes.limited, "remediation_limit"),
            (change_history_limit, "change_history_limit"),
        ] {
            if limited {
                partial_reasons.insert(reason);
            }
        }
        let activity = activity(
            store,
            ancillary_ids,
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
        counts.as_object_mut().unwrap().extend(findings.summary);
        let attention_projects: Vec<_> = project_rows.iter()
            .filter(|row| row.filters.contains(&"attention"))
            .take(5)
            .map(|row| json!({
                "target_id":row.target_id, "title":row.title,
                "reason":row.details["attention"], "action":row.details["attention_action"],
                "issues":row.details["issues"], "last_failure":row.details["last_failure"],
                "configured_tasks":row.details["configured_tasks"],
                "consecutive_failures":row.details["consecutive_failures"],
                "last_success":row.details["last_success"],
                "last_assessment":row.target_id.and_then(|target| assessed_projects.get(&target)).copied().and_then(date),
            }))
            .collect();
        return Ok(Json(json!({
            "counts": counts,
            "attention_projects": attention_projects,
            "assessment": {
                "projects_with_inventory": projects.iter().filter(|project| project.observation.is_some()).count(),
                "assessed_projects": (!project_limit).then_some(assessed_projects.len()),
                "latest_assessment_at": assessed_projects.values().max().copied().and_then(date),
                "limited": project_limit,
            },
            "risk": findings.risk,
            "changes": changes,
            "recent_activity": activity.rows.into_iter().take(RECENT_ACTIVITY_LIMIT).collect::<Vec<_>>(),
            "limited": limited,
            "partial_reasons": partial_reasons,
            "unassessed_projects": (!project_limit).then_some(projects.len() - assessed_projects.len()),
            "new_window_days": 7,
        })));
    }
    let mut unassessed_projects = None;
    let mut dataset = match view {
        View::Projects => {
            let mut rows = project_rows(&projects, now, scoped, &config);
            for (row, project) in rows.iter_mut().zip(&projects) {
                row.details["source_category"] =
                    json!(if project.source.starts_with("container:") {
                        "Container image"
                    } else if project.source.starts_with("technology:") {
                        "Declared technology"
                    } else {
                        row.kind
                    });
                if query.target.is_some() {
                    row.details["component_count"] = json!(project.component_count);
                }
                if !scoped {
                    match project.schedule.enabled {
                        Some(false) => row.filters.push("paused"),
                        None => row.filters.push("unscheduled"),
                        Some(true) => {}
                    }
                    row.details["monitoring_configuration"] =
                        json!(match project.schedule.enabled {
                            Some(true) => "scheduled",
                            Some(false) => "paused",
                            None => "unconfigured",
                        });
                }
            }
            Dataset {
                rows,
                limited: false,
            }
        }
        View::Technologies => technology_detail::legacy_dataset(store, &ids, &projects)
            .await
            .map_err(stored)?,
        View::Vulnerabilities => {
            let mut findings = findings::read(store, &ids, &projects, now, Some(&query.filter))
                .await
                .map_err(stored)?;
            findings.limited |= project_limit;
            unassessed_projects = findings.unassessed_projects(&projects);
            findings.dataset(&query.filter)
        }
        View::Evidence => evidence(store, &ids, &projects, ObservationSelection::Portfolio)
            .await
            .map_err(stored)?,
        View::Remediation => remediations(store, &ids, &projects, scoped, None)
            .await
            .map_err(stored)?,
        View::Overview | View::Activity => unreachable!(),
    };
    let needle = query.q.trim().to_lowercase();
    let filter_assessment = view == View::Projects && assessment_filter(&query.filter);
    let sort_assessment = view == View::Projects && matches!(sort, "critical" | "high");
    dataset.rows.retain(|row| {
        row.matches(&needle)
            && exact_package.as_ref().is_none_or(|exact| {
                row.details["purl"]
                    .as_str()
                    .and_then(|purl| purl.parse::<PackageUrl>().ok())
                    .is_some_and(|purl| {
                        crate::inventory::canonical_registry_purl(purl).to_string() == *exact
                    })
            })
            && (query.filter.is_empty()
                || query.filter == "all"
                || filter_assessment
                || row.filters.contains(&query.filter.as_str()))
    });
    if filter_assessment || sort_assessment {
        dataset.limited |=
            findings::project_assessments(store, &mut dataset.rows, &projects, now, scoped)
                .await
                .map_err(stored)?;
        if filter_assessment {
            dataset
                .rows
                .retain(|row| project_matches(row, &query.filter));
        }
    }
    if view == View::Projects {
        if sort == "last-assessment" && !filter_assessment {
            let candidates: Vec<_> = dataset
                .rows
                .iter()
                .filter_map(|row| row.target_id)
                .collect();
            let dates: BTreeMap<_, _> = store
                .portfolio_last_assessments(&candidates)
                .await
                .map_err(stored)?
                .into_iter()
                .collect();
            dataset.rows.sort_by_key(|row| {
                std::cmp::Reverse(row.target_id.and_then(|id| dates.get(&id)).copied())
            });
        } else {
            sort_projects(&mut dataset.rows, sort);
        }
    }
    let total = dataset.rows.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = page.min(pages);
    let mut rows: Vec<_> = dataset
        .rows
        .into_iter()
        .skip((page - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .collect();
    if view == View::Projects
        && !filter_assessment
        && !sort_assessment
        && query.assessment != Some(false)
    {
        dataset.limited |= findings::project_assessments(store, &mut rows, &projects, now, scoped)
            .await
            .map_err(stored)?;
    }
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
                        | "paused"
                        | "unscheduled"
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
        "sorts": (view == View::Projects).then(|| PROJECT_SORTS.iter().map(|(value, label)| json!({"value":value, "label":label})).collect::<Vec<_>>()),
        "unassessed_projects":unassessed_projects
    })))
}

fn count(rows: &[Row], filter: &str) -> usize {
    rows.iter()
        .filter(|row| row.filters.contains(&filter))
        .count()
}

async fn legacy_remediation(
    store: AdvisoryStore<'_>,
    authorized: Option<&[i64]>,
    scoped: bool,
    item: &str,
) -> ApiResult {
    let id = |value: &str| {
        value
            .parse::<i64>()
            .ok()
            .filter(|id| *id > 0 && id.to_string() == value)
            .ok_or(StatusCode::BAD_REQUEST)
    };
    if let Some(value) = item.strip_prefix("remediation-") {
        if scoped {
            return Err(StatusCode::FORBIDDEN);
        }
        let verification = id(value)?;
        let (target, occurrence) = store
            .portfolio_verification_coordinates(verification)
            .await
            .map_err(stored)?
            .filter(|(target, _)| authorized.is_none_or(|ids| ids.contains(target)))
            .ok_or(StatusCode::NOT_FOUND)?;
        return Ok(Json(
            json!({"target":target, "occurrence":occurrence, "verification":verification}),
        ));
    }
    let occurrence = item
        .strip_prefix("verified-occurrence-")
        .ok_or(StatusCode::BAD_REQUEST)
        .and_then(id)?;
    let (target, _) = store
        .portfolio_finding_source(occurrence, true)
        .await
        .map_err(stored)?
        .filter(|(target, _)| authorized.is_none_or(|ids| ids.contains(target)))
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(
        json!({"target":target, "finding":format!("occurrence-{occurrence}")}),
    ))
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
        assert!(aggregate.identified.eq(&warm.identified));
        assert_eq!(aggregate.limited, warm.limited);
        let grouped = technology_detail::read(store, &ids, None, false).await?;
        assert_eq!(aggregate.counts(), grouped.counts.counts());
        let package = &grouped.groups["package:pkg:nuget/fixture.lib"];
        assert_eq!(package.projects.keys().copied().collect::<Vec<_>>(), ids);
        assert_eq!(
            package.versions.iter().collect::<Vec<_>>(),
            &["1.0.0", "2.0.0"]
        );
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
            component_count: None,
            schedule: crate::store::schedule::ScheduleFacts {
                enabled: Some(true),
                next_due_at: Some(13),
                interval_seconds: Some(300),
                last_succeeded_at: Some(12),
                last_failed_at: Some(14),
                consecutive_failures: Some(2),
                ..Default::default()
            },
        };

        let projects = [project];
        let owner = &project_rows(&projects, 50, false, &Config::default())[0];
        assert_eq!(owner.details["owner"], "private-owner");
        assert!(owner.filters.contains(&"active"));
        assert!(owner.filters.contains(&"attention"));
        assert_eq!(owner.details["issues"][0]["code"], "last_run_failed");
        assert_eq!(owner.details["last_failure"], date(14).unwrap());
        assert_eq!(owner.details["consecutive_failures"], 2);

        let auditor = &project_rows(&projects, 50, true, &Config::default())[0];
        assert_eq!(auditor.title, "catalog");
        assert_eq!(auditor.status, "Inventory available");
        assert_eq!(auditor.details, json!({"observation":4,"attention":null}));
        assert_eq!(auditor.filters, vec!["repositories"]);
    }
}
