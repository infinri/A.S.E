use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use axum::{
    Extension, Json,
    extract::{Query, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    api::{ApiResult, Shared, access::Session, stored},
    grype_triage::{Severity, project_name},
    inventory::{Component, Inventory},
    parse_inventory,
    store::{
        advisory::AdvisoryStore,
        portfolio::{Observation, ObservationSelection, Project, TARGET_LIMIT},
    },
};

use super::{
    Budget, Dataset, Filters, INVENTORY_BYTE_LIMIT, PAGE_SIZE, Row, TECHNOLOGY_LIMIT, Technologies,
    View, findings, visit_technology_component,
};

pub(super) const SORTS: &[(&str, &str)] = &[
    ("name", "Name A–Z"),
    ("name-desc", "Name Z–A"),
    ("projects", "Most projects"),
    ("versions", "Most recorded versions"),
];

const PREVIEW: usize = 5;
const RAW_LIMIT: usize = 96 * 1024;

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Section {
    #[default]
    Overview,
    Locations,
    Security,
    Lifecycle,
    Dependencies,
    Evidence,
    Raw,
}

#[derive(Deserialize)]
pub(in crate::api) struct DetailQuery {
    id: String,
    target: Option<i64>,
    #[serde(default)]
    legacy: bool,
    observation: Option<i64>,
    component_index: Option<usize>,
    #[serde(default)]
    section: Section,
    page: Option<usize>,
}

#[derive(Default, Serialize)]
struct FindingSummary {
    current: Option<usize>,
    highest_severity: Option<Severity>,
    status: &'static str,
}

pub(super) struct Group {
    category: &'static str,
    name: String,
    kind: &'static str,
    identity: String,
    ecosystem: Option<String>,
    pub(super) versions: BTreeSet<String>,
    pub(super) projects: BTreeMap<i64, i64>,
    selectors: BTreeMap<i64, BTreeSet<String>>,
    evidence: BTreeSet<&'static str>,
    unversioned_occurrences: usize,
    occurrence_count: usize,
    findings: FindingSummary,
}

impl Group {
    fn matches(&self, needle: &str, projects: &BTreeMap<i64, String>) -> bool {
        needle.is_empty()
            || [&self.name, &self.identity]
                .iter()
                .any(|value| value.to_lowercase().contains(needle))
            || self
                .versions
                .iter()
                .any(|version| version.to_lowercase().contains(needle))
            || self
                .selectors
                .values()
                .flatten()
                .any(|selector| selector.to_lowercase().contains(needle))
            || self.projects.keys().any(|id| {
                projects
                    .get(id)
                    .is_some_and(|name| name.to_lowercase().contains(needle))
            })
    }

    fn row(&self, id: String, projects: &BTreeMap<i64, String>) -> Row {
        let target_id = (self.projects.len() == 1)
            .then(|| self.projects.first_key_value().map(|(&id, _)| id))
            .flatten();
        let associated: Vec<_> = self
            .projects
            .keys()
            .take(PREVIEW)
            .map(|id| json!({"id":id,"name":projects.get(id)}))
            .collect();
        Row {
            id,
            title: self.name.clone(),
            description: format!("{} project(s)", self.projects.len()),
            kind: self.kind,
            status: if self.evidence.len() == 1 {
                self.evidence
                    .first()
                    .copied()
                    .unwrap_or("Recorded component")
            } else {
                "Mixed evidence"
            },
            target_id,
            target_name: target_id.and_then(|id| projects.get(&id)).cloned(),
            date: None,
            details: json!({
                "category":self.category,"identity":self.identity,"ecosystem":self.ecosystem,
                "versions":self.versions.iter().take(PREVIEW).collect::<Vec<_>>(),
                "version_count":self.versions.len(),"unversioned_occurrences":self.unversioned_occurrences,
                "projects":associated,"project_count":self.projects.len(),"occurrence_count":self.occurrence_count,
                "evidence":self.evidence,"findings":self.findings,"lifecycle":null
            }),
            filters: Vec::new(),
        }
    }

    fn matches_finding(&self, finding: &findings::TechnologyFinding) -> bool {
        finding.row.target_id.is_some_and(|target| {
            self.selectors
                .get(&target)
                .is_some_and(|purls| purls.contains(&finding.purl))
                && (!finding.current || self.projects.get(&target) == Some(&finding.observation))
        })
    }
}

fn package_family(identity: &str) -> String {
    identity.parse::<packageurl::PackageUrl>().map_or_else(
        |_| identity.to_owned(),
        |mut purl| purl.without_version().to_string(),
    )
}

fn cpe_family(cpe: &str) -> String {
    let version_field = if cpe.starts_with("cpe:2.3:") {
        5
    } else if cpe.starts_with("cpe:/") {
        4
    } else {
        return cpe.to_owned();
    };
    let mut field = 0;
    let mut start = None;
    let mut end = cpe.len();
    let mut escaped = false;
    for (index, ch) in cpe.char_indices() {
        if ch == ':' && !escaped {
            field += 1;
            if field == version_field {
                start = Some(index + 1);
            } else if field == version_field + 1 {
                end = index;
                break;
            }
        }
        escaped = ch == '\\' && !escaped;
    }
    start.map_or_else(
        || cpe.to_owned(),
        |start| format!("{}*{}", &cpe[..start], &cpe[end..]),
    )
}

fn family(category: &str, identity: &str, component: &Component) -> String {
    match category {
        "package" => package_family(identity),
        "technology" => component.cpe.as_deref().map_or_else(
            || json!([component.component_type, component.group, component.name]).to_string(),
            cpe_family,
        ),
        _ => identity.to_lowercase(),
    }
}

fn evidence(category: &str, component: &Component, observation: &Observation) -> &'static str {
    if category == "language"
        || (category == "framework" && component.component_type != "framework")
    {
        "Inferred"
    } else if observation.context == "deployed" {
        "Deployment inventory"
    } else if component.lockfile.is_some() || observation.context == "declared" {
        "Declared software"
    } else if observation.origin == "syft" {
        "Discovered component"
    } else {
        "Recorded component"
    }
}

fn exact_selector(component: &Component) -> Option<String> {
    let purl = component
        .purl
        .as_deref()?
        .parse::<packageurl::PackageUrl>()
        .ok()?;
    purl.version()?;
    Some(crate::inventory::canonical_registry_purl(purl).to_string())
}

#[derive(Default)]
pub(super) struct Catalog {
    pub(super) counts: Technologies,
    pub(super) groups: BTreeMap<String, Group>,
    limited: bool,
    total: usize,
    rows: Vec<Value>,
    legacy_matches: BTreeSet<String>,
}

pub(super) async fn read(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    detail: Option<&DetailQuery>,
    legacy: bool,
) -> anyhow::Result<Catalog> {
    let mut catalog = Catalog::default();
    let mut budget = Budget::new(INVENTORY_BYTE_LIMIT);
    store
        .portfolio_observations(
            ids,
            ObservationSelection::Portfolio,
            true,
            |mut observation| {
                let Some(raw) = observation.raw.take() else {
                    return true;
                };
                if !budget.take(raw.len()) {
                    return false;
                }
                let Ok(inventory) = parse_inventory(&raw) else {
                    catalog.limited = true;
                    return true;
                };
                let project = observation.target;
                for (index, component) in inventory.components_including_subject().enumerate() {
                    let mut selector = None;
                    visit_technology_component(
                        component,
                        |category, kind, name, identity, version| {
                            if let Some(detail) = detail
                                && detail.legacy
                            {
                                if catalog.legacy_matches.len() < 2
                                    && detail.id.split_once(':')
                                        == Some((category, identity.as_str()))
                                {
                                    catalog.legacy_matches.insert(format!(
                                        "{category}:{}",
                                        family(category, &identity, component)
                                    ));
                                }
                                return;
                            }
                            let family = if legacy {
                                identity.clone()
                            } else {
                                family(category, &identity, component)
                            };
                            let id = format!("{category}:{family}");
                            if let Some(detail) = detail {
                                if detail.id != id {
                                    return;
                                }
                            } else if !legacy {
                                catalog.counts.insert((category, identity));
                            }
                            if catalog.groups.len() == TECHNOLOGY_LIMIT
                                && !catalog.groups.contains_key(&id)
                            {
                                catalog.limited = true;
                                return;
                            }
                            let group = catalog.groups.entry(id).or_insert_with(|| Group {
                                category,
                                name: name.to_owned(),
                                kind,
                                ecosystem: (category == "package")
                                    .then(|| {
                                        family
                                            .strip_prefix("pkg:")?
                                            .split_once('/')
                                            .map(|(kind, _)| kind.to_owned())
                                    })
                                    .flatten(),
                                identity: family,
                                versions: BTreeSet::new(),
                                projects: BTreeMap::new(),
                                selectors: BTreeMap::new(),
                                evidence: BTreeSet::new(),
                                unversioned_occurrences: 0,
                                occurrence_count: 0,
                                findings: FindingSummary {
                                    status: "no-package-identity",
                                    ..FindingSummary::default()
                                },
                            });
                            group.projects.insert(project, observation.id);
                            let classification = evidence(category, component, &observation);
                            group.evidence.insert(classification);
                            group.occurrence_count += 1;
                            let version = if !legacy && category == "framework" {
                                component.version.as_deref()
                            } else {
                                version
                            };
                            if let Some(version) = version {
                                group.versions.insert(version.to_owned());
                            } else {
                                group.unversioned_occurrences += 1;
                            }
                            if !legacy && category != "language" && component.purl.is_some() {
                                let selector =
                                    selector.get_or_insert_with(|| exact_selector(component));
                                if let Some(selector) = selector {
                                    group
                                        .selectors
                                        .entry(project)
                                        .or_default()
                                        .insert(selector.clone());
                                }
                            }
                            if let Some(detail) = detail
                                && matches!(
                                    detail.section,
                                    Section::Locations
                                        | Section::Lifecycle
                                        | Section::Dependencies
                                        | Section::Evidence
                                )
                            {
                                let offset =
                                    (detail.page.unwrap_or(1) - 1).saturating_mul(PAGE_SIZE);
                                if catalog.total >= offset && catalog.rows.len() < PAGE_SIZE {
                                    catalog.rows.push(component_row(
                                        &inventory,
                                        &observation,
                                        component,
                                        index,
                                        classification,
                                        detail.section,
                                    ));
                                }
                                catalog.total += 1;
                            }
                        },
                    );
                }
                true
            },
        )
        .await?;
    catalog.limited |= budget.limited;
    Ok(catalog)
}

fn component_row(
    inventory: &Inventory,
    observation: &Observation,
    component: &Component,
    index: usize,
    evidence: &str,
    section: Section,
) -> Value {
    let mut row = json!({
        "target_id":observation.target,"observation":observation.id,"snapshot":observation.snapshot,
        "component_index":index + 1,"inventory_page":index / PAGE_SIZE + 1,"name":component.name,"version":component.version,"purl":component.purl,
        "ref":component.bom_ref,"parent_ref":component.parent_ref,"context":observation.context,
        "origin":observation.origin,"evidence":evidence,"component_type":component.component_type,
        "coverage":component.coverage_warning
    });
    match section {
        Section::Locations => {
            row["locations"] = json!(
                component
                    .dependency_locations()
                    .take(PREVIEW)
                    .collect::<Vec<_>>()
            );
            row["installed_path"] = json!(
                component
                    .lockfile
                    .as_ref()
                    .and_then(|lock| lock.installed_path.as_deref())
            );
        }
        Section::Lifecycle => {
            row["licenses"] = json!(component.licenses.iter().take(PREVIEW).collect::<Vec<_>>());
            row["license_count"] = json!(component.licenses.len());
        }
        Section::Dependencies => {
            let reference = component.bom_ref.as_deref();
            let edges = inventory.dependencies.as_deref();
            let mut dependencies = BTreeSet::new();
            let mut dependents = BTreeSet::new();
            let mut outgoing_recorded = false;
            if let (Some(reference), Some(edges)) = (reference, edges) {
                for edge in edges {
                    if edge.source_ref == reference {
                        outgoing_recorded = true;
                        dependencies.extend(edge.depends_on.iter().map(String::as_str));
                    }
                    if edge.depends_on.iter().any(|target| target == reference) {
                        dependents.insert(edge.source_ref.as_str());
                    }
                }
            }
            for (key, count, recorded, refs) in [
                (
                    "dependencies",
                    "dependency_count",
                    outgoing_recorded,
                    dependencies,
                ),
                (
                    "dependents",
                    "dependent_count",
                    outgoing_recorded || !dependents.is_empty(),
                    dependents,
                ),
            ] {
                row[count] = json!(recorded.then_some(refs.len()));
                row[key] = json!(refs.into_iter().take(PREVIEW).map(|reference| {
                    let target = inventory.components_including_subject()
                        .find(|item| item.bom_ref.as_deref() == Some(reference));
                    json!({"ref":reference,"name":target.map(|item| &item.name),"purl":target.and_then(|item| item.purl.as_deref())})
                }).collect::<Vec<_>>());
            }
        }
        Section::Evidence => {
            row["format"] = json!(inventory.format);
            row["cpe"] = json!(component.cpe);
            row["reported_purl"] = json!(component.reported_purl);
            row["identification"] = json!(component.identification_evidence.iter()
                .take(PREVIEW).map(|record| json!({"field":record.field,"concluded_value":record.concluded_value,"confidence":record.confidence,
                    "methods":record.methods.iter().take(PREVIEW).map(|method| json!({"technique":method.technique,"confidence":method.confidence})).collect::<Vec<_>>()}))
                .collect::<Vec<_>>());
            row["hash_count"] = json!(component.hashes.len());
        }
        _ => {}
    }
    row
}

async fn security(
    store: AdvisoryStore<'_>,
    groups: &mut [(&String, &mut Group)],
    projects: &[Project],
    now: i64,
    detail: bool,
) -> anyhow::Result<(Vec<Row>, bool)> {
    let ids: BTreeSet<_> = groups
        .iter()
        .flat_map(|(_, group)| group.selectors.keys().copied())
        .collect();
    if ids.is_empty() {
        return Ok((Vec::new(), false));
    }
    let result = findings::read(
        store,
        &ids.into_iter().collect::<Vec<_>>(),
        projects,
        now,
        Some("current"),
    )
    .await?;
    let limited = result.limited;
    let assessed = result.assessments.keys().copied().collect::<BTreeSet<_>>();
    let records = result.technology_rows();
    for (_, group) in groups.iter_mut() {
        if group.selectors.is_empty() {
            continue;
        }
        let mut current = records
            .iter()
            .filter(|record| record.current && group.matches_finding(record))
            .peekable();
        let highest_severity = current.peek().map(|record| record.severity);
        let count = current.count();
        let covered = group
            .selectors
            .keys()
            .filter(|id| assessed.contains(id))
            .count();
        group.findings = FindingSummary {
            current: (count > 0).then_some(count),
            highest_severity,
            status: if limited || (covered < group.projects.len() && (count > 0 || covered > 0)) {
                "partial"
            } else if count > 0 {
                "recorded"
            } else if covered > 0 {
                "no-recorded-matches"
            } else {
                "no-assessment"
            },
        };
    }
    let rows = if detail {
        records
            .into_iter()
            .filter(|record| groups[0].1.matches_finding(record))
            .map(|record| record.row)
            .collect()
    } else {
        Vec::new()
    };
    Ok((rows, limited))
}

fn project_names(projects: &[Project]) -> BTreeMap<i64, String> {
    projects
        .iter()
        .map(|project| (project.id, project_name(&project.name)))
        .collect()
}

pub(super) async fn legacy_dataset(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
) -> anyhow::Result<Dataset> {
    let catalog = read(store, ids, None, true).await?;
    let names = project_names(projects);
    let rows = catalog.groups.into_iter().map(|(id, group)| {
        let mut row = group.row(id, &names);
        let version = group.versions.first();
        if let Some(version) = version {
            row.description = format!("{version} · {}", row.description);
        }
        row.status = if group.category == "language" { "Inferred from package ecosystem" } else { "In inventory" };
        row.details = json!({"identity":group.identity,"version":version,"projects":group.projects.keys().collect::<Vec<_>>(),"category":group.category});
        row.filters.push(group.category);
        row
    }).collect();
    Ok(Dataset {
        rows,
        limited: catalog.limited,
    })
}

pub(super) async fn view_list(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    query: Filters,
    now: i64,
    project_limit: bool,
) -> ApiResult {
    let mut catalog = read(store, ids, None, false).await.map_err(stored)?;
    let counts = catalog.counts.counts();
    let names = project_names(projects);
    let needle = query.q.trim().to_lowercase();
    let mut results: Vec<_> = catalog
        .groups
        .iter_mut()
        .filter(|(_, group)| {
            (matches!(query.filter.as_str(), "" | "all") || group.category == query.filter)
                && group.matches(&needle, &names)
        })
        .collect();
    match query.sort.as_deref() {
        Some("name-desc") => {
            results.sort_by_cached_key(|(_, group)| Reverse(group.name.to_lowercase()))
        }
        Some("projects") => results.sort_by_cached_key(|(_, group)| {
            (Reverse(group.projects.len()), group.name.to_lowercase())
        }),
        Some("versions") => results.sort_by_cached_key(|(_, group)| {
            (Reverse(group.versions.len()), group.name.to_lowercase())
        }),
        _ => results.sort_by_cached_key(|(_, group)| group.name.to_lowercase()),
    }
    let total = results.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = query.page.unwrap_or(1).min(pages);
    let offset = (page - 1) * PAGE_SIZE;
    let selected = &mut results[offset.min(total)..(offset + PAGE_SIZE).min(total)];
    let (_, findings_limited) = security(store, selected, projects, now, false)
        .await
        .map_err(stored)?;
    let rows: Vec<_> = selected
        .iter()
        .map(|(id, group)| group.row((*id).clone(), &names))
        .collect();
    let filters: Vec<_> = View::Technologies
        .filters()
        .iter()
        .map(|(value, label)| json!({"value":value,"label":label}))
        .collect();
    let sorts: Vec<_> = SORTS
        .iter()
        .map(|(value, label)| json!({"value":value,"label":label}))
        .collect();
    Ok(Json(json!({
        "rows":rows,"total":total,"page":page,"pages":pages,"filters":filters,"sorts":sorts,"counts":counts,
        "counts_limited":project_limit || catalog.counts.limited || catalog.limited,
        "limited":project_limit || catalog.limited || findings_limited
    })))
}

pub(in crate::api) async fn view_technology(
    State(app): State<Shared>,
    Extension(session): Extension<Session>,
    Query(mut query): Query<DetailQuery>,
) -> ApiResult {
    let page = query.page.unwrap_or(1);
    if query.id.is_empty()
        || query.id.len() > 4096
        || page == 0
        || query.target.is_some_and(|target| target <= 0)
        || (query.legacy && query.section != Section::Overview)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let scope = session.target_scope();
    if let Some(target) = query.target
        && scope.is_some_and(|ids| !ids.contains(&target))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = app.db.advisory();
    if query.section == Section::Raw {
        return raw_component(store, query).await;
    }
    let requested = query.target.map(|target| [target]);
    let mut projects = store
        .portfolio_projects(requested.as_ref().map(|ids| ids.as_slice()).or(scope))
        .await
        .map_err(stored)?;
    let project_limit = projects.len() > TARGET_LIMIT;
    projects.truncate(TARGET_LIMIT);
    let ids: Vec<_> = projects.iter().map(|project| project.id).collect();
    let names = project_names(&projects);
    if query.legacy {
        let resolved = read(store, &ids, Some(&query), false)
            .await
            .map_err(stored)?;
        if resolved.legacy_matches.len() > 1 {
            return Err(StatusCode::CONFLICT);
        }
        if project_limit || resolved.limited {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        query.id = resolved
            .legacy_matches
            .into_iter()
            .next()
            .ok_or(StatusCode::NOT_FOUND)?;
        query.legacy = false;
    }
    let mut catalog = read(store, &ids, Some(&query), false)
        .await
        .map_err(stored)?;
    let occurrence_page = catalog.total.div_ceil(PAGE_SIZE).max(1);
    if page > occurrence_page && catalog.total > 0 {
        query.page = Some(occurrence_page);
        catalog = read(store, &ids, Some(&query), false)
            .await
            .map_err(stored)?;
    }
    let (id, group) = catalog
        .groups
        .first_entry()
        .map(|entry| (entry.key().clone(), entry.into_mut()))
        .ok_or(StatusCode::NOT_FOUND)?;
    let mut rows = catalog.rows;
    let mut total = catalog.total;
    let mut limited = project_limit || catalog.limited;
    if query.section == Section::Security {
        let now = crate::runtime::unix_seconds().map_err(stored)?;
        let (records, findings_limited) =
            security(store, &mut [(&id, group)], &projects, now, true)
                .await
                .map_err(stored)?;
        limited |= findings_limited;
        total = records.len();
        let selected = page.min(total.div_ceil(PAGE_SIZE).max(1));
        rows = records
            .into_iter()
            .skip((selected - 1) * PAGE_SIZE)
            .take(PAGE_SIZE)
            .map(|row| json!(row))
            .collect();
    }
    if !matches!(query.section, Section::Overview | Section::Security) {
        for row in &mut rows {
            row["target_name"] = json!(row["target_id"].as_i64().and_then(|id| names.get(&id)));
        }
    }
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    Ok(Json(json!({
        "technology":group.row(id, &names),"rows":rows,"total":total,
        "page":page.min(pages),"pages":pages,"limited":limited
    })))
}

async fn raw_component(store: AdvisoryStore<'_>, query: DetailQuery) -> ApiResult {
    let (Some(target), Some(observation), Some(index)) =
        (query.target, query.observation, query.component_index)
    else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if observation <= 0 || index == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut raw = None;
    store
        .portfolio_observations(
            &[target],
            ObservationSelection::Exact(observation),
            true,
            |record| {
                raw = record.raw;
                false
            },
        )
        .await
        .map_err(stored)?;
    let inventory = parse_inventory(&raw.ok_or(StatusCode::NOT_FOUND)?).map_err(stored)?;
    let component = inventory
        .components_including_subject()
        .nth(index - 1)
        .ok_or(StatusCode::NOT_FOUND)?;
    let mut matching = false;
    visit_technology_component(component, |category, _, _, identity, _| {
        matching |= format!("{category}:{}", family(category, &identity, component)) == query.id;
    });
    if !matching {
        return Err(StatusCode::NOT_FOUND);
    }
    let bytes = serde_json::to_vec(component).map_err(|error| stored(error.into()))?;
    if bytes.len() > RAW_LIMIT {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(Json(json!({"raw":component})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{InventoryContext, InventoryOrigin, Store};

    #[tokio::test]
    async fn legacy_items_resolve_only_within_the_selected_inventory_scope() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let backing = Store::open(&directory.path().join("legacy-technology.db")).await?;
        let mut ids = Vec::new();
        for group in ["first-group", "second-group"] {
            let target = backing.add_target(group, group, None).await?.id;
            let raw = serde_json::to_vec(&json!({
                "bomFormat":"CycloneDX", "specVersion":"1.6", "version":1,
                "components":[
                    {"type":"library", "name":"shared", "version":"1.0", "purl":"pkg:npm/shared@1.0"},
                    {"type":"library", "name":"local", "version":"1.0", "group":group}
                ]
            }))?;
            backing
                .import_inventory(
                    target,
                    &raw,
                    2,
                    InventoryOrigin::Import,
                    InventoryContext::Declared,
                )
                .await?;
            ids.push(target);
        }
        let store = AdvisoryStore::from(&backing);
        let mut query = DetailQuery {
            id: "package:pkg:npm/shared@1.0".into(),
            target: None,
            legacy: true,
            observation: None,
            component_index: None,
            section: Section::Overview,
            page: None,
        };
        assert_eq!(
            read(store, &ids, Some(&query), false).await?.legacy_matches,
            BTreeSet::from(["package:pkg:npm/shared".to_owned()])
        );
        query.id = "technology:library:local:1.0".into();
        assert_eq!(
            read(store, &ids, Some(&query), false)
                .await?
                .legacy_matches
                .len(),
            2
        );
        assert_eq!(
            read(store, &ids[..1], Some(&query), false)
                .await?
                .legacy_matches
                .len(),
            1
        );
        assert!(
            read(store, &[], Some(&query), false)
                .await?
                .legacy_matches
                .is_empty()
        );
        Ok(())
    }
}
