mod spool;

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use axum::{Json, http::StatusCode};
use chrono::NaiveDate;
use packageurl::PackageUrl;
use serde_json::{Value, json};

use crate::{
    grype_triage::Severity,
    store::{
        advisory::AdvisoryStore,
        portfolio::{Project, TARGET_LIMIT},
    },
};

use super::{ApiResult, Filters, PAGE_SIZE, Row, findings, stored};

const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "negligible", "unknown"];

fn valid_choice(value: Option<&str>, values: &[&str]) -> bool {
    value.is_none_or(|value| values.contains(&value))
}

fn detail<'a>(row: &'a Row, name: &str) -> &'a str {
    row.details[name].as_str().unwrap_or_default()
}

fn canonical_package(row: &Row) -> Option<String> {
    row.details["purl"]
        .as_str()?
        .parse::<PackageUrl>()
        .ok()
        .map(|purl| crate::inventory::canonical_registry_purl(purl).to_string())
}

fn software_key(row: &Row) -> String {
    row.details["software_key"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| canonical_package(row))
        .unwrap_or_else(|| row.description.clone())
}

fn package_release(row: &Row) -> String {
    if let Some(purl) = row.details["purl"]
        .as_str()
        .and_then(|value| value.parse::<PackageUrl>().ok())
        .filter(|package| package.version().is_some())
    {
        return crate::inventory::canonical_registry_purl(purl).to_string();
    }
    if let Some(version) = row.details["version"]
        .as_str()
        .filter(|value| !value.is_empty())
    {
        return format!("reported:{}@{version}", software_key(row));
    }
    format!("finding:{}", row.id)
}

fn advisory_key(row: &Row) -> &str {
    row.details["correlated_advisory"]
        .as_str()
        .or_else(|| row.details["advisory"].as_str())
        .unwrap_or(&row.title)
}

fn matches(
    row: &Row,
    query: &Filters,
    needle: &str,
    severity: Option<&str>,
    exact_package: Option<&str>,
    since: Option<NaiveDate>,
) -> bool {
    let matches_provider = |expected: &str| {
        detail(row, "provider").eq_ignore_ascii_case(expected)
            || row.details["providers"]
                .as_array()
                .is_some_and(|providers| {
                    providers
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|provider| provider.eq_ignore_ascii_case(expected))
                })
    };
    (row.matches(needle) || advisory_key(row).to_lowercase().contains(needle))
        && severity.is_none_or(|severity| detail(row, "severity").eq_ignore_ascii_case(severity))
        && query.priority.as_deref().is_none_or(|priority| {
            detail(row, "priority") == priority
                || (priority == "undetermined" && row.details["priority"].is_null())
        })
        && query.deployment.as_deref().is_none_or(|deployment| {
            row.details["deployment"].as_str().unwrap_or("unknown") == deployment
        })
        && query.fix.as_deref().is_none_or(|fix| {
            row.details["fix_availability"]
                .as_str()
                .unwrap_or("unknown")
                == fix
        })
        && query.provider.as_deref().is_none_or(matches_provider)
        && query
            .advisory
            .as_deref()
            .is_none_or(|advisory| advisory_key(row) == advisory)
        && exact_package.is_none_or(|purl| canonical_package(row).as_deref() == Some(purl))
        && query.software.as_deref().is_none_or(|key| {
            if query.remediation_review {
                package_release(row) == key
            } else {
                software_key(row) == key
            }
        })
        && since.is_none_or(|since| {
            ["first_seen", "first_recorded"]
                .into_iter()
                .find_map(|field| row.details[field].as_str())
                .or(row.date.as_deref())
                .and_then(|recorded| {
                    NaiveDate::parse_from_str(recorded.get(..10)?, "%Y-%m-%d").ok()
                })
                .is_some_and(|recorded| recorded >= since)
        })
        && query.exception.as_deref().is_none_or(|exception| {
            (exception == "active") == row.details["active_exception_id"].is_i64()
        })
        && query.exploitation.as_deref().is_none_or(|exploitation| {
            row.details["exploitation"].as_str().unwrap_or("unknown") == exploitation
        })
}

fn sort_rows(rows: &mut [Row], sort: &str) {
    rows.sort_by_cached_key(|row| sort_key(row, sort));
}

fn sort_key(row: &Row, sort: &str) -> impl Ord + use<> {
    let (rank, label) = sort_prefix(row, sort);
    (
        rank,
        label,
        Reverse(row.date.clone()),
        row.id.clone(),
        row.target_id,
    )
}

fn sort_prefix(row: &Row, sort: &str) -> (u8, String) {
    match sort {
        "advisory" => (0, advisory_key(row).to_lowercase()),
        "software" => (0, software_key(row).to_lowercase()),
        "project" => (
            0,
            row.target_name
                .as_deref()
                .unwrap_or_default()
                .to_lowercase(),
        ),
        "recent" => (0, String::new()),
        "severity" => (
            Severity::from_report(detail(row, "severity")) as u8,
            String::new(),
        ),
        _ => {
            let priority = match (detail(row, "priority"), detail(row, "assessment_status")) {
                ("p0", status) if status != "outdated" => 0,
                ("p1", status) if status != "outdated" => 1,
                ("below_threshold", status) if status != "outdated" => 3,
                _ => 2,
            };
            (priority, String::new())
        }
    }
}

fn group_identity(row: &Row, group_by: &str) -> (String, String) {
    match group_by {
        "advisory" => {
            let advisory = advisory_key(row).to_owned();
            let title = if row.title == detail(row, "advisory") {
                advisory.clone()
            } else {
                row.title.clone()
            };
            (advisory, title)
        }
        "software" => {
            let key = software_key(row);
            let title = if key.starts_with("pkg:") {
                key.clone()
            } else {
                row.details["package"].as_str().unwrap_or(&key).to_owned()
            };
            (key, title)
        }
        "package-release" => {
            let key = package_release(row);
            let title = package_release_title(row, &key);
            (key, title)
        }
        "project" => (
            row.target_id.map(|id| id.to_string()).unwrap_or_default(),
            row.target_name
                .clone()
                .unwrap_or_else(|| "Project unavailable".into()),
        ),
        _ => unreachable!(),
    }
}

fn group_row(group_by: &str, index: usize, key: String, title: String, count: usize) -> Row {
    Row {
        id: format!("group-{group_by}-{index}"),
        title,
        description: String::new(),
        kind: "Finding group",
        status: "",
        target_id: None,
        target_name: None,
        date: None,
        details: json!({"group_key": (!key.is_empty()).then_some(key), "group_count":count}),
        filters: vec![],
    }
}

fn group_rows(rows: Vec<Row>, group_by: &str) -> Vec<Row> {
    let mut indexes = BTreeMap::new();
    let mut groups: Vec<(String, String, usize)> = Vec::new();
    for row in rows {
        let (key, title) = group_identity(&row, group_by);
        let index = *indexes.entry(key.clone()).or_insert_with(|| {
            let index = groups.len();
            groups.push((key, title, 0));
            index
        });
        groups[index].2 += 1;
    }
    groups
        .into_iter()
        .enumerate()
        .map(|(index, (key, title, count))| group_row(group_by, index, key, title, count))
        .collect()
}

fn group_package_releases(rows: Vec<Row>, sort: &str) -> Vec<Row> {
    use std::collections::btree_map::Entry;

    let mut groups = BTreeMap::new();
    for row in rows {
        let key = package_release(&row);
        let order = sort_key(&row, sort);
        match groups.entry(key) {
            Entry::Vacant(group) => {
                let title = package_release_title(&row, group.key());
                group.insert((order, title, 1));
            }
            Entry::Occupied(mut group) => {
                if order < group.get().0 {
                    let title = package_release_title(&row, group.key());
                    let (first, saved, _) = group.get_mut();
                    *first = order;
                    *saved = title;
                }
                group.get_mut().2 += 1;
            }
        }
    }
    let mut groups: Vec<_> = groups.into_iter().collect();
    groups.sort_unstable_by(|(left_key, (left, _, _)), (right_key, (right, _, _))| {
        left.cmp(right).then_with(|| left_key.cmp(right_key))
    });
    groups
        .into_iter()
        .enumerate()
        .map(|(index, (key, (_, title, count)))| {
            group_row("package-release", index, key, title, count)
        })
        .collect()
}

fn package_release_title(row: &Row, key: &str) -> String {
    if key.starts_with("pkg:") {
        key.to_owned()
    } else {
        row.details["package"]
            .as_str()
            .unwrap_or(&row.description)
            .to_owned()
    }
}

pub(super) async fn view_list(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    mut query: Filters,
    now: i64,
    project_limit: bool,
    exact_package: Option<String>,
) -> ApiResult {
    if query.remediation_review {
        query.scope = Some(
            if query.filter == "reopened" {
                "reopened"
            } else {
                "current"
            }
            .into(),
        );
        query.group_by = (query.software.is_none() && query.filter != "reopened")
            .then(|| "package-release".into());
        if query.filter != "reopened" && query.sort.is_none() {
            query.sort = Some("severity".into());
        }
    }
    let scope = query.scope.as_deref().unwrap_or("current");
    let grouping = query.group_by.as_deref();
    let sort = query.sort.as_deref().unwrap_or("priority");
    let filter = query.filter.as_str();
    if !valid_choice(
        Some(scope),
        &["current", "history", "resolved", "reopened", "occurrence"],
    ) || (!valid_choice(grouping, &["advisory", "software", "project"])
        && !(query.remediation_review && grouping == Some("package-release")))
        || !valid_choice(
            Some(sort),
            &[
                "", "priority", "severity", "recent", "advisory", "software", "project",
            ],
        )
        || !valid_choice(query.severity.as_deref(), SEVERITIES)
        || !valid_choice(
            query.priority.as_deref(),
            &["p0", "p1", "below_threshold", "undetermined"],
        )
        || !valid_choice(
            query.deployment.as_deref(),
            &["confirmed", "potential", "excluded", "unknown"],
        )
        || !valid_choice(query.fix.as_deref(), &["available", "verified", "unknown"])
        || !valid_choice(query.provider.as_deref(), &["OSV", "grype"])
        || !valid_choice(query.exception.as_deref(), &["active", "none"])
        || !valid_choice(
            query.exploitation.as_deref(),
            &["known", "unknown", "not_listed"],
        )
        || query
            .advisory
            .as_ref()
            .is_some_and(|value| value.len() > 512)
        || query
            .software
            .as_ref()
            .is_some_and(|value| value.len() > 2048)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let since = query
        .detected_since
        .as_deref()
        .map(|date| {
            NaiveDate::parse_from_str(date, "%Y-%m-%d").map_err(|_| StatusCode::BAD_REQUEST)
        })
        .transpose()?;
    let (scope, legacy_severity) = if let Some(severity) = filter.strip_prefix("current-") {
        ("current", Some(severity))
    } else if let Some(severity) = filter.strip_prefix("historical-") {
        ("history", Some(severity))
    } else if matches!(filter, "history" | "occurrence" | "current") {
        (filter, None)
    } else {
        (scope, None)
    };
    let advisories = matches!(filter, "new" | "advisory");
    let raw = filter == "provider-match";
    let risk = matches!(
        filter,
        "priority-p0" | "priority-p1" | "deployment-confirmed" | "deployment-potential"
    );

    let criteria = ListCriteria {
        query: &query,
        scope,
        severity: query.severity.as_deref().or(legacy_severity),
        exact_package: exact_package.as_deref(),
        since,
        needle: query.q.trim().to_lowercase(),
        advisories,
        raw,
        risk,
    };
    let requested_page = query.page.unwrap_or(1);
    let capped_advisories = advisories && ids.len() > TARGET_LIMIT;
    let (rows, total, finding_total, mut stats) = if ids.len() > TARGET_LIMIT && !advisories {
        spool::list(store, ids, projects, now, &criteria)
            .await
            .map_err(|error| {
                let full = matches!(error.downcast_ref::<sqlx::Error>(), Some(sqlx::Error::Database(cause))
                    if cause.code().as_deref() == Some("13"));
                if full { StatusCode::INSUFFICIENT_STORAGE } else { stored(error) }
            })?
    } else {
        let length = if capped_advisories {
            TARGET_LIMIT
        } else {
            ids.len()
        };
        let (mut rows, stats) = criteria
            .read_batch(store, &ids[..length], &projects[..length], now)
            .await
            .map_err(stored)?;
        let finding_total = rows.len();
        if grouping == Some("package-release") {
            rows = group_package_releases(rows, sort);
        } else {
            sort_rows(&mut rows, sort);
            if let Some(group_by) = grouping {
                rows = group_rows(rows, group_by);
            }
        }
        let total = rows.len();
        let (_, _, offset) = pagination(total, requested_page);
        let rows = rows
            .into_iter()
            .skip(offset)
            .take(PAGE_SIZE)
            .map(compact_row)
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| stored(error.into()))?;
        (rows, total, finding_total, stats)
    };
    if project_limit || capped_advisories {
        stats.partial_reasons.insert("project_limit");
        stats.unassessed_projects = None;
        stats.limited = true;
    }
    let (page, pages, _) = pagination(total, requested_page);
    Ok(Json(json!({
        "rows":rows, "total":total, "finding_total":finding_total, "pages":pages, "page":page,
        "limited":stats.limited, "partial_reasons":stats.partial_reasons, "unassessed_projects":stats.unassessed_projects,
        "summary":{
            "current":stats.current,
            "critical":stats.critical,
            "high":stats.high,
            "undetermined":stats.undetermined,
            "verified_fixes":stats.verified_fixes
        }
    })))
}

struct BatchStats {
    current: u64,
    critical: u64,
    high: u64,
    undetermined: Option<u64>,
    verified_fixes: i64,
    unassessed_projects: Option<usize>,
    partial_reasons: BTreeSet<&'static str>,
    limited: bool,
}

impl Default for BatchStats {
    fn default() -> Self {
        Self {
            current: 0,
            critical: 0,
            high: 0,
            undetermined: Some(0),
            verified_fixes: 0,
            unassessed_projects: Some(0),
            partial_reasons: BTreeSet::new(),
            limited: false,
        }
    }
}

impl BatchStats {
    fn add(&mut self, batch: Self) {
        self.current += batch.current;
        self.critical += batch.critical;
        self.high += batch.high;
        self.undetermined = self
            .undetermined
            .zip(batch.undetermined)
            .map(|(sum, count)| sum + count);
        self.verified_fixes += batch.verified_fixes;
        self.unassessed_projects = self
            .unassessed_projects
            .zip(batch.unassessed_projects)
            .map(|(sum, count)| sum + count);
        self.partial_reasons.extend(batch.partial_reasons);
        self.limited |= batch.limited;
    }
}

struct ListCriteria<'a> {
    query: &'a Filters,
    scope: &'a str,
    severity: Option<&'a str>,
    exact_package: Option<&'a str>,
    since: Option<NaiveDate>,
    needle: String,
    advisories: bool,
    raw: bool,
    risk: bool,
}

impl ListCriteria<'_> {
    async fn read_batch(
        &self,
        store: AdvisoryStore<'_>,
        ids: &[i64],
        projects: &[Project],
        now: i64,
    ) -> anyhow::Result<(Vec<Row>, BatchStats)> {
        let filter = self.query.filter.as_str();
        let plan_candidates = self.query.remediation_review && filter == "plans";
        let findings = if self.advisories || self.raw {
            findings::read(
                store,
                ids,
                projects,
                now,
                Some(if self.raw { "all" } else { filter }),
            )
            .await
        } else if self.scope == "current" || self.risk {
            use findings::CurrentProjection;
            let projection = if !self.query.remediation_review {
                CurrentProjection::Inventory
            } else if self.query.group_by.as_deref() == Some("package-release")
                && !plan_candidates
                && self.query.deployment.is_none()
                && self.query.fix.is_none()
                && self.query.provider.is_none()
                && self.query.exception.is_none()
                && self.query.exploitation.is_none()
                && self.since.is_none()
            {
                CurrentProjection::RemediationGroups
            } else {
                CurrentProjection::Remediation
            };
            findings::read_current(store, ids, projects, now, projection).await
        } else {
            findings::read(store, ids, projects, now, Some("inventory")).await
        }?;
        let mut stats = BatchStats {
            limited: findings.limited,
            partial_reasons: findings.partial_reasons.clone(),
            unassessed_projects: findings.unassessed_projects(projects),
            verified_fixes: store.portfolio_verified_fix_count(ids).await?,
            ..Default::default()
        };
        let distinct_scope = !self.advisories
            && !self.raw
            && !self.risk
            && !plan_candidates
            && matches!(self.scope, "current" | "history");
        if !distinct_scope {
            let counts = findings.summary();
            stats.current = SEVERITIES
                .iter()
                .filter_map(|severity| counts[&format!("current_{severity}")].as_u64())
                .sum();
            stats.critical = counts["current_critical"].as_u64().unwrap_or_default();
            stats.high = counts["current_high"].as_u64().unwrap_or_default();
            stats.undetermined = None;
        }
        let mut rows = if self.advisories {
            findings.dataset(filter).rows
        } else {
            let mode = if plan_candidates {
                "current"
            } else if self.risk || self.raw {
                filter
            } else if distinct_scope {
                "inventory"
            } else {
                self.scope
            };
            findings.inventory_rows(mode)
        };
        if distinct_scope {
            let mut undetermined = 0;
            for row in rows.iter().filter(|row| row.details["current"] == true) {
                stats.current += 1;
                stats.critical += u64::from(detail(row, "severity") == "critical");
                stats.high += u64::from(detail(row, "severity") == "high");
                undetermined += u64::from(
                    matches!(detail(row, "priority"), "" | "undetermined")
                        || detail(row, "assessment_status") == "outdated",
                );
            }
            stats.undetermined = Some(undetermined);
            rows.retain(|row| (row.details["current"] == true) == (self.scope == "current"));
        }
        rows.retain(|row| {
            (!plan_candidates || row.details["plan_candidate"] == true)
                && (!self.query.remediation_review
                    || self.scope != "current"
                    || row.details["verified"] != true)
                && matches(
                    row,
                    self.query,
                    &self.needle,
                    self.severity,
                    self.exact_package,
                    self.since,
                )
        });
        Ok((rows, stats))
    }
}

fn pagination(total: usize, requested_page: usize) -> (usize, usize, usize) {
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = requested_page.min(pages);
    (page, pages, (page - 1) * PAGE_SIZE)
}

fn compact_row(mut row: Row) -> Row {
    if let Some(details) = row.details.as_object_mut() {
        details.remove("decision");
        details.remove("missing_priority_signals");
    }
    row
}
