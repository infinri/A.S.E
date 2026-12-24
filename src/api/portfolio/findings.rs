use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Extension, Json,
    extract::{Query, State},
    http::StatusCode,
};
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    api::{ApiResult, Shared, access::Session, stored},
    doctor::scan_health::assessment_health,
    grype_remediation::read_report,
    grype_triage::{Severity, SeverityCounts},
    inventory::{Applicability, DependencyScope, classify_dependency_use},
    providers::advisory_summary,
    store::{
        advisory::AdvisoryStore,
        portfolio::{CurrentAssessment, Evaluation, Project, RECORD_LIMIT},
    },
};

use super::{
    BYTE_LIMIT, Budget, Changes, DAY, Dataset, PAGE_SIZE, ROW_LIMIT, Row, date, order_activity,
};

const OCCURRENCE_LIMIT: usize = 4_000;

#[derive(Deserialize)]
struct OsvReport {
    #[serde(default)]
    advisories: Vec<Assessed>,
    match_coverage: Option<Value>,
    observed_at_unix_seconds: Option<i64>,
    #[serde(default)]
    dependency_scopes: BTreeMap<String, DependencyScope>,
    #[serde(default)]
    dependency_applicability: BTreeMap<String, Applicability>,
}

#[derive(Deserialize)]
struct Assessed {
    advisory: OsvAdvisory,
    display_id: Option<String>,
    #[serde(flatten)]
    assessment: Value,
}

#[derive(Deserialize)]
struct OsvAdvisory {
    id: String,
    summary: Option<String>,
    published: Option<String>,
    modified: Option<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    #[serde(default)]
    package_severity: BTreeMap<String, Vec<OsvSeverity>>,
    #[serde(default)]
    published_fixes: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct OsvSeverity {
    score: Option<f64>,
}

#[derive(Deserialize)]
struct OsvScan {
    provider_report: OsvMatches,
}

#[derive(Default)]
struct OsvEvidence {
    advisories: BTreeMap<String, Assessed>,
    scopes: BTreeMap<String, DependencyScope>,
    applicability: BTreeMap<String, Applicability>,
    revisions: BTreeMap<(String, String), String>,
    current: bool,
}

#[derive(Deserialize)]
struct OsvMatches {
    findings: Vec<crate::providers::Finding>,
}

struct Finding {
    row: Option<Row>,
    target: i64,
    provider_match: bool,
    assessment_current: bool,
    advisory: String,
    package: PackageIdentity,
    recorded: i64,
    severity: Severity,
    current: bool,
    count_finding: bool,
    observation: i64,
    aliasable: bool,
    first_recorded: i64,
    source_records: usize,
    extra_evidence: Vec<Value>,
    exact_selector: Option<String>,
}

impl Finding {
    fn preferred_to(&self, other: &Self) -> bool {
        self.severity < other.severity
            || (self.severity == other.severity && self.recorded > other.recorded)
    }
}

fn evidence_reference(row: &Row) -> Value {
    json!({
        "id": row.id,
        "provider": row.details["provider"],
        "advisory": row.details["advisory"],
        "severity": row.details["severity"],
        "evaluation": row.details["evaluation"],
        "scan": row.details["scan"],
        "finding": row.details["finding"],
    })
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct ProjectionKey {
    current: bool,
    target: i64,
    advisory: String,
    package: PackageIdentity,
    alias_context: Option<(i64, bool)>,
    count_finding: bool,
}

struct GrypeOccurrenceEvidence {
    severity: Severity,
    records: Vec<usize>,
    has_non_fixture_match: bool,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
enum PackageIdentity {
    Purl(String),
    Reported(String, String, String),
}

type Aliases = BTreeMap<(i64, bool, PackageIdentity, String), Option<String>>;

impl PackageIdentity {
    fn software_key(&self) -> String {
        match self {
            Self::Purl(value) => value.parse::<PackageUrl>().map_or_else(
                |_| value.clone(),
                |mut package| {
                    package.without_version();
                    package.to_string()
                },
            ),
            Self::Reported(ecosystem, name, _) => format!("{ecosystem}:{name}"),
        }
    }

    fn purl(value: &str) -> Self {
        Self::Purl(value.parse::<PackageUrl>().map_or_else(
            |_| value.to_owned(),
            |purl| crate::inventory::canonical_registry_purl(purl).to_string(),
        ))
    }

    fn grype(artifact: &crate::grype::Artifact) -> (Self, Option<String>) {
        match crate::inventory::usable_purl(
            artifact.purl.as_deref(),
            Some(&artifact.version),
            false,
        ) {
            Ok(purl) => {
                let selector = purl.to_string();
                (
                    Self::Purl(crate::inventory::canonical_registry_purl(purl).to_string()),
                    Some(selector),
                )
            }
            Err(_) => (
                Self::Reported(
                    artifact.package_type.clone(),
                    artifact.purl.as_ref().unwrap_or(&artifact.name).clone(),
                    artifact.version.clone(),
                ),
                None,
            ),
        }
    }
}

pub(super) struct Findings {
    records: Vec<Finding>,
    groups: Option<BTreeMap<ProjectionKey, usize>>,
    provider_matches: usize,
    related_evidence_remaining: usize,
    first: BTreeMap<String, i64>,
    pub(super) assessments: BTreeMap<i64, i64>,
    pub(super) first_assessments: Vec<i64>,
    current_evaluations: BTreeSet<i64>,
    pub(super) risk: Risk,
    pub(super) partial_reasons: BTreeSet<&'static str>,
    pub limited: bool,
    now: i64,
    include_rows: bool,
    paged: bool,
    detail_package: Option<PackageIdentity>,
    remediation_review: bool,
    remediation_groups: bool,
    project_assessments: Option<BTreeMap<i64, ProjectAssessment>>,
}

pub(super) struct TechnologyFinding {
    pub(super) row: Row,
    pub(super) purl: String,
    pub(super) observation: i64,
    pub(super) current: bool,
    pub(super) severity: Severity,
}

#[derive(Default, Serialize)]
struct RiskCounts {
    p0: usize,
    p1: usize,
    #[serde(skip)]
    priority_recorded: bool,
    priority_assessed: usize,
    confirmed_deployment: usize,
}

impl RiskCounts {
    fn observe(&mut self, priority: Option<&str>, confirmed: bool) {
        self.confirmed_deployment += usize::from(confirmed);
        self.priority_recorded |= priority.is_some();
        self.priority_assessed +=
            usize::from(matches!(priority, Some("p0" | "p1" | "below_threshold")));
        self.p0 += usize::from(priority == Some("p0"));
        self.p1 += usize::from(priority == Some("p1"));
    }

    fn merge(&mut self, batch: Self) {
        self.p0 += batch.p0;
        self.p1 += batch.p1;
        self.priority_recorded |= batch.priority_recorded;
        self.priority_assessed += batch.priority_assessed;
        self.confirmed_deployment += batch.confirmed_deployment;
    }
}

#[derive(Default, Serialize)]
pub(super) struct Risk {
    #[serde(flatten)]
    counts: RiskCounts,
    priorities: Vec<PriorityFinding>,
    pub(super) limited: bool,
    priority_status: &'static str,
    deployment_status: &'static str,
    production_exposure: Option<usize>,
}

impl Risk {
    fn keep_top_priorities(&mut self) {
        self.priorities.sort_by(|left, right| {
            left.priority
                .cmp(&right.priority)
                .then_with(|| right.first_evaluated_at.cmp(&left.first_evaluated_at))
                .then_with(|| left.id.cmp(&right.id))
        });
        self.priorities.truncate(5);
    }
}

#[derive(Default)]
struct ProjectAssessment {
    providers: BTreeMap<String, Value>,
    risk: RiskCounts,
    priority_incomplete: bool,
    critical: usize,
    high: usize,
}

#[derive(Serialize)]
struct PriorityFinding {
    target_id: i64,
    target_name: String,
    id: String,
    title: String,
    priority: String,
    action: &'static str,
    reason: String,
    #[serde(skip)]
    first_evaluated_at: i64,
}

impl Findings {
    fn new(now: i64, filter: Option<&str>) -> Self {
        let compact = filter.is_none_or(|filter| {
            severity_view(filter)
                || advisory_view(filter)
                || matches!(
                    filter,
                    "occurrence" | "deployment-confirmed" | "priority-p0" | "priority-p1"
                )
        });
        Self {
            records: Vec::new(),
            groups: compact.then(BTreeMap::new),
            provider_matches: 0,
            related_evidence_remaining: if filter.is_some_and(severity_view) {
                ROW_LIMIT
            } else {
                0
            },
            first: BTreeMap::new(),
            assessments: BTreeMap::new(),
            first_assessments: Vec::new(),
            current_evaluations: BTreeSet::new(),
            risk: Risk::default(),
            partial_reasons: BTreeSet::new(),
            limited: false,
            now,
            include_rows: filter.is_some_and(|filter| !advisory_view(filter)),
            paged: false,
            detail_package: None,
            remediation_review: filter == Some("remediation"),
            remediation_groups: false,
            project_assessments: None,
        }
    }

    pub(super) fn mark_partial(&mut self, reason: &'static str) {
        self.limited = true;
        self.partial_reasons.insert(reason);
    }

    pub(super) fn finish_risk(&mut self, assessments: &[CurrentAssessment], project_limit: bool) {
        let tracked_limit = self.partial_reasons.contains("tracked_finding_limit");
        let missing_current =
            |assessment: &CurrentAssessment| !self.current_evaluations.contains(&assessment.id);
        let osv = || {
            assessments
                .iter()
                .filter(|assessment| assessment.provider == "OSV")
        };
        let deployed = || {
            assessments
                .iter()
                .filter(|assessment| assessment.context == "deployed")
        };
        let has_policy_assessment = osv().next().is_some();
        let has_deployed_assessment = deployed().next().is_some();
        let priority_partial =
            project_limit || has_policy_assessment && (tracked_limit || osv().any(missing_current));
        let deployment_partial = project_limit
            || has_deployed_assessment && (tracked_limit || deployed().any(missing_current));
        self.risk.priority_status = if priority_partial {
            "partial"
        } else if !has_policy_assessment {
            "no_policy_assessment"
        } else if self.risk.counts.priority_assessed > 0 {
            "assessed"
        } else if self.risk.counts.priority_recorded {
            "undetermined"
        } else {
            "not_assessed"
        };
        self.risk.deployment_status = if deployment_partial {
            "partial"
        } else if !has_deployed_assessment {
            "not_assessed"
        } else {
            "assessed"
        };
        self.risk.limited = priority_partial || deployment_partial;
    }

    pub(super) fn unassessed_projects(&self, projects: &[Project]) -> Option<usize> {
        (!self.limited).then(|| {
            projects
                .iter()
                .filter(|project| !self.assessments.contains_key(&project.id))
                .count()
        })
    }

    fn record_assessment(&mut self, evaluation: &Evaluation) {
        self.current_evaluations.insert(evaluation.id);
        self.assessments
            .entry(evaluation.target)
            .and_modify(|time| *time = (*time).max(evaluation.date))
            .or_insert(evaluation.date);
    }

    fn add(&mut self, mut finding: Finding, has_osv_evidence: bool) -> Option<usize> {
        if let Some(groups) = &mut self.groups {
            let key = ProjectionKey {
                current: finding.current,
                target: finding.target,
                advisory: finding.advisory.clone(),
                package: finding.package.clone(),
                alias_context: (finding.aliasable && has_osv_evidence).then_some((
                    finding.observation,
                    finding.current && finding.assessment_current,
                )),
                count_finding: finding.count_finding,
            };
            if let Some(&index) = groups.get(&key) {
                self.provider_matches += usize::from(finding.provider_match);
                let previous = &mut self.records[index];
                previous.first_recorded = previous.first_recorded.min(finding.first_recorded);
                previous.source_records += 1;
                if finding.preferred_to(previous) {
                    std::mem::swap(&mut previous.row, &mut finding.row);
                    previous.severity = finding.severity;
                    previous.recorded = finding.recorded;
                    previous.exact_selector = finding.exact_selector;
                }
                if self.related_evidence_remaining > 0
                    && let Some(row) = finding.row
                {
                    previous.extra_evidence.push(evidence_reference(&row));
                    self.related_evidence_remaining -= 1;
                }
                return Some(index);
            }
            if self.paged || self.records.len() < ROW_LIMIT {
                groups.insert(key, self.records.len());
            }
        }
        if !self.paged && self.records.len() == ROW_LIMIT {
            self.mark_partial("finding_row_limit");
            return None;
        }
        self.provider_matches += usize::from(finding.provider_match);
        let index = self.records.len();
        self.records.push(finding);
        Some(index)
    }

    fn finish(&mut self, aliases: &Aliases) {
        for record in &mut self.records {
            if record.aliasable
                && let Some(Some(canonical)) = aliases.get(&(
                    record.observation,
                    record.current && record.assessment_current,
                    record.package.clone(),
                    record.advisory.clone(),
                ))
            {
                record.advisory.clone_from(canonical);
                if let Some(row) = &mut record.row {
                    if row.kind == "Tracked occurrence" && row.details["advisory_title"].is_null() {
                        row.title.clone_from(canonical);
                    }
                    row.details["correlated_advisory"] = json!(canonical);
                }
            }
            self.first
                .entry(record.advisory.clone())
                .and_modify(|recorded| *recorded = (*recorded).min(record.first_recorded))
                .or_insert(record.first_recorded);
        }
    }

    fn distinct(&self) -> impl Iterator<Item = (usize, Vec<usize>)> + '_ {
        let mut selected = BTreeMap::<_, (Option<usize>, Vec<usize>)>::new();
        for (index, record) in self.records.iter().enumerate() {
            let (representative, evidence) = selected
                .entry((
                    record.current,
                    record.target,
                    record.advisory.as_str(),
                    &record.package,
                ))
                .or_default();
            evidence.push(index);
            if record.count_finding
                && representative
                    .is_none_or(|previous| record.preferred_to(&self.records[previous]))
            {
                *representative = Some(index);
            }
        }
        selected
            .into_values()
            .filter_map(|(index, evidence)| index.map(|index| (index, evidence)))
    }

    fn new_advisory(&self, advisory: &str) -> bool {
        self.first.get(advisory).is_some_and(|recorded| {
            *recorded >= self.now.saturating_sub(7 * DAY) && *recorded <= self.now
        })
    }

    pub(super) fn summary(&self) -> Map<String, Value> {
        let mut counts = [SeverityCounts::default(), SeverityCounts::default()];
        self.count_severities(&mut counts);
        self.summary_with_counts(&counts)
    }

    fn count_severities(&self, counts: &mut [SeverityCounts; 2]) {
        for (index, _) in self.distinct() {
            let record = &self.records[index];
            *counts[usize::from(!record.current)].at(record.severity) += 1;
        }
    }

    fn summary_with_counts(&self, severities: &[SeverityCounts; 2]) -> Map<String, Value> {
        let mut counts = Map::new();
        for (word, summary) in ["current", "historical"].into_iter().zip(severities) {
            for severity in Severity::LEVELS {
                counts.insert(
                    format!("{word}_{}", severity.label().to_ascii_lowercase()),
                    json!(summary.count(severity)),
                );
            }
        }
        counts.insert(
            "new_vulnerabilities".into(),
            json!(
                self.first
                    .keys()
                    .filter(|advisory| self.new_advisory(advisory))
                    .count()
            ),
        );
        counts.insert("distinct_advisories".into(), json!(self.first.len()));
        counts.insert("provider_matches".into(), json!(self.provider_matches));
        counts
    }

    pub(super) fn dataset(self, filter: &str) -> Dataset {
        let mut rows = Vec::new();
        if advisory_view(filter) {
            let mut aggregates = BTreeMap::<String, (bool, usize, BTreeSet<i64>)>::new();
            for record in self
                .records
                .iter()
                .filter(|record| filter != "new" || self.new_advisory(&record.advisory))
            {
                let (current, matches, targets) =
                    aggregates.entry(record.advisory.clone()).or_default();
                *current |= record.current;
                *matches += record.source_records;
                targets.insert(record.target);
            }
            for (advisory, (current, matches, targets)) in aggregates {
                let discovered = self.first[&advisory];
                rows.push(Row {
                    id: format!("advisory-{advisory}"), title: advisory.clone(),
                    description: format!("{} affected project(s) with recorded evidence", targets.len()),
                    kind: "Distinct advisory ID",
                    status: if current { "Current evidence" } else { "Historical evidence" },
                    target_id: None, target_name: None, date: date(discovered),
                    details: json!({"advisory":advisory,"projects":targets,"evidence_records":matches,
                        "first_recorded":date(discovered)}),
                    filters: vec![if filter == "new" { "new" } else { "advisory" }],
                });
            }
        } else if severity_view(filter) {
            let selected: BTreeMap<_, _> = self.distinct().collect();
            let mut references = BTreeMap::new();
            for (&index, evidence) in &selected {
                let count = evidence
                    .iter()
                    .map(|&index| self.records[index].source_records)
                    .sum::<usize>();
                if count > 1 {
                    references.insert(
                        index,
                        (
                            count,
                            evidence
                                .iter()
                                .flat_map(|&index| {
                                    let record = &self.records[index];
                                    std::iter::once(evidence_reference(
                                        record.row.as_ref().unwrap(),
                                    ))
                                    .chain(record.extra_evidence.iter().cloned())
                                })
                                .collect::<Vec<_>>(),
                        ),
                    );
                }
            }
            rows.extend(
                self.records
                    .into_iter()
                    .enumerate()
                    .filter_map(|(index, record)| {
                        if !selected.contains_key(&index) {
                            return None;
                        }
                        let mut row = record.row.unwrap();
                        if let Some((count, evidence)) = references.remove(&index) {
                            if evidence.len() < count {
                                row.details["correlated_evidence_count"] = json!(count);
                            }
                            row.details["correlated_evidence"] = json!(evidence);
                        }
                        Some(row)
                    }),
            );
        } else {
            rows.extend(self.records.into_iter().map(|record| record.row.unwrap()));
        }
        order_activity(&mut rows);
        Dataset {
            rows,
            limited: self.limited,
        }
    }

    pub(super) fn technology_rows(self) -> Vec<TechnologyFinding> {
        let selected: BTreeSet<_> = self.distinct().map(|(index, _)| index).collect();
        let mut rows: Vec<_> = self
            .records
            .into_iter()
            .enumerate()
            .filter_map(|(index, record)| {
                if !selected.contains(&index) {
                    return None;
                }
                let PackageIdentity::Purl(purl) = record.package else {
                    return None;
                };
                Some(TechnologyFinding {
                    row: record.row?,
                    purl,
                    observation: record.observation,
                    current: record.current,
                    severity: record.severity,
                })
            })
            .collect();
        rows.sort_by(|left, right| {
            right
                .current
                .cmp(&left.current)
                .then_with(|| left.severity.cmp(&right.severity))
                .then_with(|| right.row.date.cmp(&left.row.date))
                .then_with(|| left.row.id.cmp(&right.row.id))
        });
        rows
    }

    pub(super) fn inventory_rows(mut self, filter: &str) -> Vec<Row> {
        if filter == "inventory" {
            let selected: Vec<_> = self.distinct().collect();
            return selected
                .into_iter()
                .filter_map(|(index, related)| {
                    let mut row = self.records[index].row.take()?;
                    row.details["software_key"] = json!(self.records[index].package.software_key());
                    self.annotate(&mut row, &related, false);
                    Some(row)
                })
                .collect();
        }
        self.records
            .into_iter()
            .filter_map(|record| {
                let mut row = record.row?;
                row.details["software_key"] = json!(record.package.software_key());
                Some(row)
            })
            .filter(|row| match filter {
                "resolved" => row.details["verified"] == true,
                "reopened" => row.details["reopened"] == true && row.details["current"] == true,
                "all" => true,
                _ => row.filters.contains(&filter),
            })
            .map(|mut row| {
                annotate_row(&mut row);
                row
            })
            .collect()
    }

    pub(super) fn inventory_detail(mut self, id: &str) -> Option<Row> {
        let index = self
            .records
            .iter()
            .position(|record| record.row.as_ref().is_some_and(|row| row.id == id))?;
        let record = &self.records[index];
        let related: Vec<_> = self
            .records
            .iter()
            .enumerate()
            .filter_map(|(index, other)| {
                (record.target == other.target
                    && record.advisory == other.advisory
                    && record.package == other.package
                    && record.current == other.current)
                    .then_some(index)
            })
            .collect();
        let mut row = self.records[index].row.take()?;
        self.annotate(&mut row, &related, true);
        Some(row)
    }

    fn annotate(&self, row: &mut Row, related: &[usize], detail: bool) {
        let records = related.iter().map(|&index| &self.records[index]);
        let evidence: Vec<_> = records
            .clone()
            .filter_map(|record| record.row.as_ref())
            .collect();
        if self.remediation_groups {
            if let Some(tracked) = tracked_evidence(&evidence)
                && row.kind != "Tracked occurrence"
            {
                for key in ["verified", "priority", "assessment_current"] {
                    row.details[key] = tracked.details[key].clone();
                }
            }
            set_advisory_title(row, &evidence);
            if row.details["assessment_current"] == false || row.details["current"] != true {
                row.details["assessment_status"] = json!("outdated");
            }
            return;
        }
        let providers: BTreeSet<_> = std::iter::once(&*row)
            .chain(evidence.iter().copied())
            .filter_map(|source| source.details["provider"].as_str())
            .collect();
        let sources = records
            .clone()
            .map(|record| record.source_records)
            .sum::<usize>();
        let references = detail.then(|| {
            std::iter::once(evidence_reference(row))
                .chain(records.clone().flat_map(|record| {
                    record
                        .row
                        .as_ref()
                        .map(evidence_reference)
                        .into_iter()
                        .chain(record.extra_evidence.iter().cloned())
                }))
                .take(super::PAGE_SIZE)
                .collect::<Vec<_>>()
        });
        let locations = detail.then(|| {
            let mut seen = BTreeSet::new();
            std::iter::once(&*row)
                .chain(evidence.iter().copied())
                .filter_map(|source| source.details["locations"].as_array())
                .flatten()
                .filter_map(Value::as_str)
                .filter(|path| !path.is_empty() && path.len() <= 2048 && seen.insert(*path))
                .take(super::PAGE_SIZE)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        });
        let provider_values = json!(providers);
        if self.remediation_review {
            let reported: BTreeSet<_> = std::iter::once(&*row)
                .chain(evidence.iter().copied())
                .flat_map(|source| {
                    source.details["reported_fixes"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .chain(
                            source.details["fixed_version"]
                                .as_str()
                                .map(|_| &source.details["fixed_version"]),
                        )
                })
                .filter_map(Value::as_str)
                .take(super::PAGE_SIZE)
                .collect();
            row.details["reported_fixes"] = json!(reported);
            if let Some(plan) = evidence
                .iter()
                .copied()
                .filter(|source| source.details["plan_check"] == true)
                .max_by_key(|source| source.details["plan_candidate"] == true)
            {
                row.details["plan_source"] = json!({
                    "id":plan.id, "purl":plan.details["purl"], "advisory":plan.details["advisory"],
                });
            }
        }
        if let Some(tracked) = tracked_evidence(&evidence)
            && row.kind != "Tracked occurrence"
        {
            for key in [
                "occurrence",
                "state",
                "verified",
                "reopened",
                "decision",
                "priority",
                "active_exception_id",
                "missing_priority_signals",
                "assessment_current",
                "confirmed_deployment",
                "dependency_scope",
                "applicability",
                "classification",
                "exposure",
                "first_seen",
                "last_seen",
                "exploitation",
            ] {
                row.details[key] = tracked.details[key].clone();
            }
            row.details["tracked_evaluation"] = tracked.details["evaluation"].clone();
            row.details["observation"] = tracked.details["observation"].clone();
            if row.details["fixed_version"].is_null() {
                row.details["fixed_version"] = tracked.details["fixed_version"].clone();
            }
        }
        set_advisory_title(row, &evidence);
        row.details["providers"] = provider_values;
        row.details["correlated_evidence_count"] = json!(sources);
        if let Some(references) = references {
            row.details["correlated_evidence"] = json!(references);
        }
        if let Some(locations) = locations {
            row.details["locations"] = json!(locations);
        }
        annotate_row(row);
    }

    fn add_grype(
        &mut self,
        evaluation: &Evaluation,
        report: &[u8],
        projects: &[Project],
        occurrence_keys: &BTreeSet<(i64, &str, &str)>,
        occurrence_evidence: &mut BTreeMap<(i64, String, String), GrypeOccurrenceEvidence>,
    ) -> bool {
        let Ok(report) = read_report(report) else {
            self.mark_partial("unreadable_finding_evidence");
            return true;
        };
        for (index, item) in report.findings.iter().enumerate() {
            let (package, selector) = PackageIdentity::grype(&item.artifact);
            if self
                .detail_package
                .as_ref()
                .is_some_and(|wanted| *wanted != package)
            {
                continue;
            }
            let severity = Severity::from_report(&item.vulnerability.severity);
            let tracked = item.is_exact_direct_match()
                && selector.as_deref().is_some_and(|selector| {
                    occurrence_keys.contains(&(
                        evaluation.scan,
                        item.vulnerability.id.as_str(),
                        selector,
                    ))
                });
            let aliasable = crate::grype_remediation::direct_application_selector(item).is_some();
            let current = evaluation.current;
            let fixture_location = (self.include_rows || (tracked && current)) && {
                let paths = item
                    .artifact
                    .locations
                    .iter()
                    .flatten()
                    .map(|location| location.path.as_str())
                    .collect::<Vec<_>>();
                classify_dependency_use("unknown", DependencyScope::Unknown, &paths, false)
                    == Applicability::InactiveTestData
            };
            let advisory = item.vulnerability.id.clone();
            let row = (self.include_rows && (!self.remediation_groups || current)).then(|| {
            let exposure = if current && fixture_location {
                "Test fixture location reported"
            } else if current && evaluation.context == "deployed" {
                "Provider match on deployment inventory"
            } else if current {
                "Potential deployment exposure"
            } else {
                "Historical provider match"
            };
            let mut filters = vec!["provider-match", period(current)];
            filters.push(severity_filter(severity, current));
            if current {
                // Provider matches alone do not establish an exact deployed occurrence.
                filters.push("deployment-potential");
            }
            let mut row = Row {
                id: format!("grype-{}-{}", evaluation.id, index + 1),
                title: advisory.clone(),
                description: format!(
                    "{} {} · {}",
                    item.artifact.name,
                    item.artifact.version,
                    severity.label()
                ),
                kind: "Grype provider match",
                status: exposure,
                date: date(evaluation.date),
                target_id: None,
                target_name: None,
                details: if self.remediation_groups { json!({
                    "advisory":advisory, "purl":item.artifact.purl, "version":item.artifact.version,
                    "package":format!("{} {}",item.artifact.name,item.artifact.version),
                    "scan":evaluation.scan, "severity":severity, "current":current,
                    "fixture_location_reported":fixture_location,
                }) } else { json!({
                    "advisory":advisory, "purl":item.artifact.purl, "provider":"grype",
                    "evaluation":evaluation.id,"scan":evaluation.scan,"finding":index + 1,
                    "namespace":item.vulnerability.namespace,"version":item.artifact.version,
                    "package_name":item.artifact.name,
                    "package":format!("{} {}",item.artifact.name,item.artifact.version),
                    "fixed_version":crate::grype_remediation::verified_fixed_version(&report, item),
                    "severity":severity,"context":evaluation.context,"current":current,"exposure":exposure,
                    "fixture_location_reported":fixture_location,
                    "observation":evaluation.observation,
                    "locations":self.detail_package.is_some().then(|| item.artifact.locations.iter().flatten()
                        .take(super::PAGE_SIZE).map(|location| &location.path).collect::<Vec<_>>()),
                }) },
                filters,
            }
            .for_project(evaluation.target, projects);
            if self.remediation_review {
                let fix = &item.vulnerability.fix;
                let versions = fix.versions.iter().flatten().filter(|version| !version.is_empty() && version.len() <= 256)
                    .take(super::PAGE_SIZE).collect::<Vec<_>>();
                row.details["reported_fixes"] = json!(versions);
                row.details["plan_candidate"] = json!(aliasable && row.details["fixed_version"].is_string());
                row.details["plan_check"] = json!(aliasable && !versions.is_empty());
            }
            row
            });
            let occurrence_advisory = tracked.then(|| advisory.clone());
            let Some(record) = self.add(
                Finding {
                    row,
                    target: evaluation.target,
                    provider_match: true,
                    assessment_current: true,
                    advisory,
                    package,
                    severity,
                    current,
                    recorded: evaluation.scanned_at,
                    count_finding: true,
                    observation: evaluation.observation,
                    aliasable,
                    first_recorded: evaluation.scanned_at,
                    source_records: 1,
                    extra_evidence: Vec::new(),
                    exact_selector: selector.clone().filter(|_| tracked),
                },
                evaluation.has_osv_evidence,
            ) else {
                return false;
            };
            if let (Some(advisory), Some(selector)) = (occurrence_advisory, selector) {
                let evidence = occurrence_evidence
                    .entry((evaluation.scan, advisory, selector))
                    .or_insert_with(|| GrypeOccurrenceEvidence {
                        severity,
                        records: Vec::new(),
                        has_non_fixture_match: false,
                    });
                evidence.severity = evidence.severity.min(severity);
                if self.records[record].row.is_some()
                    && evidence.records.last().copied() != Some(record)
                {
                    evidence.records.push(record);
                }
                evidence.has_non_fixture_match |= !fixture_location;
            }
        }
        if evaluation.current {
            self.record_assessment(evaluation);
        }
        true
    }

    fn add_historical_osv(
        &mut self,
        evaluation: &Evaluation,
        projects: &[Project],
        advisories: &BTreeMap<String, Assessed>,
        assessed_at: i64,
        matches: Vec<crate::providers::Finding>,
    ) -> bool {
        for matched in matches {
            let Some(entry) = advisories.get(&matched.id) else {
                self.mark_partial("unreadable_finding_evidence");
                continue;
            };
            let advisory = &entry.advisory;
            let Ok(withdrawn) = advisory.withdrawn_at(assessed_at) else {
                self.mark_partial("unreadable_finding_evidence");
                continue;
            };
            let severity = advisory.severity_for(&matched.purl);
            let row = self.include_rows.then(|| {
                let mut filters = vec![period(false)];
                filters.push(severity_filter(severity, false));
                let title = advisory.summary.as_deref().and_then(advisory_summary);
                Row {
                    id: format!("osv-{}-{}-{}", evaluation.id, matched.id, matched.purl),
                    title: title.unwrap_or(&matched.id).to_owned(),
                    description: format!("{} · {}", matched.purl, severity.label()),
                    kind: "Historical OSV match",
                    status: if withdrawn {
                        "Advisory withdrawn"
                    } else {
                        "Historical evidence"
                    },
                    date: date(evaluation.date),
                    target_id: None,
                    target_name: None,
                    details: json!({"advisory":matched.id,"purl":matched.purl,"provider":"OSV",
                    "evaluation":evaluation.id,"severity":severity,"context":evaluation.context,
                    "current":false,"withdrawn":withdrawn,"advisory_modified":advisory.modified,
                    "observation":evaluation.observation,"scan":evaluation.scan,
                    "advisory_title":title}),
                    filters,
                }
                .for_project(evaluation.target, projects)
            });
            if self
                .add(
                    Finding {
                        row,
                        target: evaluation.target,
                        provider_match: false,
                        assessment_current: true,
                        advisory: matched.id,
                        package: PackageIdentity::purl(&matched.purl),
                        recorded: evaluation.scanned_at,
                        severity,
                        current: false,
                        count_finding: !withdrawn,
                        observation: evaluation.observation,
                        aliasable: !withdrawn,
                        first_recorded: evaluation.scanned_at,
                        source_records: 1,
                        extra_evidence: Vec::new(),
                        exact_selector: None,
                    },
                    evaluation.has_osv_evidence,
                )
                .is_none()
            {
                return false;
            }
        }
        true
    }
}

fn period(current: bool) -> &'static str {
    if current { "current" } else { "history" }
}

fn tracked_evidence<'a>(evidence: &[&'a Row]) -> Option<&'a Row> {
    evidence
        .iter()
        .copied()
        .filter(|source| source.kind == "Tracked occurrence")
        .max_by_key(|source| {
            (
                priority_rank(source.details["priority"].as_str()),
                source.details["confirmed_deployment"] == true,
                source.details["assessment_current"] == true,
                source.details["reopened"] == true,
            )
        })
}

fn set_advisory_title(row: &mut Row, evidence: &[&Row]) {
    if let Some(title) = evidence
        .iter()
        .find_map(|source| source.details["advisory_title"].as_str())
        && row.details["advisory_title"].is_null()
    {
        row.title = title.to_owned();
        row.details["advisory_title"] = json!(title);
    }
}

pub(super) fn priority_rank(priority: Option<&str>) -> u8 {
    match priority {
        Some("p0") => 3,
        Some("p1") => 2,
        Some("below_threshold") => 1,
        _ => 0,
    }
}

fn annotate_row(row: &mut Row) {
    let details = &mut row.details;
    let current = details["current"] == true;
    let assessment = if details["assessment_current"] == false || !current {
        "outdated"
    } else if details["decision"].is_object() {
        if details["missing_priority_signals"]
            .as_array()
            .is_some_and(|missing| !missing.is_empty())
        {
            "partial"
        } else {
            "recorded"
        }
    } else {
        "missing"
    };
    let lifecycle = if details["verified"] == true {
        "Verified resolved"
    } else if current && details["reopened"] == true {
        "Reopened"
    } else if details["withdrawn"] == true || details["state"] == "withdrawn" {
        "Withdrawn"
    } else if details["state"] == "not_observed" {
        "No longer observed"
    } else if current && details["occurrence"].is_number() {
        "Observed"
    } else if current {
        "Current match"
    } else {
        "Historical evidence"
    };
    let deployment = if current && details["confirmed_deployment"] == true {
        "confirmed"
    } else if details["fixture_location_reported"] == true
        || matches!(
            details["applicability"].as_str(),
            Some("inactive_test_data" | "development_or_build")
        )
        || matches!(
            details["dependency_scope"].as_str(),
            Some("development_only" | "excluded")
        )
    {
        "excluded"
    } else if current && details["exposure"].is_string() {
        "potential"
    } else {
        "unknown"
    };
    let fix = if details["verified"] == true {
        "verified"
    } else if details["fixed_version"].is_string() {
        "available"
    } else {
        "unknown"
    };
    if details["priority"].is_null() {
        details["priority"] = json!("undetermined");
    }
    if details["exploitation"].is_null() {
        details["exploitation"] = json!("unknown");
    }
    details["assessment_status"] = json!(assessment);
    details["lifecycle"] = json!(lifecycle);
    details["deployment"] = json!(deployment);
    details["fix_availability"] = json!(fix);
}

fn severity_view(filter: &str) -> bool {
    matches!(filter, "current" | "history" | "inventory" | "remediation")
        || filter.starts_with("current-")
        || filter.starts_with("historical-")
}

fn advisory_view(filter: &str) -> bool {
    matches!(filter, "new" | "advisory")
}

fn severity_filter(severity: Severity, current: bool) -> &'static str {
    match (current, severity) {
        (true, Severity::Critical) => "current-critical",
        (true, Severity::High) => "current-high",
        (true, Severity::Medium) => "current-medium",
        (true, Severity::Low) => "current-low",
        (true, Severity::Negligible) => "current-negligible",
        (true, Severity::Unknown) => "current-unknown",
        (false, Severity::Critical) => "historical-critical",
        (false, Severity::High) => "historical-high",
        (false, Severity::Medium) => "historical-medium",
        (false, Severity::Low) => "historical-low",
        (false, Severity::Negligible) => "historical-negligible",
        (false, Severity::Unknown) => "historical-unknown",
    }
}

impl OsvAdvisory {
    fn withdrawn_at(&self, assessed_at: i64) -> anyhow::Result<bool> {
        crate::evaluation::withdrawn_at(self.withdrawn.as_deref(), assessed_at)
    }

    fn severity_for(&self, purl: &str) -> Severity {
        let package = purl.parse::<PackageUrl>().ok().and_then(|package| {
            self.package_severity
                .get(&crate::osv::package_selector_key(&package))
        });
        cvss_severity(package.unwrap_or(&self.severity))
    }
}

fn cvss_severity(severity: &[OsvSeverity]) -> Severity {
    let score = severity
        .iter()
        .filter_map(|value| value.score)
        .filter(|score| (0.0..=10.0).contains(score))
        .max_by(f64::total_cmp);
    match score {
        Some(score) if score >= 9.0 => Severity::Critical,
        Some(score) if score >= 7.0 => Severity::High,
        Some(score) if score >= 4.0 => Severity::Medium,
        Some(score) if score > 0.0 => Severity::Low,
        Some(_) => Severity::Negligible,
        None => Severity::Unknown,
    }
}

pub(super) async fn read(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    now: i64,
    filter: Option<&str>,
) -> anyhow::Result<Findings> {
    read_projection(store, ids, projects, now, filter, FindingScope::All).await
}

#[derive(Clone, Copy)]
pub(super) enum CurrentProjection {
    Inventory,
    Remediation,
    RemediationGroups,
}

pub(super) async fn read_current(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    now: i64,
    projection: CurrentProjection,
) -> anyhow::Result<Findings> {
    read_projection(
        store,
        ids,
        projects,
        now,
        Some(if matches!(projection, CurrentProjection::Remediation) {
            "remediation"
        } else {
            "inventory"
        }),
        FindingScope::Current(projection),
    )
    .await
}

pub(super) struct OverviewFindings {
    pub summary: Map<String, Value>,
    pub risk: Risk,
    pub assessments: BTreeMap<i64, i64>,
    pub partial_reasons: BTreeSet<&'static str>,
}

pub(super) async fn overview(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    now: i64,
    changes: &mut Changes,
) -> anyhow::Result<OverviewFindings> {
    let mut total = Findings::new(now, None);
    let mut severities = [SeverityCounts::default(), SeverityCounts::default()];
    let mut current = Vec::new();
    let chunk_size = super::portfolio_batch_size(ids.len());
    for (ids, projects) in ids.chunks(chunk_size).zip(projects.chunks(chunk_size)) {
        let batch = read(store, ids, projects, now, None).await?;
        batch.count_severities(&mut severities);
        for time in batch.first_assessments {
            if let Some(day) = changes.day(time) {
                day.new += 1;
            }
        }
        total.provider_matches += batch.provider_matches;
        for (advisory, date) in batch.first {
            total
                .first
                .entry(advisory)
                .and_modify(|first| *first = (*first).min(date))
                .or_insert(date);
        }
        total.partial_reasons.extend(batch.partial_reasons);
        total.current_evaluations.extend(batch.current_evaluations);
        total.risk.counts.merge(batch.risk.counts);
        total.risk.priorities.extend(batch.risk.priorities);
        total.risk.keep_top_priorities();
        current.extend(store.portfolio_current_assessments(ids).await?);
    }
    total.finish_risk(&current, false);
    let mut assessments = BTreeMap::<i64, i64>::new();
    for assessment in current {
        assessments
            .entry(assessment.target)
            .and_modify(|time| *time = (*time).max(assessment.date))
            .or_insert(assessment.date);
    }
    Ok(OverviewFindings {
        summary: total.summary_with_counts(&severities),
        risk: total.risk,
        assessments,
        partial_reasons: total.partial_reasons,
    })
}

#[derive(Deserialize)]
pub(in crate::api) struct DetailQuery {
    id: String,
    target: Option<i64>,
}

pub(in crate::api) async fn view_vulnerability(
    State(app): State<Shared>,
    Extension(session): Extension<Session>,
    Query(query): Query<DetailQuery>,
) -> ApiResult {
    let occurrence = query.id.starts_with("occurrence-");
    let record = query
        .id
        .split('-')
        .nth(1)
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|id| *id > 0)
        .ok_or(StatusCode::BAD_REQUEST)?;
    if query.id.len() > 3072
        || (!occurrence && !query.id.starts_with("grype-") && !query.id.starts_with("osv-"))
        || query.target.is_some_and(|target| target <= 0)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let scope = session.target_scope();
    if query
        .target
        .is_some_and(|target| scope.is_some_and(|ids| !ids.contains(&target)))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = app.db.advisory();
    let (target, purl) = store
        .portfolio_finding_source(record, occurrence)
        .await
        .map_err(stored)?
        .filter(|(target, _)| query.target.is_none_or(|requested| requested == *target))
        .filter(|(target, _)| scope.is_none_or(|ids| ids.contains(target)))
        .ok_or(StatusCode::NOT_FOUND)?;
    let ids = [target];
    let mut exact_grype = None;
    let package = if let Some(purl) = purl {
        Some(PackageIdentity::purl(&purl))
    } else if query.id.starts_with("osv-") {
        query
            .id
            .split_once("-pkg:")
            .map(|(_, purl)| PackageIdentity::purl(&format!("pkg:{purl}")))
    } else {
        let index = query
            .id
            .split('-')
            .nth(2)
            .and_then(|value| value.parse::<usize>().ok())
            .and_then(|value| value.checked_sub(1))
            .ok_or(StatusCode::BAD_REQUEST)?;
        store
            .portfolio_evaluations(&ids, Some(record), true, false, |evaluation| {
                exact_grype = (evaluation.provider == "grype").then_some(evaluation);
                false
            })
            .await
            .map_err(stored)?;
        exact_grype
            .as_ref()
            .and_then(|evaluation| read_report(evaluation.report.as_deref()?).ok())
            .and_then(|report| {
                report
                    .findings
                    .get(index)
                    .map(|item| PackageIdentity::grype(&item.artifact).0)
            })
    }
    .ok_or(StatusCode::NOT_FOUND)?;
    let now = crate::runtime::unix_seconds().map_err(stored)?;
    let projects = store.portfolio_projects(Some(&ids)).await.map_err(stored)?;
    let mut findings = read_projection(
        store,
        &ids,
        &projects,
        now,
        Some("detail"),
        FindingScope::Detail(&package),
    )
    .await
    .map_err(stored)?;
    if !findings
        .records
        .iter()
        .any(|item| item.row.as_ref().is_some_and(|row| row.id == query.id))
        && let Some(evaluation) = exact_grype.as_ref()
        && let Some(report) = evaluation.report.as_deref()
    {
        findings.add_grype(
            evaluation,
            report,
            &projects,
            &BTreeSet::new(),
            &mut BTreeMap::new(),
        );
    }
    let partial = findings.partial_reasons.clone();
    let row = findings
        .inventory_detail(&query.id)
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(
        json!({"row":row, "limited":!partial.is_empty(), "partial_reasons":partial}),
    ))
}

pub(super) async fn project_assessments(
    store: AdvisoryStore<'_>,
    rows: &mut [Row],
    projects: &[Project],
    now: i64,
    scoped: bool,
) -> anyhow::Result<bool> {
    if rows.is_empty() {
        return Ok(false);
    }
    let ids: Vec<_> = rows.iter().filter_map(|row| row.target_id).collect();
    let last_assessments: BTreeMap<_, _> = store
        .portfolio_last_assessments(&ids)
        .await?
        .into_iter()
        .collect();
    let mut findings = read_projection(
        store,
        &ids,
        projects,
        now,
        None,
        FindingScope::ProjectHealth,
    )
    .await?;
    let mut summaries = findings.project_assessments.take().unwrap_or_default();
    for (index, _) in findings.distinct() {
        let record = &findings.records[index];
        if record.current {
            let summary = summaries.entry(record.target).or_default();
            summary.critical += usize::from(record.severity == Severity::Critical);
            summary.high += usize::from(record.severity == Severity::High);
        }
    }
    for row in rows {
        let Some(project) = projects
            .iter()
            .find(|project| Some(project.id) == row.target_id)
        else {
            continue;
        };
        let summary = summaries.remove(&project.id).unwrap_or_default();
        let last_success = last_assessments.get(&project.id).copied();
        let providers = &summary.providers;
        let (inventory_freshness, inventory_issue) =
            crate::doctor::readiness::inventory(project.observation, project.refreshed_at, now);
        let freshness = if last_success.is_none() {
            "unavailable"
        } else if providers.is_empty()
            || inventory_freshness == "stale"
            || providers
                .values()
                .any(|check| check["freshness"] == "stale")
        {
            "outdated"
        } else if inventory_freshness != "current"
            || providers
                .values()
                .any(|check| check["freshness"] != "current")
        {
            "unavailable"
        } else {
            "current"
        };
        let schedule = &project.schedule;
        let missing_provider = !scoped
            && schedule.enabled == Some(true)
            && ((schedule.evaluate_osv == Some(true) && !providers.contains_key("OSV"))
                || (schedule.scan_grype == Some(true) && !providers.contains_key("grype")));
        let enough_evidence = !findings.limited
            && !providers.is_empty()
            && !missing_provider
            && providers.values().all(|check| check["healthy"] == true);
        let failure_is_latest = !scoped
            && schedule.consecutive_failures.unwrap_or_default() > 0
            && schedule
                .last_failed_at
                .is_some_and(|failed| last_success.is_none_or(|success| failed >= success));
        let (status, reason) = if failure_is_latest {
            ("failed", Some("The latest scheduled run failed."))
        } else if findings.limited {
            (
                "incomplete",
                Some(
                    "The available assessment evidence exceeded review limits or could not be read.",
                ),
            )
        } else if project.observation.is_none() {
            ("unavailable", Some("No software inventory is saved."))
        } else if providers.is_empty() {
            if last_success.is_some() {
                (
                    "outdated",
                    Some("The selected inventory has no current saved assessment."),
                )
            } else {
                ("unavailable", Some("No successful assessment is saved."))
            }
        } else if missing_provider {
            (
                "incomplete",
                Some("A scheduled provider has no assessment for the selected inventory."),
            )
        } else if let Some(check) = providers
            .values()
            .filter(|check| check["healthy"] != true)
            .min_by_key(|check| check["freshness"] != "stale")
        {
            let status = if check["freshness"] == "stale" {
                "outdated"
            } else {
                "incomplete"
            };
            (status, check["reason"].as_str())
        } else if let Some(issue) = inventory_issue {
            (
                if freshness == "outdated" {
                    "outdated"
                } else {
                    "incomplete"
                },
                Some(issue.reason),
            )
        } else {
            ("current", None)
        };
        let deployed = providers
            .values()
            .any(|check| check["context"] == "deployed");
        let observed_count = |count, complete| (count > 0 || complete).then_some(count);
        let priority_complete =
            enough_evidence && !summary.priority_incomplete && summary.risk.priority_assessed > 0;
        row.details["assessment"] = json!({
            "status": status,
            "freshness": freshness,
            "reason": reason,
            "last_success": last_success.and_then(date),
            "providers": providers,
            "partial": !enough_evidence,
            "critical": observed_count(summary.critical, enough_evidence),
            "high": observed_count(summary.high, enough_evidence),
            "p0": observed_count(summary.risk.p0, priority_complete),
            "p1": observed_count(summary.risk.p1, priority_complete),
            "deployment_assessed": deployed,
            "confirmed_deployment": observed_count(summary.risk.confirmed_deployment, deployed && enough_evidence),
        });
    }
    Ok(findings.limited)
}

enum FindingScope<'a> {
    All,
    Current(CurrentProjection),
    ProjectHealth,
    Detail(&'a PackageIdentity),
}

async fn read_projection(
    store: AdvisoryStore<'_>,
    ids: &[i64],
    projects: &[Project],
    now: i64,
    filter: Option<&str>,
    scope: FindingScope<'_>,
) -> anyhow::Result<Findings> {
    let project_health = matches!(scope, FindingScope::ProjectHealth);
    let selected_only = matches!(
        scope,
        FindingScope::Current(_) | FindingScope::ProjectHealth
    );
    let detail_package = match scope {
        FindingScope::Detail(package) => Some(package),
        _ => None,
    };
    let mut findings = Findings::new(now, filter);
    findings.paged = !project_health;
    findings.remediation_groups = matches!(
        scope,
        FindingScope::Current(CurrentProjection::RemediationGroups)
    );
    findings.detail_package = detail_package.cloned();
    findings.project_assessments = project_health.then(BTreeMap::new);
    let mut budget = Budget::new(BYTE_LIMIT);
    let mut osv_evidence = BTreeMap::new();
    let mut osv_advisories = 0;
    let mut grype_evidence = BTreeMap::new();
    let mut aliases = BTreeMap::new();
    let mut occurrences = Vec::new();
    if project_health {
        occurrences = store
            .portfolio_occurrences(ids, OCCURRENCE_LIMIT, true)
            .await?;
        if occurrences.len() > OCCURRENCE_LIMIT {
            findings.mark_partial("tracked_finding_limit");
            occurrences.truncate(OCCURRENCE_LIMIT);
        }
    } else {
        let page_size = if findings.remediation_groups {
            2048
        } else {
            512
        };
        let include_exceptions = filter.is_some() && !findings.remediation_groups;
        let mut before = None;
        loop {
            let mut rows = store
                .portfolio_occurrence_page(
                    ids,
                    page_size,
                    selected_only,
                    before,
                    include_exceptions.then_some(now),
                )
                .await?;
            before = rows.last().map(|row| row.id);
            let complete = rows.len() < page_size;
            if let Some(package) = detail_package {
                rows.retain(|row| PackageIdentity::purl(&row.purl) == *package);
            }
            occurrences.append(&mut rows);
            if complete {
                break;
            }
        }
    }
    let occurrence_keys: BTreeSet<_> = occurrences
        .iter()
        .filter(|occurrence| occurrence.provider == "grype")
        .map(|occurrence| {
            (
                occurrence.last_scan,
                occurrence.advisory.as_str(),
                occurrence.purl.as_str(),
            )
        })
        .collect();
    let occurrence_assessments: BTreeSet<_> = occurrences
        .iter()
        .filter(|occurrence| occurrence.provider == "OSV")
        .map(|occurrence| occurrence.last_evaluation)
        .collect();
    let mut visit = |evaluation: Evaluation| {
        let Some(ref report) = evaluation.report else {
            return true;
        };
        let bytes = report
            .len()
            .saturating_add(evaluation.osv_matches.as_ref().map_or(0, Vec::len))
            .saturating_add(evaluation.grype_assessment.as_ref().map_or(0, Vec::len));
        if project_health && !budget.take(bytes) {
            return false;
        }
        if bytes > BYTE_LIMIT {
            findings.mark_partial("evaluation_size_limit");
            return true;
        }
        if let Some(projects) = &mut findings.project_assessments
            && evaluation.current
            && let Some(checked_at) = chrono::DateTime::from_timestamp(now, 0)
        {
            let project = projects.entry(evaluation.target).or_default();
            let (scan, assessment) = if evaluation.provider == "OSV" {
                (
                    evaluation.osv_matches.as_deref().unwrap_or_default(),
                    Some(report.as_slice()),
                )
            } else {
                (report.as_slice(), evaluation.grype_assessment.as_deref())
            };
            let mut check = json!({});
            let healthy = assessment_health(
                evaluation.scan,
                Some(evaluation.scanned_at),
                scan,
                assessment,
                &evaluation.provider,
                checked_at,
                &mut check,
            );
            project.providers.insert(
                evaluation.provider.clone(),
                json!({
                    "healthy": healthy,
                    "evaluated_at": date(evaluation.date),
                    "context": evaluation.context,
                    "freshness": check["scan_freshness"],
                    "reason": check["reason"],
                    "action": check["action"],
                }),
            );
        }
        match evaluation.provider.as_str() {
            "grype"
                if selected_only
                    && !evaluation.current
                    && !occurrence_keys
                        .iter()
                        .any(|(scan, _, _)| *scan == evaluation.scan) =>
            {
                true
            }
            "grype" => findings.add_grype(
                &evaluation,
                report,
                projects,
                &occurrence_keys,
                &mut grype_evidence,
            ),
            "OSV" => {
                if let Ok(report) = serde_json::from_slice::<OsvReport>(report) {
                    let assessed_at = report.observed_at_unix_seconds.unwrap_or(evaluation.date);
                    let mut advisories = BTreeMap::new();
                    for entry in report.advisories {
                        if project_health && osv_advisories == ROW_LIMIT {
                            findings.mark_partial("finding_row_limit");
                            return false;
                        }
                        osv_advisories += 1;
                        advisories.insert(entry.advisory.id.clone(), entry);
                    }
                    let mut matches = match evaluation
                        .osv_matches
                        .as_deref()
                        .map(serde_json::from_slice::<OsvScan>)
                        .transpose()
                    {
                        Ok(matches) => {
                            matches.map_or_else(Vec::new, |scan| scan.provider_report.findings)
                        }
                        Err(_) => {
                            findings.mark_partial("unreadable_finding_evidence");
                            Vec::new()
                        }
                    };
                    if let Some(package) = detail_package {
                        matches.retain(|record| PackageIdentity::purl(&record.purl) == *package);
                    }
                    for matched in &matches {
                        if let Some(entry) = advisories.get(&matched.id)
                            && entry
                                .advisory
                                .withdrawn_at(assessed_at)
                                .is_ok_and(|withdrawn| !withdrawn)
                            && entry
                                .advisory
                                .modified
                                .as_deref()
                                .is_none_or(|revision| revision == matched.modified)
                        {
                            remember_aliases(
                                &mut aliases,
                                &evaluation,
                                &matched.purl,
                                &entry.advisory,
                            );
                        }
                    }
                    let revisions = if evaluation.current_inventory {
                        matches
                            .iter()
                            .map(|matched| {
                                (
                                    (matched.id.clone(), matched.purl.clone()),
                                    matched.modified.clone(),
                                )
                            })
                            .collect()
                    } else {
                        BTreeMap::new()
                    };
                    if evaluation.current {
                        findings.record_assessment(&evaluation);
                    } else if !selected_only
                        && !findings.add_historical_osv(
                            &evaluation,
                            projects,
                            &advisories,
                            assessed_at,
                            matches,
                        )
                    {
                        return false;
                    }
                    if occurrence_assessments.contains(&evaluation.id) {
                        osv_evidence.insert(
                            evaluation.id,
                            OsvEvidence {
                                advisories,
                                scopes: report.dependency_scopes,
                                applicability: report.dependency_applicability,
                                revisions,
                                current: evaluation.current,
                            },
                        );
                    }
                } else {
                    findings.mark_partial("unreadable_finding_evidence");
                }
                true
            }
            _ => true,
        }
    };
    if project_health {
        store
            .portfolio_evaluations(ids, None, true, true, &mut visit)
            .await?;
    } else {
        let mut before = i64::MAX;
        while let Some(next) = store
            .portfolio_evaluation_page(ids, None, true, selected_only, Some(before), &mut visit)
            .await?
        {
            before = next;
        }
    }
    findings.groups = None;
    if budget.rows > RECORD_LIMIT {
        findings.mark_partial("evaluation_count_limit");
    }
    if budget.bytes > BYTE_LIMIT {
        findings.mark_partial("evaluation_size_limit");
    }
    drop(occurrence_keys);
    for occurrence in occurrences {
        let package = PackageIdentity::purl(&occurrence.purl);
        let grype_match = (occurrence.provider == "grype")
            .then(|| {
                grype_evidence.get(&(
                    occurrence.last_scan,
                    occurrence.advisory.clone(),
                    occurrence.purl.clone(),
                ))
            })
            .flatten();
        let osv = (occurrence.provider == "OSV")
            .then(|| osv_evidence.get(&occurrence.last_evaluation))
            .flatten();
        let osv_entry = osv.and_then(|evidence| evidence.advisories.get(&occurrence.advisory));
        let scope = osv
            .and_then(|evidence| evidence.scopes.get(&occurrence.purl))
            .copied()
            .unwrap_or_default();
        let applicability = osv
            .and_then(|evidence| evidence.applicability.get(&occurrence.purl))
            .copied();
        let severity = match occurrence.provider.as_str() {
            "grype" => grype_match.map_or(Severity::Unknown, |evidence| evidence.severity),
            "OSV" => osv_entry.map_or(Severity::Unknown, |entry| {
                entry.advisory.severity_for(&occurrence.purl)
            }),
            _ => Severity::Unknown,
        };
        let earlier = occurrence.state == "observed"
            && occurrence.selected_observation
            && occurrence.classification == "historical_match";
        let current = occurrence.classification == "observed_on_selection" || earlier;
        let fixture_location = grype_match.is_some_and(|evidence| !evidence.has_non_fixture_match);
        let confirmed = current
            && !earlier
            && !fixture_location
            && occurrence.context == "deployed"
            && !matches!(
                applicability,
                Some(Applicability::InactiveTestData | Applicability::DevelopmentOrBuild)
            )
            && !matches!(
                scope,
                DependencyScope::DevelopmentOnly | DependencyScope::Excluded
            );
        let decision = current
            .then(|| {
                crate::priority::saved_decision(&osv_entry?.assessment, &occurrence.purl, scope)
            })
            .flatten();
        let current_priority = decision
            .as_ref()
            .filter(|_| !earlier && osv.is_some_and(|evidence| evidence.current))
            .map(|decision| decision.priority.as_str());
        if filter.is_none() {
            findings.first_assessments.push(occurrence.date);
            if let Some(projects) = &mut findings.project_assessments {
                let summary = projects.entry(occurrence.target).or_default();
                summary.risk.observe(current_priority, confirmed);
                summary.priority_incomplete |= current
                    && occurrence.provider == "OSV"
                    && !matches!(current_priority, Some("p0" | "p1" | "below_threshold"));
            } else {
                findings.risk.counts.observe(current_priority, confirmed);
            }
            if let Some(decision) = decision.as_ref().filter(|_| {
                findings.project_assessments.is_none()
                    && matches!(current_priority, Some("p0" | "p1"))
            }) && let Some(project) = projects
                .iter()
                .find(|project| project.id == occurrence.target)
            {
                findings.risk.priorities.push(PriorityFinding {
                    target_id: occurrence.target,
                    target_name: crate::grype_triage::project_name(&project.name),
                    id: format!("occurrence-{}", occurrence.id),
                    title: occurrence.advisory.clone(),
                    priority: decision.priority.clone(),
                    action: decision.action,
                    reason: decision.reason.clone(),
                    first_evaluated_at: occurrence.date,
                });
                findings.risk.keep_top_priorities();
            }
        }
        let row = if findings.include_rows && (!findings.remediation_groups || current) {
            let title = osv_entry
                .and_then(|entry| entry.advisory.summary.as_deref())
                .and_then(advisory_summary);
            let exploitation = osv_entry
                .filter(|_| !findings.remediation_groups)
                .and_then(|entry| {
                    crate::priority::saved_assessment(&entry.assessment, &occurrence.purl)
                })
                .and_then(|assessment| {
                    if assessment["reason"] == crate::priority::KEV_REASON {
                        Some("known")
                    } else {
                        assessment["missing_signals"]
                            .as_array()
                            .filter(|missing| !missing.iter().any(|signal| signal == "kev"))
                            .map(|_| "not_listed")
                    }
                });
            let fixed_version = (|| {
                if findings.remediation_groups {
                    return None;
                }
                let advisory = &osv_entry?.advisory;
                let revision = osv?
                    .revisions
                    .get(&(occurrence.advisory.clone(), occurrence.purl.clone()))?;
                if advisory.modified.as_ref() != Some(revision) {
                    return None;
                }
                let package = occurrence.purl.parse::<PackageUrl>().ok()?;
                crate::osv::saved_published_fix(
                    &json!({"published_fixes":advisory.published_fixes}),
                    &package,
                )
                .map(str::to_owned)
            })();
            let mut filters = vec!["occurrence", period(current)];
            filters.push(severity_filter(severity, current));
            if let Some(filter) = match current_priority {
                Some("p0") => Some("priority-p0"),
                Some("p1") => Some("priority-p1"),
                _ => None,
            } {
                filters.push(filter);
            }
            if current {
                filters.push(if confirmed {
                    "deployment-confirmed"
                } else {
                    "deployment-potential"
                });
            }
            let status = match occurrence.classification.as_str() {
                "observed_on_selection" if confirmed => "Confirmed deployment exposure",
                "observed_on_selection"
                    if applicability == Some(Applicability::InactiveTestData) =>
                {
                    "Inactive test data"
                }
                "observed_on_selection" if fixture_location => "Test fixture location reported",
                "observed_on_selection" if scope == DependencyScope::DevelopmentOnly => {
                    "Development dependency match"
                }
                "observed_on_selection" if scope == DependencyScope::Excluded => {
                    "Excluded dependency match"
                }
                "observed_on_selection" => "Potential deployment exposure",
                "verified_resolved" => "Verified remediation",
                "withdrawn" => "Advisory withdrawn",
                "not_observed" => "No longer observed",
                "historical_match" if earlier => "Open finding with earlier assessment",
                _ => "Historical match",
            };
            if let Some(evidence) = grype_match {
                for &index in &evidence.records {
                    if findings.records[index].exact_selector.as_deref() != Some(&occurrence.purl) {
                        continue;
                    }
                    let raw = findings.records[index].row.as_mut().unwrap();
                    if raw.details["scan"] != occurrence.last_scan {
                        continue;
                    }
                    raw.details["occurrence"] = json!(occurrence.id);
                    if current && raw.details["fixture_location_reported"] != true {
                        raw.status = status;
                        raw.details["exposure"] = json!(status);
                        raw.details["confirmed_deployment"] = json!(confirmed);
                        raw.filters
                            .retain(|filter| *filter != "deployment-potential");
                    }
                }
            }
            Some(Row {
            id: format!("occurrence-{}", occurrence.id),
            title: title.unwrap_or(&occurrence.advisory).to_owned(),
            description: format!("{} · {}", occurrence.purl, severity.label()),
            kind: "Tracked occurrence",
            status,
            date: date(occurrence.date),
            target_id: None,
            target_name: None,
            details: if findings.remediation_groups { json!({
                "advisory":occurrence.advisory, "purl":occurrence.purl,
                "severity":severity, "advisory_title":title, "priority":current_priority,
                "verified":occurrence.verified, "reopened":occurrence.reopened,
                "assessment_current":if earlier { Some(false) } else { osv.map(|evidence| evidence.current) },
                "current":current, "confirmed_deployment":confirmed,
            }) } else { json!({"occurrence":occurrence.id,"advisory":occurrence.advisory,
                "purl":occurrence.purl,"provider":occurrence.provider,
                "severity":severity, "state":occurrence.state,"context":occurrence.context,
                "advisory_title":title,"priority":current_priority,
                "verified":occurrence.verified,"reopened":occurrence.reopened,
                "active_exception_id":occurrence.active_exception_id,"exploitation":exploitation,
                "classification":occurrence.classification,
                "dependency_scope":(occurrence.provider == "OSV").then_some(scope),
                "applicability":applicability,
                "decision":decision,"fixed_version":fixed_version,
                "missing_priority_signals":decision.as_ref().and_then(|value| value.missing_signals.as_deref()),
                "assessment_current":if earlier { Some(false) } else { osv.map(|evidence| evidence.current) },
                "current":current,"confirmed_deployment":confirmed,"exposure":status,
                "first_seen":date(occurrence.first_seen),"last_seen":date(occurrence.last_seen),
                "first_evaluated_at":date(occurrence.date),"last_evaluated_at":date(occurrence.last_evaluated_at),
                "first_evaluation":occurrence.first_evaluation,"evaluation":occurrence.last_evaluation,
                "state_evaluation":occurrence.state_evaluation,"scan":occurrence.last_scan,
                "observation":occurrence.observation}) },
            filters,
        }
        .for_project(occurrence.target, projects))
        } else {
            None
        };
        findings.records.push(Finding {
            row,
            target: occurrence.target,
            provider_match: false,
            assessment_current: !earlier && osv.is_none_or(|evidence| evidence.current),
            advisory: occurrence.advisory,
            package,
            severity,
            current,
            recorded: occurrence.first_seen,
            count_finding: (earlier || occurrence.provider != "grype")
                && occurrence.state != "withdrawn",
            observation: occurrence.observation,
            aliasable: occurrence.provider == "OSV" && occurrence.state != "withdrawn",
            first_recorded: occurrence.first_seen,
            source_records: 1,
            extra_evidence: Vec::new(),
            exact_selector: None,
        });
    }
    findings.finish(&aliases);
    Ok(findings)
}

fn remember_aliases(
    aliases: &mut Aliases,
    evaluation: &Evaluation,
    purl: &str,
    advisory: &OsvAdvisory,
) {
    use crate::providers::is_cross_provider_id;
    let Some(display) = crate::providers::single_advisory_identity(
        &advisory.id,
        advisory.aliases.iter().map(String::as_str),
    ) else {
        return;
    };
    let package = PackageIdentity::purl(purl);
    for alias in std::iter::once(&advisory.id).chain(
        advisory
            .aliases
            .iter()
            .filter(|alias| is_cross_provider_id(alias)),
    ) {
        // Review data may associate more than one CVE with a single provider bulletin.
        if crate::providers::is_cve(alias) && alias != display {
            continue;
        }
        aliases
            .entry((
                evaluation.observation,
                evaluation.current,
                package.clone(),
                alias.clone(),
            ))
            .and_modify(|current| {
                if current.as_deref() != Some(display) {
                    *current = None;
                }
            })
            .or_insert_with(|| Some(display.to_owned()));
    }
}

pub(super) struct EvaluationRecords {
    pub rows: Vec<Row>,
    pub coverage: Option<Value>,
    pub metadata: Option<Value>,
    pub total: usize,
    pub page: usize,
    pub pages: usize,
}

pub(super) fn evaluation_records(
    evaluation: &Evaluation,
    report: &[u8],
    advisory_filter: Option<&str>,
    requested_page: usize,
    summary: bool,
) -> anyhow::Result<EvaluationRecords> {
    let mut view = EvaluationRecords {
        rows: vec![],
        coverage: None,
        metadata: None,
        total: 0,
        page: 1,
        pages: 1,
    };
    let page_size = if summary { 0 } else { PAGE_SIZE };
    if evaluation.provider == "grype" {
        let report = read_report(report)?;
        view.coverage = Some(serde_json::to_value(report.coverage)?);
        view.metadata = Some(json!({
            "version":report.provider_version,"database":report.database,"distro":report.distro
        }));
        let matches = report.findings.iter().enumerate().filter(|(index, item)| {
            advisory_filter.is_none_or(|advisory| {
                item.vulnerability.id == advisory
                    || (advisory.starts_with("match-")
                        && format!("match-{}", index + 1) == advisory)
            })
        });
        view.total = matches.clone().count();
        view.pages = view.total.div_ceil(PAGE_SIZE).max(1);
        view.page = requested_page.min(view.pages);
        view.rows = matches
            .skip((view.page - 1) * PAGE_SIZE)
            .take(page_size)
            .map(|(index, item)| {
                let severity = Severity::from_report(&item.vulnerability.severity);
                Row {
                    id: format!("match-{}", index + 1),
                    title: item.vulnerability.id.clone(),
                    description: format!("{} {}", item.artifact.name, item.artifact.version),
                    kind: "Grype provider match",
                    status: severity.label(),
                    target_id: None,
                    target_name: None,
                    date: None,
                    filters: vec![],
                    details: json!({"severity":severity,"finding":index+1,"purl":item.artifact.purl,
                        "vulnerability_id":format!("grype-{}-{}",evaluation.id,index+1),
                    "namespace":item.vulnerability.namespace,"fix":item.vulnerability.fix,
                    "version":item.artifact.version,"match_types":item.match_types}),
                }
            })
            .collect();
        return Ok(view);
    }
    if evaluation.provider != "OSV" {
        return Ok(view);
    }
    let report: OsvReport = serde_json::from_slice(report)?;
    let assessed_at = report.observed_at_unix_seconds.unwrap_or(evaluation.date);
    let matches = report.advisories.iter().filter(|entry| {
        advisory_filter.is_none_or(|advisory| {
            advisory == entry.advisory.id || entry.display_id.as_deref() == Some(advisory)
        })
    });
    view.total = matches.clone().count();
    view.pages = view.total.div_ceil(PAGE_SIZE).max(1);
    view.page = requested_page.min(view.pages);
    view.coverage = report.match_coverage;
    if summary {
        return Ok(view);
    }
    let matches: Vec<_> = matches
        .skip((view.page - 1) * PAGE_SIZE)
        .take(page_size)
        .collect();
    let wanted: BTreeSet<_> = matches
        .iter()
        .map(|entry| entry.advisory.id.as_str())
        .collect();
    let mut matched = BTreeMap::<String, Vec<crate::providers::Finding>>::new();
    if let Some(scan) = &evaluation.osv_matches {
        for entry in serde_json::from_slice::<OsvScan>(scan)?
            .provider_report
            .findings
        {
            if wanted.contains(entry.id.as_str()) {
                matched.entry(entry.id.clone()).or_default().push(entry);
            }
        }
    }
    view.rows = matches
        .into_iter()
        .map(|entry| {
            let advisory = &entry.advisory;
            let withdrawn = advisory.withdrawn_at(assessed_at)?;
            let severity = cvss_severity(&advisory.severity);
            let package_severity: BTreeMap<_, _> = advisory
                .package_severity
                .iter()
                .map(|(package, scores)| (package, cvss_severity(scores)))
                .collect();
            let matched_packages: Vec<_> = matched
                .remove(&advisory.id)
                .into_iter()
                .flatten()
                .map(|matched| {
                    let scope = report.dependency_scopes.get(&matched.purl).copied().unwrap_or_default();
                    let decision = crate::priority::saved_decision(&entry.assessment, &matched.purl, scope);
                    let historical_id = (!evaluation.current)
                        .then(|| format!("osv-{}-{}-{}",evaluation.id,matched.id,matched.purl));
                    json!({"purl":matched.purl,"modified":matched.modified,
                        "applicability":report.dependency_applicability.get(&matched.purl),
                        "severity":advisory.severity_for(&matched.purl),"dependency_scope":scope,"decision":decision,
                        "vulnerability_id":historical_id,
                        "missing_priority_signals":decision.as_ref().and_then(|value| value.missing_signals.as_deref())})
                })
                .collect();
            Ok(Row {
                id: advisory.id.clone(),
                title: entry
                    .display_id
                    .clone()
                    .unwrap_or_else(|| advisory.id.clone()),
                description: "Advisory evaluated by OSV".into(),
                kind: "OSV advisory",
                status: if withdrawn { "Advisory withdrawn" } else { severity.label() },
                target_id: None,
                target_name: None,
                date: None,
                filters: vec![],
                details: json!({"advisory":advisory.id,"aliases":advisory.aliases,"severity":severity,
                    "published":advisory.published,"modified":advisory.modified,"withdrawn_at":advisory.withdrawn,
                    "package_severity":package_severity,"published_fixes":advisory.published_fixes,
                    "matched_packages":matched_packages}),
            })
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        InventoryContext, InventoryOrigin, Store,
        lifecycle::{EvaluationEvidence, OccurrenceUpdate},
    };

    #[test]
    fn finding_identity_groups_registry_spellings_and_keeps_qualified_packages() {
        let common = PackageIdentity::purl("pkg:pypi/fixture.lib@1.0.0");
        assert!(common == PackageIdentity::purl("pkg:pypi/fixture-lib@1.0.0"));
        assert!(common != PackageIdentity::purl("pkg:pypi/fixture-lib@2.0.0"));
        assert!(
            common
                != PackageIdentity::purl(
                    "pkg:pypi/fixture-lib@1.0.0?repository_url=https://example.test/fork"
                )
        );
    }

    #[test]
    fn rediscovering_an_advisory_does_not_reset_its_first_seen_date() {
        let now = 10 * DAY;
        let mut findings = Findings::new(now, Some("new"));
        for (advisory, recorded, current, count_finding) in [
            ("old", now, true, true),
            ("old", now - 8 * DAY, false, true),
            ("old", now, true, false),
            ("new", now - DAY, true, true),
        ] {
            let severity = Severity::Critical;
            assert!(
                findings
                    .add(
                        Finding {
                            row: Some(Row {
                                id: advisory.into(),
                                title: advisory.into(),
                                description: String::new(),
                                kind: "Evidence",
                                status: "Recorded",
                                target_id: Some(1),
                                target_name: None,
                                date: date(recorded),
                                filters: vec![period(current)],
                                details: json!({}),
                            }),
                            target: 1,
                            provider_match: false,
                            assessment_current: true,
                            advisory: advisory.into(),
                            package: PackageIdentity::purl("pkg:npm/example@1.0.0"),
                            recorded,
                            severity,
                            current,
                            count_finding,
                            observation: 1,
                            aliasable: false,
                            first_recorded: recorded,
                            source_records: 1,
                            extra_evidence: Vec::new(),
                            exact_selector: None,
                        },
                        false
                    )
                    .is_some()
            );
        }
        findings.finish(&BTreeMap::new());
        let summary = findings.summary();
        assert_eq!(summary["current_critical"], 2);
        assert_eq!(summary["historical_critical"], 1);
        assert_eq!(summary["distinct_advisories"], 2);
        assert_eq!(summary["new_vulnerabilities"], 1);
        let new = findings.dataset("new");
        assert_eq!(new.rows.len(), 1);
        assert_eq!(new.rows[0].title, "new");
    }

    #[test]
    fn saved_reports_keep_complete_totals_after_repeated_matches_exceed_the_raw_limit() {
        let now = 30 * DAY;
        let package = PackageIdentity::purl("pkg:npm/example@1.0.0");
        let finding = |observation, recorded, severity, current| Finding {
            row: None,
            target: 1,
            provider_match: true,
            assessment_current: true,
            advisory: "CVE-fixture".into(),
            package: package.clone(),
            recorded,
            severity,
            current,
            count_finding: true,
            observation,
            aliasable: true,
            first_recorded: recorded,
            source_records: 1,
            extra_evidence: Vec::new(),
            exact_selector: None,
        };
        let mut overview = Findings::new(now, None);
        let mut raw = Findings::new(now, Some("provider-match"));
        for index in 0..=ROW_LIMIT {
            let (recorded, severity) = if index == ROW_LIMIT {
                (now - 8 * DAY, Severity::Critical)
            } else {
                (now - DAY, Severity::High)
            };
            let observation = index as i64;
            assert!(
                overview
                    .add(finding(observation, recorded, severity, false), false)
                    .is_some()
            );
            assert_eq!(
                raw.add(finding(observation, recorded, severity, false), false)
                    .is_some(),
                index < ROW_LIMIT
            );
        }
        assert!(
            overview
                .add(finding(1, now, Severity::Medium, true), false)
                .is_some()
        );
        overview.finish(&Aliases::new());
        let summary = overview.summary();
        assert!(!overview.limited);
        assert_eq!(overview.records.len(), 2);
        assert_eq!(summary["provider_matches"], ROW_LIMIT + 2);
        assert_eq!(summary["historical_critical"], 1);
        assert_eq!(summary["current_medium"], 1);
        assert_eq!(summary["new_vulnerabilities"], 0);
        assert!(raw.limited);
        assert_eq!(raw.records.len(), ROW_LIMIT);

        let mut correlated = Findings::new(now, None);
        let aliases = Aliases::from([
            (
                (1, false, package.clone(), "CVE-fixture".into()),
                Some("CVE-first".into()),
            ),
            (
                (2, false, package.clone(), "CVE-fixture".into()),
                Some("CVE-second".into()),
            ),
        ]);
        for id in 1..=2 {
            assert!(
                correlated
                    .add(finding(id, now, Severity::High, false), true)
                    .is_some()
            );
        }
        correlated.finish(&aliases);
        assert_eq!(correlated.summary()["historical_high"], 2);
        assert_eq!(correlated.summary()["distinct_advisories"], 2);
    }

    #[tokio::test]
    async fn portfolio_counts_distinct_saved_findings_and_keeps_raw_match_links()
    -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let backing = Store::open(&directory.path().join("portfolio.db")).await?;
        let store = AdvisoryStore::from(&backing);
        let target = backing.add_target("app", "/srv/app", None).await?.id;
        let deployed = backing
            .import_inventory(
                target,
                b"fixture inventory",
                3,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        let purl = "pkg:npm/fixture@1.0.0";
        let fork = "pkg:npm/fixture@1.0.0?repository_url=https://example.test/fork";
        let osv_id = "GHSA-2222-3333-4444";
        let cve = "CVE-2026-111111";
        let osv = serde_json::to_vec(&json!({
            "provider_report":{"findings":[{"id":osv_id,"purl":purl,"modified":"2026-10-01T00:00:00Z"}]}
        }))?;
        let osv_evaluation = serde_json::to_vec(&json!({
            "advisories":[{"advisory":{"id":osv_id,"aliases":[cve],"severity":[{"score":3.0}],
                "package_severity":{"pkg:npm/fixture":[{"score":8.0}]}},"display_id":cve,
                "assessment":{"priority":"p1","reason":"matched approved deployment risk policy"}}]
        }))?;
        let occurrence = [OccurrenceUpdate {
            purl,
            advisory_id: osv_id,
            withdrawn: false,
        }];
        let grype_occurrence = [OccurrenceUpdate {
            purl,
            advisory_id: cve,
            withdrawn: false,
        }];
        for severity in ["Critical", "High", "High"] {
            let grype_matches = [purl, purl, "pkg:npm/fixture@2.0.0", fork].map(|package| json!({
                "vulnerability":{"id":cve,"namespace":"github:language:javascript","severity":severity,
                    "fix":{"state":"unknown","versions":[]}},
                "artifact":{"name":"fixture","version":package.split('@').nth(1).unwrap()
                    .split('?').next().unwrap(),"type":"npm","purl":package},
                "match_types":["exact-direct-match"]
            }));
            let grype = serde_json::to_vec(&json!({
                "status":"provider_report",
                "provider_report":{"provider":"grype","provider_version":"fixture",
                    "database":{"schema_version":"6","built":"2026-10-01T00:00:00Z"},
                    "coverage":{"inventory_components":3,"provider_matches":4,"provider_ignored_matches":0},
                    "findings":grype_matches}
            }))?;
            for (provider, scanned, evaluated, matches) in [
                (
                    "grype",
                    grype.as_slice(),
                    b"{}".as_slice(),
                    grype_occurrence.as_slice(),
                ),
                (
                    "OSV",
                    osv.as_slice(),
                    osv_evaluation.as_slice(),
                    occurrence.as_slice(),
                ),
            ] {
                backing.record_scan(&deployed, provider, scanned).await?;
                let scan = store.latest_scan(target, Some(provider)).await?.unwrap();
                store
                    .record_evaluation(
                        target,
                        &scan,
                        0,
                        evaluated,
                        EvaluationEvidence {
                            grype_rollbacks: &[],
                            matches,
                            queried_purls: None,
                            routing: None,
                        },
                        None,
                    )
                    .await?;
            }
        }
        let now = crate::runtime::unix_seconds()?;
        let projects = store.portfolio_projects(Some(&[target])).await?;
        let findings = read(store, &[target], &projects, now, Some("all")).await?;
        assert!(!findings.limited);
        let summary = findings.summary();
        let overview = read(store, &[target], &projects, now, None).await?;
        assert_eq!(overview.summary(), summary);
        let current = read_current(
            store,
            &[target],
            &projects,
            now,
            CurrentProjection::Inventory,
        )
        .await?;
        let current_summary = current.summary();
        for severity in Severity::LEVELS {
            let key = format!("current_{}", severity.label().to_ascii_lowercase());
            assert_eq!(current_summary[&key], summary[&key]);
        }
        assert_eq!(
            current
                .inventory_rows("inventory")
                .iter()
                .filter(|row| row.details["current"] == true)
                .count(),
            3
        );
        let grouped = read(store, &[target], &projects, now, Some("history")).await?;
        assert_eq!(grouped.summary(), summary);
        let grouped_history = grouped.dataset("historical-critical");
        assert!(grouped_history.rows.iter().any(|row| {
            row.details["correlated_evidence"]
                .as_array()
                .is_some_and(|records| records.len() > 1)
        }));
        assert_eq!(
            overview.unassessed_projects(&projects),
            findings.unassessed_projects(&projects)
        );
        assert!(overview.records.iter().all(|record| record.row.is_none()));
        assert_eq!(overview.assessments.len(), 1);
        assert_eq!(overview.first_assessments.len(), 2);
        assert_eq!(overview.risk.counts.confirmed_deployment, 2);
        assert_eq!(overview.risk.production_exposure, None);
        assert_eq!(overview.risk.counts.priority_assessed, 1);
        assert_eq!(overview.risk.counts.p1, 1);
        let unassessed = backing
            .add_target("Unassessed project", "fixture:unassessed", None)
            .await?;
        let project_rows = store
            .portfolio_projects(Some(&[target, unassessed.id]))
            .await?;
        let mut list =
            super::super::project_rows(&project_rows, now, false, &crate::Config::default());
        project_assessments(store, &mut list, &project_rows, now, false).await?;
        let selected = &list
            .iter()
            .find(|row| row.target_id == Some(target))
            .unwrap()
            .details["assessment"];
        assert_eq!(selected["high"], summary["current_high"]);
        assert!(selected["critical"].is_null());
        assert_eq!(selected["p1"], 1);
        assert_eq!(selected["confirmed_deployment"], 2);
        assert_eq!(selected["status"], "incomplete");
        assert!(selected["last_success"].is_string());
        let unknown = &list
            .iter()
            .find(|row| row.target_id == Some(unassessed.id))
            .unwrap()
            .details["assessment"];
        assert_eq!(unknown["status"], "unavailable");
        assert!(unknown["high"].is_null() && unknown["last_success"].is_null());
        let priority = &overview.risk.priorities[0];
        assert_eq!(priority.target_id, target);
        assert!(findings.records.iter().any(|record| {
            record
                .row
                .as_ref()
                .is_some_and(|row| row.id == priority.id && row.filters.contains(&"priority-p1"))
        }));
        assert_eq!(summary["current_high"], 3);
        assert_eq!(summary["historical_critical"], 3);
        assert_eq!(summary["historical_high"], 0);
        assert_eq!(summary["provider_matches"], 12);
        assert_eq!(summary["distinct_advisories"], 1);
        assert_eq!(summary["new_vulnerabilities"], 1);
        assert!(findings.records.iter().any(|record| {
            record.row.as_ref().unwrap().kind == "Historical OSV match"
                && record.severity == Severity::High
        }));
        assert!(findings.records.iter().any(|record| {
            record.row.as_ref().unwrap().kind == "Tracked occurrence"
                && record.row.as_ref().unwrap().details["provider"] == "grype"
                && record.severity == Severity::High
                && record.row.as_ref().unwrap().details["evaluation"]
                    != record.row.as_ref().unwrap().details["first_evaluation"]
        }));
        assert_eq!(
            findings
                .records
                .iter()
                .filter(|record| record
                    .row
                    .as_ref()
                    .unwrap()
                    .filters
                    .contains(&"deployment-confirmed"))
                .count(),
            2
        );
        assert_eq!(
            findings
                .records
                .iter()
                .filter(|record| record
                    .row
                    .as_ref()
                    .unwrap()
                    .filters
                    .contains(&"provider-match")
                    && record.row.as_ref().unwrap().details["finding"] == 4)
                .count(),
            3
        );
        assert_eq!(
            findings
                .records
                .iter()
                .filter(|record| {
                    record
                        .row
                        .as_ref()
                        .unwrap()
                        .filters
                        .contains(&"provider-match")
                        && record.row.as_ref().unwrap().details["confirmed_deployment"] == true
                        && record.row.as_ref().unwrap().details["occurrence"].is_number()
                        && !record
                            .row
                            .as_ref()
                            .unwrap()
                            .filters
                            .contains(&"deployment-potential")
                })
                .count(),
            2
        );
        let history = findings.dataset("historical-critical");
        assert_eq!(
            history
                .rows
                .iter()
                .filter(|row| row.filters.contains(&"historical-critical"))
                .count(),
            3
        );
        Ok(())
    }

    #[tokio::test]
    async fn osv_reassessment_preserves_previous_severity_and_withdrawal_evidence()
    -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let backing = Store::open(&directory.path().join("history.db")).await?;
        let store = AdvisoryStore::from(&backing);
        let target = backing.add_target("app", "/srv/app", None).await?.id;
        let inventory = backing
            .import_inventory(
                target,
                b"inventory",
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        let purl = "pkg:npm/history-fixture@1.0.0";
        let advisory_id = "FIXTURE-1";
        let scan = serde_json::to_vec(&json!({"provider_report":{"findings":[
            {"id":advisory_id,"purl":purl,"modified":"2026-10-01T00:00:00Z"}
        ]}}))?;
        backing.record_scan(&inventory, "OSV", &scan).await?;
        let scan = store.latest_scan(target, Some("OSV")).await?.unwrap();
        let mut previous = 0;
        for (score, withdrawal) in [(9.5, None), (8.5, Some("2026-10-02T00:00:00Z"))] {
            let report = serde_json::to_vec(&json!({"observed_at_unix_seconds":1_800_000_000i64,
                "advisories":[{"advisory":{"id":advisory_id,"withdrawn":withdrawal,
                "severity":[{"score":score}]}}]}))?;
            previous = store
                .record_evaluation(
                    target,
                    &scan,
                    previous,
                    &report,
                    EvaluationEvidence {
                        grype_rollbacks: &[],
                        matches: &[OccurrenceUpdate {
                            purl,
                            advisory_id,
                            withdrawn: withdrawal.is_some(),
                        }],
                        queried_purls: None,
                        routing: None,
                    },
                    None,
                )
                .await?;
        }
        let projects = store.portfolio_projects(Some(&[target])).await?;
        let findings = read(store, &[target], &projects, 1_800_000_000, Some("all")).await?;
        let counts = findings.summary();
        assert_eq!(counts["current_high"], 0);
        assert_eq!(counts["historical_high"], 0);
        assert_eq!(counts["historical_critical"], 1);
        let occurrence = findings
            .records
            .iter()
            .find(|row| {
                row.row.as_ref().unwrap().status == "Advisory withdrawn"
                    && row.row.as_ref().unwrap().kind == "Tracked occurrence"
            })
            .unwrap();
        assert_eq!(
            occurrence.row.as_ref().unwrap().details["first_seen"],
            occurrence.row.as_ref().unwrap().details["last_seen"]
        );
        assert_eq!(
            occurrence.row.as_ref().unwrap().details["evaluation"],
            previous
        );

        let mut evidence = None;
        store
            .portfolio_evaluations(&[target], Some(previous), true, false, |row| {
                evidence = Some(row);
                false
            })
            .await?;
        let evidence = evidence.unwrap();
        let rows = evaluation_records(
            &evidence,
            evidence.report.as_deref().unwrap(),
            None,
            1,
            false,
        )?
        .rows;
        assert_eq!(rows[0].status, "Advisory withdrawn");
        assert_eq!(rows[0].details["matched_packages"][0]["purl"], purl);
        assert_eq!(rows[0].details["matched_packages"][0]["severity"], "high");
        Ok(())
    }
}
