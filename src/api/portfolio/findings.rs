use std::collections::{BTreeMap, BTreeSet};

use packageurl::PackageUrl;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    grype_remediation::read_report,
    grype_triage::Severity,
    inventory::{Applicability, DependencyScope, classify_dependency_use},
    store::{
        advisory::AdvisoryStore,
        portfolio::{Evaluation, Project},
    },
};

use super::{BYTE_LIMIT, Budget, DAY, Dataset, ROW_LIMIT, Row, date, order_activity};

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
    first: BTreeMap<String, i64>,
    current_targets: BTreeSet<i64>,
    pub limited: bool,
    now: i64,
    include_rows: bool,
}

impl Findings {
    pub(super) fn unassessed_projects(&self, projects: &[Project]) -> Option<usize> {
        (!self.limited).then(|| {
            projects
                .iter()
                .filter(|project| !self.current_targets.contains(&project.id))
                .count()
        })
    }

    fn add(&mut self, finding: Finding) -> bool {
        if self.records.len() == ROW_LIMIT {
            self.limited = true;
            return false;
        }
        self.records.push(finding);
        true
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
                    if row.kind == "Tracked occurrence" {
                        row.title.clone_from(canonical);
                    }
                    row.details["correlated_advisory"] = json!(canonical);
                }
            }
            self.first
                .entry(record.advisory.clone())
                .and_modify(|recorded| *recorded = (*recorded).min(record.recorded))
                .or_insert(record.recorded);
        }
    }

    fn distinct(&self) -> impl Iterator<Item = (usize, Vec<usize>)> + '_ {
        let mut selected = BTreeMap::<_, (usize, Vec<usize>)>::new();
        for (index, record) in self
            .records
            .iter()
            .enumerate()
            .filter(|(_, row)| row.count_finding)
        {
            selected
                .entry((
                    record.current,
                    record.target,
                    record.advisory.as_str(),
                    &record.package,
                ))
                .and_modify(|(previous, evidence)| {
                    let other = &self.records[*previous];
                    if record.severity < other.severity
                        || (record.severity == other.severity && record.recorded > other.recorded)
                    {
                        *previous = index;
                    }
                    evidence.push(index);
                })
                .or_insert_with(|| (index, vec![index]));
        }
        selected.into_values()
    }

    fn new_advisory(&self, advisory: &str) -> bool {
        self.first.get(advisory).is_some_and(|recorded| {
            *recorded >= self.now.saturating_sub(7 * DAY) && *recorded <= self.now
        })
    }

    pub(super) fn summary(&self) -> Map<String, Value> {
        let mut counts = Map::new();
        let distinct: Vec<_> = self
            .distinct()
            .map(|(index, _)| &self.records[index])
            .collect();
        for (word, current) in [("current", true), ("historical", false)] {
            for severity in Severity::LEVELS {
                let total = distinct
                    .iter()
                    .filter(|record| record.severity == severity && record.current == current)
                    .count();
                counts.insert(
                    format!("{word}_{}", severity.label().to_ascii_lowercase()),
                    json!(total),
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
        counts.insert(
            "provider_matches".into(),
            json!(
                self.records
                    .iter()
                    .filter(|record| record.provider_match)
                    .count()
            ),
        );
        counts
    }

    pub(super) fn dataset(self, filter: &str) -> Dataset {
        let mut rows = Vec::new();
        if matches!(filter, "new" | "advisory") {
            let mut aggregates = BTreeMap::<String, (bool, usize, BTreeSet<i64>)>::new();
            for record in self
                .records
                .iter()
                .filter(|record| filter != "new" || self.new_advisory(&record.advisory))
            {
                let (current, matches, targets) =
                    aggregates.entry(record.advisory.clone()).or_default();
                *current |= record.current;
                *matches += 1;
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
        } else if matches!(filter, "current" | "history")
            || filter.starts_with("current-")
            || filter.starts_with("historical-")
        {
            let selected: BTreeMap<_, _> = self.distinct().collect();
            let mut references = BTreeMap::new();
            for (&index, evidence) in &selected {
                if evidence.len() > 1 {
                    references.insert(
                        index,
                        evidence
                            .iter()
                            .map(|&index| {
                                let row = self.records[index].row.as_ref().unwrap();
                                json!({
                                    "id": row.id,
                                    "provider": row.details["provider"],
                                    "advisory": row.details["advisory"],
                                    "severity": row.details["severity"],
                                    "evaluation": row.details["evaluation"],
                                    "scan": row.details["scan"],
                                    "finding": row.details["finding"],
                                })
                            })
                            .collect::<Vec<_>>(),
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
                        if let Some(evidence) = references.remove(&index) {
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

    fn add_grype(
        &mut self,
        evaluation: &Evaluation,
        report: &[u8],
        projects: &[Project],
        occurrence_evidence: &mut BTreeMap<(i64, String, String), GrypeOccurrenceEvidence>,
    ) -> bool {
        let Ok(report) = read_report(report) else {
            self.limited = true;
            return true;
        };
        if evaluation.current {
            self.current_targets.insert(evaluation.target);
        }
        for (index, item) in report.findings.into_iter().enumerate() {
            let (package, selector) = PackageIdentity::grype(&item.artifact);
            let severity = Severity::from_report(&item.vulnerability.severity);
            let exact = item.is_exact_direct_match();
            let aliasable = crate::grype_remediation::direct_application_selector(&item).is_some();
            let current = evaluation.current;
            let fixture_location = self.include_rows && {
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
            let advisory = item.vulnerability.id;
            let row = self.include_rows.then(|| {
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
            Row {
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
                details: json!({
                    "advisory":advisory, "purl":item.artifact.purl, "provider":"grype",
                    "evaluation":evaluation.id,"scan":evaluation.scan,"finding":index + 1,
                    "namespace":item.vulnerability.namespace,"version":item.artifact.version,
                    "severity":severity,"context":evaluation.context,"current":current,"exposure":exposure,
                    "fixture_location_reported":fixture_location,
                }),
                filters,
            }
            .for_project(evaluation.target, projects)
            });
            let record = self.records.len();
            if !self.add(Finding {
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
            }) {
                return false;
            }
            let saved = &self.records[record];
            if exact && let Some(selector) = selector {
                let evidence = occurrence_evidence
                    .entry((evaluation.scan, saved.advisory.clone(), selector))
                    .or_insert_with(|| GrypeOccurrenceEvidence {
                        severity,
                        records: Vec::new(),
                        has_non_fixture_match: false,
                    });
                evidence.severity = evidence.severity.min(severity);
                evidence.records.push(record);
                evidence.has_non_fixture_match |= !fixture_location;
            }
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
                self.limited = true;
                continue;
            };
            let advisory = &entry.advisory;
            let Ok(withdrawn) = advisory.withdrawn_at(assessed_at) else {
                self.limited = true;
                continue;
            };
            let severity = advisory.severity_for(&matched.purl);
            let row = self.include_rows.then(|| {
                let mut filters = vec![period(false)];
                filters.push(severity_filter(severity, false));
                Row {
                    id: format!("osv-{}-{}-{}", evaluation.id, matched.id, matched.purl),
                    title: matched.id.clone(),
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
                    "current":false,"withdrawn":withdrawn,"advisory_modified":advisory.modified}),
                    filters,
                }
                .for_project(evaluation.target, projects)
            });
            if !self.add(Finding {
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
            }) {
                return false;
            }
        }
        true
    }
}

fn period(current: bool) -> &'static str {
    if current { "current" } else { "history" }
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
    include_rows: bool,
) -> anyhow::Result<Findings> {
    let mut findings = Findings {
        records: Vec::new(),
        first: BTreeMap::new(),
        current_targets: BTreeSet::new(),
        limited: false,
        now,
        include_rows,
    };
    let mut budget = Budget::new(BYTE_LIMIT);
    let mut osv_evidence = BTreeMap::new();
    let mut osv_advisories = 0;
    let mut grype_evidence = BTreeMap::new();
    let mut aliases = BTreeMap::new();
    store
        .portfolio_evaluations(ids, None, true, |evaluation| {
            let Some(ref report) = evaluation.report else {
                return true;
            };
            if !budget.take(
                report
                    .len()
                    .saturating_add(evaluation.osv_matches.as_ref().map_or(0, Vec::len)),
            ) {
                return false;
            }
            match evaluation.provider.as_str() {
                "grype" => findings.add_grype(&evaluation, report, projects, &mut grype_evidence),
                "OSV" => {
                    if let Ok(report) = serde_json::from_slice::<OsvReport>(report) {
                        let assessed_at =
                            report.observed_at_unix_seconds.unwrap_or(evaluation.date);
                        let mut advisories = BTreeMap::new();
                        for entry in report.advisories {
                            if osv_advisories == ROW_LIMIT {
                                findings.limited = true;
                                return false;
                            }
                            osv_advisories += 1;
                            advisories.insert(entry.advisory.id.clone(), entry);
                        }
                        let matches = match evaluation
                            .osv_matches
                            .as_deref()
                            .map(serde_json::from_slice::<OsvScan>)
                            .transpose()
                        {
                            Ok(matches) => {
                                matches.map_or_else(Vec::new, |scan| scan.provider_report.findings)
                            }
                            Err(_) => {
                                findings.limited = true;
                                Vec::new()
                            }
                        };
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
                            findings.current_targets.insert(evaluation.target);
                        } else if !findings.add_historical_osv(
                            &evaluation,
                            projects,
                            &advisories,
                            assessed_at,
                            matches,
                        ) {
                            return false;
                        }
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
                    } else {
                        findings.limited = true;
                    }
                    true
                }
                _ => true,
            }
        })
        .await?;
    findings.limited |= budget.limited;
    let occurrences = store.portfolio_occurrences(ids, OCCURRENCE_LIMIT).await?;
    findings.limited |= occurrences.len() > OCCURRENCE_LIMIT;
    for occurrence in occurrences.into_iter().take(OCCURRENCE_LIMIT) {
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
        let row = if include_rows {
            let fixture_location =
                grype_match.is_some_and(|evidence| !evidence.has_non_fixture_match);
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
            let fixed_version = (|| {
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
                    let raw = findings.records[index].row.as_mut().unwrap();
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
            title: occurrence.advisory.clone(),
            description: format!("{} · {}", occurrence.purl, severity.label()),
            kind: "Tracked occurrence",
            status,
            date: date(occurrence.date),
            target_id: None,
            target_name: None,
            details: json!({"occurrence":occurrence.id,"advisory":occurrence.advisory,
                "purl":occurrence.purl,"provider":occurrence.provider,
                "severity":severity, "state":occurrence.state,"context":occurrence.context,
                "dependency_scope":(occurrence.provider == "OSV").then_some(scope),
                "applicability":applicability,
                "decision":decision,"fixed_version":fixed_version,
                "assessment_current":if earlier { Some(false) } else { osv.map(|evidence| evidence.current) },
                "current":current,"confirmed_deployment":confirmed,"exposure":status,
                "first_seen":date(occurrence.first_seen),"last_seen":date(occurrence.last_seen),
                "first_evaluated_at":date(occurrence.date),"last_evaluated_at":date(occurrence.last_evaluated_at),
                "first_evaluation":occurrence.first_evaluation,"evaluation":occurrence.last_evaluation,
                "state_evaluation":occurrence.state_evaluation,"scan":occurrence.last_scan,
                "observation":occurrence.observation}),
            filters,
        }
        .for_project(occurrence.target, projects))
        } else {
            None
        };
        if !findings.add(Finding {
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
        }) {
            break;
        }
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

pub(super) fn evaluation_rows(
    evaluation: &Evaluation,
    report: &[u8],
) -> anyhow::Result<(Vec<Row>, Option<Value>)> {
    if evaluation.provider == "grype" {
        let report = read_report(report)?;
        let coverage = serde_json::to_value(report.coverage)?;
        let rows = report
            .findings
            .into_iter()
            .enumerate()
            .map(|(index, item)| {
                let severity = Severity::from_report(&item.vulnerability.severity);
                Row {
                    id: format!("match-{}", index + 1),
                    title: item.vulnerability.id,
                    description: format!("{} {}", item.artifact.name, item.artifact.version),
                    kind: "Grype provider match",
                    status: severity.label(),
                    target_id: None,
                    target_name: None,
                    date: None,
                    filters: vec![],
                    details: json!({"severity":severity,"finding":index+1,"purl":item.artifact.purl,
                    "namespace":item.vulnerability.namespace,"fix":item.vulnerability.fix,
                    "version":item.artifact.version,"match_types":item.match_types}),
                }
            })
            .collect();
        return Ok((rows, Some(coverage)));
    }
    if evaluation.provider != "OSV" {
        return Ok((Vec::new(), None));
    }
    let report: OsvReport = serde_json::from_slice(report)?;
    let assessed_at = report.observed_at_unix_seconds.unwrap_or(evaluation.date);
    let mut matched = BTreeMap::<String, Vec<crate::providers::Finding>>::new();
    if let Some(scan) = &evaluation.osv_matches {
        for entry in serde_json::from_slice::<OsvScan>(scan)?
            .provider_report
            .findings
        {
            matched.entry(entry.id.clone()).or_default().push(entry);
        }
    }
    let rows = report
        .advisories
        .into_iter()
        .map(|entry| {
            let advisory = entry.advisory;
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
                    json!({"purl":matched.purl,"modified":matched.modified,
                        "applicability":report.dependency_applicability.get(&matched.purl),
                        "severity":advisory.severity_for(&matched.purl),"dependency_scope":scope,"decision":decision})
                })
                .collect();
            Ok(Row {
                id: advisory.id.clone(),
                title: entry
                    .display_id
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
    Ok((rows, report.match_coverage))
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
        let mut findings = Findings {
            records: Vec::new(),
            first: BTreeMap::new(),
            current_targets: BTreeSet::new(),
            limited: false,
            now,
            include_rows: true,
        };
        for (advisory, recorded, current, count_finding) in [
            ("old", now, true, true),
            ("old", now - 8 * DAY, false, true),
            ("old", now, true, false),
            ("new", now - DAY, true, true),
        ] {
            let severity = Severity::Critical;
            assert!(findings.add(Finding {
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
            }));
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
                "package_severity":{"pkg:npm/fixture":[{"score":8.0}]}},"display_id":cve}]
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
        let findings = read(store, &[target], &projects, now, true).await?;
        assert!(!findings.limited);
        let summary = findings.summary();
        let overview = read(store, &[target], &projects, now, false).await?;
        assert_eq!(overview.summary(), summary);
        assert_eq!(
            overview.unassessed_projects(&projects),
            findings.unassessed_projects(&projects)
        );
        assert!(overview.records.iter().all(|record| record.row.is_none()));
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
        let findings = read(store, &[target], &projects, 1_800_000_000, true).await?;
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
            .portfolio_evaluations(&[target], Some(previous), true, |row| {
                evidence = Some(row);
                false
            })
            .await?;
        let evidence = evidence.unwrap();
        let (rows, _) = evaluation_rows(&evidence, evidence.report.as_deref().unwrap())?;
        assert_eq!(rows[0].status, "Advisory withdrawn");
        assert_eq!(rows[0].details["matched_packages"][0]["purl"], purl);
        assert_eq!(rows[0].details["matched_packages"][0]["severity"], "high");
        Ok(())
    }
}
