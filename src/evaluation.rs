use std::collections::{BTreeMap, BTreeSet};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::config::NotificationRoutes;
use crate::intelligence::{self, CveSignals, Intelligence};
use crate::inventory::{Applicability, DependencyScope, classify_dependency_use, parse_inventory};
use crate::priority::{self, Assessment, Signals};
use crate::providers::{Advisory, AdvisoryProvider, Finding, is_cve, is_ghsa};
use crate::store::advisory::AdvisoryStore;
use crate::store::lifecycle::{EvaluationEvidence, OccurrenceUpdate, RoutingEvidence};
use crate::store::schedule::EvaluationLease;

#[derive(Deserialize)]
struct PersistedScan {
    status: String,
    coverage: PersistedCoverage,
    provider_report: PersistedMatches,
    queried_purls: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct PersistedCoverage {
    package_queries: usize,
    skipped: Vec<serde::de::IgnoredAny>,
    excluded_selectors: Option<usize>,
}

#[derive(Serialize)]
struct ScanCoverage<'a> {
    status: &'a str,
    package_queries: usize,
    skipped_components: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    excluded_selectors: Option<usize>,
    exact_selectors_recorded: bool,
}

#[derive(Deserialize)]
struct PersistedMatches {
    provider: Option<String>,
    queried_packages: Option<usize>,
    findings: Vec<Finding>,
}

#[derive(Serialize)]
struct RiskReport<'a> {
    provider: &'a str,
    scan_id: i64,
    match_completed_at: &'a str,
    snapshot_id: i64,
    observation_id: i64,
    observed_at_unix_seconds: u64,
    matched_packages_and_advisories: usize,
    distinct_package_display_ids: usize,
    inventory_context: &'a str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    dependency_scopes: BTreeMap<&'a str, DependencyScope>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    dependency_applicability: BTreeMap<&'a str, Applicability>,
    match_coverage: ScanCoverage<'a>,
    sources: Intelligence,
    advisories: Vec<AssessedAdvisory<'a>>,
}

#[derive(Serialize)]
struct AssessedAdvisory<'a> {
    advisory: &'a Advisory,
    display_id: &'a str,
    cves: Vec<&'a str>,
    ghsas: Vec<&'a str>,
    assessment: Option<Assessment>,
    package_intelligence: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    business_policy: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    package_assessments: BTreeMap<String, Assessment>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    deployment_assessments: BTreeMap<&'a str, Assessment>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    package_policies: BTreeMap<String, PackageAssessment>,
}

impl AssessedAdvisory<'_> {
    fn package_assessment(&self, purl: &str) -> Option<&Assessment> {
        self.deployment_assessments
            .get(purl)
            .or_else(|| {
                let package = purl.parse::<packageurl::PackageUrl>().ok()?;
                self.package_assessments
                    .get(&crate::osv::package_selector_key(&package))
            })
            .or(self.assessment.as_ref())
    }
}

#[derive(Serialize)]
struct PackageAssessment {
    assessment: Assessment,
    business_policy: serde_json::Value,
}

#[derive(Serialize)]
pub struct EvaluationOutcome {
    pub evaluation_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<serde_json::Value>,
}

pub(crate) async fn evaluate(
    store: AdvisoryStore<'_>,
    target: i64,
    provider: &impl AdvisoryProvider,
    schedule: Option<(&EvaluationLease, &NotificationRoutes)>,
    active_policies: &[crate::risk_policy::Activation],
    expected_scan: Option<i64>,
) -> Result<EvaluationOutcome> {
    evaluate_with_sources(
        store,
        target,
        provider,
        schedule,
        active_policies,
        expected_scan,
        true,
    )
    .await
}

pub(crate) async fn evaluate_with_sources(
    store: AdvisoryStore<'_>,
    target: i64,
    provider: &impl AdvisoryProvider,
    schedule: Option<(&EvaluationLease, &NotificationRoutes)>,
    active_policies: &[crate::risk_policy::Activation],
    expected_scan: Option<i64>,
    additional_sources: bool,
) -> Result<EvaluationOutcome> {
    let scan = store
        .latest_scan(target, Some(provider.name()))
        .await?
        .context("target has no provider report; run scan first")?;
    ensure!(
        scan.is_current(),
        "the latest provider report describes a different inventory selection; run scan again"
    );
    ensure!(
        scan.provider == provider.name(),
        "the latest scan came from a different advisory provider"
    );
    ensure!(
        expected_scan.is_none_or(|id| id == scan.id),
        "the OSV report differs from the expected scan"
    );
    let previous = store.evaluation_generation(scan.id).await?;
    let matches: PersistedScan =
        serde_json::from_slice(&scan.report).context("could not read matches from stored scan")?;
    let expected_status = if matches.coverage.skipped.is_empty()
        && matches.coverage.excluded_selectors.unwrap_or(0) == 0
    {
        "queried"
    } else {
        "partial"
    };
    ensure!(
        matches.status == expected_status
            && matches
                .provider_report
                .provider
                .as_deref()
                .is_none_or(|name| name == scan.provider)
            && matches
                .provider_report
                .queried_packages
                .is_none_or(|count| count == matches.coverage.package_queries),
        "stored scan is incomplete or its provider coverage is inconsistent"
    );
    let findings = &matches.provider_report.findings;
    ensure!(
        findings.is_empty() || matches.coverage.package_queries > 0,
        "stored scan reports advisory matches without any assessed selectors"
    );
    if let Some(selectors) = &matches.queried_purls {
        ensure!(
            selectors.len() == matches.coverage.package_queries
                && selectors.windows(2).all(|pair| pair[0] < pair[1])
                && findings
                    .iter()
                    .all(|matched| selectors.binary_search(&matched.purl).is_ok()),
            "stored scan coverage does not match its queried selectors"
        );
    }
    let details = if !additional_sources
        && expected_scan.is_some()
        && matches.coverage.excluded_selectors.is_some()
    {
        provider.enrich_reviewed(findings).await?
    } else {
        provider.enrich(findings).await?
    };
    let observed_at = UNIX_EPOCH.elapsed()?.as_secs();
    let observed_at_signed = i64::try_from(observed_at)?;
    let mut by_id = BTreeMap::new();
    for advisory in &details {
        let state = withdrawn_at(advisory.withdrawn.as_deref(), observed_at_signed)?;
        ensure!(
            by_id.insert(advisory.id.as_str(), state).is_none(),
            "advisory provider duplicated metadata for a stored match"
        );
    }
    let mut updates = Vec::with_capacity(findings.len());
    let mut matched_packages = BTreeMap::<&str, BTreeSet<&str>>::new();
    for matched in findings {
        ensure!(
            matched_packages
                .entry(&matched.id)
                .or_default()
                .insert(&matched.purl),
            "stored scan contains duplicate matches for the same package and advisory"
        );
        let withdrawn = by_id
            .get(matched.id.as_str())
            .context("advisory provider omitted metadata for a stored match")?;
        updates.push(OccurrenceUpdate {
            purl: &matched.purl,
            advisory_id: &matched.id,
            withdrawn: *withdrawn,
        });
    }
    ensure!(
        by_id.len() == matched_packages.len(),
        "advisory provider returned metadata unrelated to the stored matches"
    );

    let mut dependency_scopes = BTreeMap::new();
    let mut dependency_applicability = BTreeMap::new();
    if !findings.is_empty() {
        let inventory = parse_inventory(&store.inventory_for_snapshot(scan.snapshot_id).await?)?;
        let inventory_scopes = inventory.dependency_scopes();
        let locations = inventory.dependency_locations();
        let graph = crate::graph::dependency_report(&inventory);
        for purl in matched_packages.values().flatten().copied() {
            let scope = *dependency_scopes
                .entry(purl)
                .or_insert_with(|| inventory_scopes.get(purl).copied().unwrap_or_default());
            dependency_applicability.entry(purl).or_insert_with(|| {
                classify_dependency_use(
                    &scan.provenance.context,
                    scope,
                    locations.get(purl).map(Vec::as_slice).unwrap_or_default(),
                    graph
                        .as_ref()
                        .is_some_and(|graph| graph.dependency_path(purl).is_some()),
                )
            });
        }
    }
    let sources = if additional_sources {
        let cves = details
            .iter()
            .filter(|advisory| !by_id[advisory.id.as_str()])
            .flat_map(Advisory::identifiers)
            .filter(|id| is_cve(id))
            .collect();
        intelligence::fetch_signals(cves).await?
    } else {
        Intelligence::default()
    };
    let mut advisories = details
        .iter()
        .map(|advisory| {
            let deployed_packages = matched_packages[advisory.id.as_str()]
                .iter()
                .copied()
                .filter(|purl| {
                    dependency_applicability.get(purl) == Some(&Applicability::Production)
                });
            assess(
                advisory,
                &sources,
                by_id[advisory.id.as_str()],
                deployed_packages,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    apply_deployment_policies(
        store,
        target,
        &scan,
        observed_at_signed,
        active_policies,
        &matched_packages,
        &mut advisories,
    )
    .await?;
    let display_ids: BTreeMap<_, _> = advisories
        .iter()
        .map(|assessed| (assessed.advisory.id.as_str(), assessed.display_id))
        .collect();
    let distinct_package_display_ids = findings
        .iter()
        .map(|matched| (matched.purl.as_str(), display_ids[matched.id.as_str()]))
        .collect::<BTreeSet<_>>()
        .len();
    let report = RiskReport {
        provider: provider.name(),
        scan_id: scan.id,
        match_completed_at: &scan.completed_at,
        snapshot_id: scan.snapshot_id,
        observation_id: scan.provenance.id,
        observed_at_unix_seconds: observed_at,
        matched_packages_and_advisories: findings.len(),
        distinct_package_display_ids,
        inventory_context: &scan.provenance.context,
        dependency_scopes,
        dependency_applicability,
        match_coverage: ScanCoverage {
            status: &matches.status,
            package_queries: matches.coverage.package_queries,
            skipped_components: matches.coverage.skipped.len(),
            excluded_selectors: matches.coverage.excluded_selectors,
            exact_selectors_recorded: matches.queried_purls.is_some(),
        },
        sources,
        advisories,
    };
    let raw = serde_json::to_vec(&report)?;
    let mut priorities = BTreeMap::<&str, BTreeMap<&str, i64>>::new();
    if schedule.is_some() {
        for entry in &report.advisories {
            let id = entry.advisory.id.as_str();
            for purl in matched_packages.get(id).into_iter().flatten() {
                if report.dependency_applicability.get(purl)
                    == Some(&Applicability::InactiveTestData)
                {
                    continue;
                }
                let assessment = entry
                    .package_policies
                    .get(*purl)
                    .map(|policy| &policy.assessment)
                    .or_else(|| entry.package_assessment(purl));
                if let Some(rank) = assessment.and_then(Assessment::urgent_rank) {
                    priorities.entry(id).or_default().insert(*purl, rank);
                }
            }
        }
    }
    let routing = schedule.map(|(_, routes)| RoutingEvidence {
        routes,
        priorities: Some(&priorities),
    });
    let evaluation = store
        .record_evaluation(
            target,
            &scan,
            previous,
            &raw,
            EvaluationEvidence {
                grype_rollbacks: &[],
                matches: &updates,
                queried_purls: matches.queried_purls.as_deref(),
                routing,
            },
            schedule.map(|(lease, _)| lease),
        )
        .await?;
    Ok(EvaluationOutcome {
        evaluation_id: evaluation,
        report: schedule
            .is_none()
            .then(|| serde_json::to_value(report))
            .transpose()?,
    })
}

async fn apply_deployment_policies(
    store: AdvisoryStore<'_>,
    target: i64,
    scan: &crate::store::StoredScan,
    observed_at_signed: i64,
    active_policies: &[crate::risk_policy::Activation],
    matched_packages: &BTreeMap<&str, BTreeSet<&str>>,
    advisories: &mut [AssessedAdvisory<'_>],
) -> Result<()> {
    let mut policies = BTreeMap::<_, Vec<_>>::new();
    for binding in active_policies {
        if binding.target == target && binding.observation == scan.provenance.id {
            policies
                .entry(binding.advisory.as_str())
                .or_default()
                .push(binding);
        }
    }
    // Retain parse failures as unapplied reviews, without failing unrelated advisories.
    let mut deployment_inventory = None;
    for entry in advisories {
        if entry.assessment.is_none() {
            continue;
        }
        let mut reviews = BTreeMap::<Option<&str>, Vec<_>>::new();
        let Some(bindings) = policies.get(entry.advisory.id.as_str()) else {
            continue;
        };
        for &binding in bindings {
            let purl = binding.package_purl.as_deref();
            if purl.is_none_or(|p| {
                matched_packages
                    .get(entry.advisory.id.as_str())
                    .is_some_and(|ps| ps.contains(p))
            }) {
                reviews.entry(purl).or_default().push(binding.review());
            }
        }
        let exposure = if let Some(packages) = matched_packages.get(entry.advisory.id.as_str())
            && reviews
                .values_mut()
                .flatten()
                .any(|review| review.uses_portfolio())
        {
            Some(
                crate::store::exposure::confirmed(
                    store,
                    &entry.advisory.id,
                    target,
                    scan,
                    packages,
                )
                .await,
            )
        } else {
            None
        };
        let duplicate = || serde_json::json!({"status":"unapplied","reason":"duplicate review for the same deployment scope"});
        if let Some(target_reviews) = reviews.remove(&None) {
            entry.business_policy = Some(match <[_; 1]>::try_from(target_reviews) {
                Ok([review]) => {
                    let decision = review.apply(
                        scan,
                        observed_at_signed,
                        entry.advisory,
                        crate::risk_policy::DeploymentEvidence {
                            inventory: None,
                            portfolio: exposure.as_ref(),
                            reachability: None,
                        },
                        entry
                            .assessment
                            .as_mut()
                            .context("missing advisory assessment")?,
                    );
                    for effective in entry
                        .package_assessments
                        .values_mut()
                        .chain(entry.deployment_assessments.values_mut())
                    {
                        effective
                            .apply_business_priority(decision["decision"]["priority"].as_str());
                    }
                    decision
                }
                _ => duplicate(),
            });
        }
        for (package, bindings) in reviews {
            let Some(purl) = package else { continue };
            let mut effective = entry
                .package_assessment(purl)
                .context("missing advisory assessment")?
                .clone();
            let policy = match <[_; 1]>::try_from(bindings) {
                Ok([review]) => {
                    if deployment_inventory.is_none() {
                        deployment_inventory = Some(crate::risk_policy::ReviewedInventory::parse(
                            &store.inventory_for_snapshot(scan.snapshot_id).await?,
                        ));
                    }
                    let identifiers = entry.advisory.identifiers();
                    let reachability = match review.reachability_evidence_ids() {
                        (Some(id), _) => {
                            crate::java_reachability::for_policy(
                                store,
                                scan.provenance.id,
                                id,
                                identifiers,
                                purl,
                            )
                            .await?
                        }
                        (None, Some(id)) => {
                            crate::function_reachability::for_policy(
                                store,
                                scan.provenance.id,
                                id,
                                identifiers,
                                purl,
                            )
                            .await?
                        }
                        (None, None) => None,
                    };
                    review.apply(
                        scan,
                        observed_at_signed,
                        entry.advisory,
                        crate::risk_policy::DeploymentEvidence {
                            inventory: deployment_inventory.as_ref(),
                            portfolio: exposure.as_ref(),
                            reachability: reachability.as_ref(),
                        },
                        &mut effective,
                    )
                }
                _ => duplicate(),
            };
            entry.package_policies.insert(
                purl.to_owned(),
                PackageAssessment {
                    assessment: effective,
                    business_policy: policy,
                },
            );
        }
    }
    Ok(())
}

pub(crate) async fn lifecycle(
    store: AdvisoryStore<'_>,
    target: i64,
    after: i64,
    limit: u16,
    include_report: bool,
) -> Result<serde_json::Value> {
    let (evaluation, mut rows) = store
        .lifecycle(target, after, limit, include_report)
        .await?;
    let next_after = crate::store::page_cursor(&mut rows, usize::from(limit), |row| row.id);
    let evaluation = match evaluation {
        Some(record) => {
            let report = record
                .report
                .as_deref()
                .map(serde_json::from_slice::<serde_json::Value>)
                .transpose()
                .context("invalid persisted advisory evaluation")?;
            serde_json::json!({
                "id": record.id,
                "scan_id": record.scan_id,
                "evaluated_at": record.evaluated_at,
                "current": record.current,
                "report": report,
            })
        }
        None => serde_json::Value::Null,
    };
    Ok(serde_json::json!({
        "target": target,
        "evaluation": evaluation,
        "occurrences": rows,
        "next_after": next_after,
    }))
}

pub(crate) fn withdrawn_at(withdrawal: Option<&str>, unix_seconds: i64) -> Result<bool> {
    let Some(value) = withdrawal else {
        return Ok(false);
    };
    let timestamp = chrono::DateTime::parse_from_rfc3339(value)
        .context("advisory withdrawal has an invalid timestamp")?;
    Ok(timestamp.timestamp() <= unix_seconds)
}

fn assess<'a>(
    advisory: &'a Advisory,
    sources: &Intelligence,
    withdrawn: bool,
    deployed_packages: impl IntoIterator<Item = &'a str>,
) -> Result<AssessedAdvisory<'a>> {
    let cves = identifiers(advisory, is_cve);
    let ghsas = identifiers(advisory, is_ghsa);
    let display_id = match (&cves[..], &ghsas[..]) {
        ([cve], _) => *cve,
        ([], [ghsa]) => *ghsa,
        _ => &advisory.id,
    };
    let malicious_report = advisory
        .id
        .strip_prefix("MAL-")
        .and_then(|id| id.split_once('-'))
        .is_some_and(|(year, serial)| {
            year.len() == 4
                && !serial.is_empty()
                && year
                    .bytes()
                    .chain(serial.bytes())
                    .all(|b| b.is_ascii_digit())
        });
    let mut package_assessments = BTreeMap::new();
    let mut deployment_assessments = BTreeMap::new();
    let known: Vec<_> = cves.iter().map(|cve| sources.for_cve(cve)).collect();
    let assess_severity = |severity: &[crate::providers::AdvisorySeverity], installed| {
        priority::assess_advisory(
            Signals {
                cvss: severity
                    .iter()
                    .filter_map(|entry| entry.score)
                    .max_by(f64::total_cmp),
                vector: None,
                epss: known
                    .iter()
                    .filter_map(|signals| signals.epss)
                    .max_by(f64::total_cmp),
                in_kev: aggregate_signal(&known, |signals| signals.in_kev),
                ransomware: aggregate_signal(&known, |signals| signals.ransomware),
                installed,
            },
            malicious_report,
        )
    };
    let assessment = if withdrawn {
        None
    } else {
        for (package, severity) in &advisory.package_severity {
            package_assessments.insert(package.clone(), assess_severity(severity, None)?);
        }
        for purl in deployed_packages {
            let package = purl.parse::<packageurl::PackageUrl>()?;
            let severity = advisory
                .package_severity
                .get(&crate::osv::package_selector_key(&package))
                .unwrap_or(&advisory.severity);
            deployment_assessments.insert(purl, assess_severity(severity, Some(true))?);
        }
        Some(assess_severity(&advisory.severity, None)?)
    };
    Ok(AssessedAdvisory {
        advisory,
        display_id,
        cves,
        ghsas,
        assessment,
        business_policy: None,
        package_assessments,
        deployment_assessments,
        package_policies: BTreeMap::new(),
        package_intelligence: match (malicious_report, withdrawn) {
            (true, false) => "provider_reported_malicious",
            (true, true) => "withdrawn_report",
            _ => "unknown",
        },
    })
}

fn identifiers(advisory: &Advisory, accepts: fn(&str) -> bool) -> Vec<&str> {
    let mut ids: Vec<_> = advisory.identifiers().filter(|id| accepts(id)).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn aggregate_signal(
    inputs: &[CveSignals],
    select: impl Fn(&CveSignals) -> Option<bool>,
) -> Option<bool> {
    if inputs.iter().any(|entry| select(entry) == Some(true)) {
        Some(true)
    } else if !inputs.is_empty() && inputs.iter().all(|entry| select(entry) == Some(false)) {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_malicious_package_report_is_urgent_without_cve_scores() -> Result<()> {
        let mut advisory = Advisory {
            id: "MAL-2026-123".into(),
            summary: None,
            aliases: vec![],
            modified: "2026-12-01T00:00:00Z".into(),
            severity: vec![],
            package_severity: Default::default(),
            published_fixes: Default::default(),
            published: None,
            withdrawn: None,
        };
        let sources = Intelligence::default();
        let result = assess(&advisory, &sources, false, [])?;
        assert_eq!(result.package_intelligence, "provider_reported_malicious");
        assert_eq!(result.assessment.unwrap().urgent_rank(), Some(1));
        assert!(assess(&advisory, &sources, true, [])?.assessment.is_none());
        advisory.id = "MAL-2026-test".into();
        assert_eq!(
            assess(&advisory, &sources, false, [])?.package_intelligence,
            "unknown"
        );
        Ok(())
    }
    #[test]
    fn explicit_aliases_resolve_without_guessing_between_multiple_cves() -> Result<()> {
        let mut advisory = Advisory {
            id: "GHSA-35jh-r3h4-6jhm".into(),
            summary: None,
            aliases: vec!["CVE-2021-23337".into(), "CVE-malformed".into()],
            modified: "2026-12-04T00:00:00Z".into(),
            published: None,
            withdrawn: None,
            severity: Vec::new(),
            package_severity: Default::default(),
            published_fixes: Default::default(),
        };
        let view = assess(&advisory, &Intelligence::default(), false, [])?;
        assert_eq!(view.display_id, "CVE-2021-23337");
        assert_eq!(view.ghsas, ["GHSA-35jh-r3h4-6jhm"]);
        let result = serde_json::to_value(view)?;
        assert_eq!(result["assessment"]["priority"], "undetermined");

        advisory.aliases.push("CVE-2026-10000".into());
        advisory.withdrawn = Some("2026-12-04T00:00:00Z".into());
        assert!(!withdrawn_at(advisory.withdrawn.as_deref(), 0)?);
        assert!(withdrawn_at(advisory.withdrawn.as_deref(), 2_000_000_000)?);
        let view = assess(&advisory, &Intelligence::default(), true, [])?;
        assert_eq!(view.display_id, advisory.id);
        assert!(view.assessment.is_none());
        Ok(())
    }

    #[test]
    fn any_positive_boolean_wins_but_missing_values_never_become_false() {
        let unknown = CveSignals::default();
        let negative = CveSignals {
            in_kev: Some(false),
            ..unknown
        };
        let positive = CveSignals {
            in_kev: Some(true),
            ..unknown
        };
        assert_eq!(
            aggregate_signal(&[negative, unknown], |value| value.in_kev),
            None
        );
        assert_eq!(
            aggregate_signal(&[unknown, positive], |value| value.in_kev),
            Some(true)
        );
        assert_eq!(
            aggregate_signal(&[negative], |value| value.in_kev),
            Some(false)
        );
    }

    #[test]
    fn evaluates_package_severity_without_spreading_it_to_other_packages() -> Result<()> {
        let advisory = Advisory {
            id: "TEST-1".into(),
            summary: None,
            aliases: vec![],
            modified: "2026-12-01T00:00:00Z".into(),
            published: None,
            withdrawn: None,
            severity: vec![],
            package_severity: BTreeMap::from([(
                "pkg:npm/example".into(),
                vec![crate::providers::AdvisorySeverity {
                    kind: "CVSS_V3".into(),
                    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into(),
                    score: Some(9.8),
                }],
            )]),
            published_fixes: Default::default(),
        };
        let report = serde_json::to_value(assess(&advisory, &Intelligence::default(), false, [])?)?;
        assert_eq!(
            report["package_assessments"]["pkg:npm/example"]["cvss"],
            9.8
        );
        assert!(report["assessment"]["cvss"].is_null());
        let withdrawn =
            serde_json::to_value(assess(&advisory, &Intelligence::default(), true, [])?)?;
        assert!(withdrawn.get("package_assessments").is_none());
        assert!(withdrawn["assessment"].is_null());
        Ok(())
    }
}
