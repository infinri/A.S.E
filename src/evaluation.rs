use std::collections::{BTreeMap, BTreeSet};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::config::NotificationRoutes;
use crate::intelligence::{self, CveSignals, Intelligence};
use crate::priority::{self, Assessment, Signals};
use crate::providers::{Advisory, AdvisoryProvider, Finding};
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
}

#[derive(Serialize)]
struct ScanCoverage<'a> {
    status: &'a str,
    package_queries: usize,
    skipped_components: usize,
    exact_selectors_recorded: bool,
}

#[derive(Deserialize)]
struct PersistedMatches {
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
    package_policies: BTreeMap<String, PackageAssessment>,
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

pub async fn evaluate<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    target: i64,
    provider: &impl AdvisoryProvider,
    schedule: Option<(&EvaluationLease, &NotificationRoutes)>,
    active_policies: &[crate::risk_policy::Activation],
    expected_scan: Option<i64>,
) -> Result<EvaluationOutcome> {
    let store = store.into();
    let scan = store
        .latest_scan(target, Some(provider.name()))
        .await?
        .context("target has no provider report; run scan first")?;
    ensure!(
        scan.current_inventory && scan.current_provenance,
        "the latest provider report describes a different inventory selection; run scan again"
    );
    ensure!(
        scan.provider == provider.name(),
        "the latest scan came from a different advisory provider"
    );
    ensure!(
        expected_scan.is_none_or(|id| id == scan.id),
        "the OSV report changed before the scheduled evaluation"
    );
    let previous = store.evaluation_generation(scan.id).await?;
    let matches: PersistedScan =
        serde_json::from_slice(&scan.report).context("could not read matches from stored scan")?;
    let findings = &matches.provider_report.findings;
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
    let details = provider.enrich(findings).await?;
    let observed_at = UNIX_EPOCH.elapsed()?.as_secs();
    let observed_at_signed = i64::try_from(observed_at)?;
    let by_id: BTreeMap<_, _> = details
        .iter()
        .map(|advisory| {
            Ok((
                advisory.id.as_str(),
                withdrawn_at(advisory, observed_at_signed)?,
            ))
        })
        .collect::<Result<_>>()?;
    let mut updates = Vec::with_capacity(findings.len());
    let mut matched_packages = BTreeMap::<&str, BTreeSet<&str>>::new();
    for matched in findings {
        matched_packages
            .entry(&matched.id)
            .or_default()
            .insert(&matched.purl);
        let withdrawn = by_id
            .get(matched.id.as_str())
            .context("advisory provider omitted metadata for a stored match")?;
        updates.push(OccurrenceUpdate {
            purl: &matched.purl,
            advisory_id: &matched.id,
            withdrawn: *withdrawn,
        });
    }

    let cves = details
        .iter()
        .filter(|advisory| !by_id[advisory.id.as_str()])
        .flat_map(advisory_ids)
        .filter(|id| intelligence::is_cve(id))
        .collect();
    let sources = intelligence::fetch_signals(cves).await?;
    let mut advisories = details
        .iter()
        .map(|advisory| assess(advisory, &sources, by_id[advisory.id.as_str()]))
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
        match_coverage: ScanCoverage {
            status: &matches.status,
            package_queries: matches.coverage.package_queries,
            skipped_components: matches.coverage.skipped.len(),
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
                let assessment = entry
                    .package_policies
                    .get(*purl)
                    .map(|policy| &policy.assessment)
                    .or(entry.assessment.as_ref());
                if let Some(rank) = assessment.and_then(Assessment::urgent_rank) {
                    priorities.entry(id).or_default().insert(*purl, rank);
                }
            }
        }
    }
    let routing = schedule.map(|(_, routes)| RoutingEvidence {
        routes,
        priorities: &priorities,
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
        let Some(assessment) = &mut entry.assessment else {
            continue;
        };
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
                reviews.entry(purl).or_default().push(binding);
            }
        }
        let exposure = if matched_packages.contains_key(entry.advisory.id.as_str())
            && reviews
                .values()
                .flatten()
                .any(|binding| binding.uses_portfolio())
        {
            Some(crate::store::exposure::confirmed(store, &entry.advisory.id, target, scan).await)
        } else {
            None
        };
        let duplicate = || serde_json::json!({"status":"unapplied","reason":"duplicate review for the same deployment scope"});
        if let Some(target_reviews) = reviews.remove(&None) {
            entry.business_policy = Some(match target_reviews.as_slice() {
                [binding] => binding.apply(
                    scan,
                    observed_at_signed,
                    entry.advisory,
                    crate::risk_policy::DeploymentEvidence {
                        inventory: None,
                        portfolio: exposure.as_ref(),
                        reachability: None,
                    },
                    assessment,
                ),
                _ => duplicate(),
            });
        }
        for (package, bindings) in reviews {
            let Some(purl) = package else { continue };
            let mut effective = assessment.clone();
            let policy = match bindings.as_slice() {
                [binding] => {
                    if deployment_inventory.is_none() {
                        deployment_inventory = Some(crate::risk_policy::ReviewedInventory::parse(
                            &store.inventory_for_snapshot(scan.snapshot_id).await?,
                        ));
                    }
                    let identifiers = advisory_ids(entry.advisory);
                    let reachability = match (
                        binding.java_reachability_evidence,
                        binding.function_reachability_evidence,
                    ) {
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
                    binding.apply(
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

pub async fn lifecycle<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    target: i64,
    after: i64,
    limit: u16,
    include_report: bool,
) -> Result<serde_json::Value> {
    let (evaluation, mut rows) = store
        .into()
        .lifecycle(target, after, limit, include_report)
        .await?;
    let has_next = rows.len() > usize::from(limit);
    rows.truncate(usize::from(limit));
    let next_after = rows.last().filter(|_| has_next).map(|row| row.id);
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

fn withdrawn_at(advisory: &Advisory, unix_seconds: i64) -> Result<bool> {
    let Some(value) = advisory.withdrawn.as_deref() else {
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
) -> Result<AssessedAdvisory<'a>> {
    let cves = identifiers(advisory, intelligence::is_cve);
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
    let assessment = if withdrawn {
        None
    } else {
        let known: Vec<_> = cves.iter().map(|cve| sources.for_cve(cve)).collect();
        Some(priority::assess_advisory(
            Signals {
                cvss: advisory
                    .severity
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
                // The scan establishes a match against inventory coordinates.
                installed: None,
            },
            malicious_report,
        )?)
    };
    Ok(AssessedAdvisory {
        advisory,
        display_id,
        cves,
        ghsas,
        assessment,
        business_policy: None,
        package_policies: BTreeMap::new(),
        package_intelligence: match (malicious_report, withdrawn) {
            (true, false) => "provider_reported_malicious",
            (true, true) => "withdrawn_report",
            _ => "unknown",
        },
    })
}

fn advisory_ids(advisory: &Advisory) -> impl Iterator<Item = &str> {
    std::iter::once(advisory.id.as_str()).chain(advisory.aliases.iter().map(String::as_str))
}

fn identifiers(advisory: &Advisory, accepts: fn(&str) -> bool) -> Vec<&str> {
    advisory_ids(advisory)
        .filter(|id| accepts(id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(crate) fn is_ghsa(id: &str) -> bool {
    const ALPHABET: &[u8] = b"23456789cfghjmpqrvwx";
    id.strip_prefix("GHSA-").is_some_and(|suffix| {
        let groups = suffix.split('-');
        groups.clone().count() == 3
            && groups
                .into_iter()
                .all(|part| part.len() == 4 && part.bytes().all(|byte| ALPHABET.contains(&byte)))
    })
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
            aliases: vec![],
            modified: "2026-12-01T00:00:00Z".into(),
            severity: vec![],
            published_fixes: Default::default(),
            withdrawn: None,
        };
        let sources = Intelligence::default();
        let result = assess(&advisory, &sources, false)?;
        assert_eq!(result.package_intelligence, "provider_reported_malicious");
        assert_eq!(result.assessment.unwrap().urgent_rank(), Some(1));
        assert!(assess(&advisory, &sources, true)?.assessment.is_none());
        advisory.id = "MAL-2026-test".into();
        assert_eq!(
            assess(&advisory, &sources, false)?.package_intelligence,
            "unknown"
        );
        Ok(())
    }
    #[test]
    fn explicit_aliases_resolve_without_guessing_between_multiple_cves() -> Result<()> {
        let mut advisory = Advisory {
            id: "GHSA-35jh-r3h4-6jhm".into(),
            aliases: vec!["CVE-2021-23337".into(), "CVE-malformed".into()],
            modified: "2026-12-04T00:00:00Z".into(),
            withdrawn: None,
            severity: Vec::new(),
            published_fixes: Default::default(),
        };
        let view = assess(&advisory, &Intelligence::default(), false)?;
        assert_eq!(view.display_id, "CVE-2021-23337");
        assert_eq!(view.ghsas, ["GHSA-35jh-r3h4-6jhm"]);
        let result = serde_json::to_value(view)?;
        assert_eq!(result["assessment"]["priority"], "undetermined");

        advisory.aliases.push("CVE-2026-10000".into());
        advisory.withdrawn = Some("2026-12-04T00:00:00Z".into());
        assert!(!withdrawn_at(&advisory, 0)?);
        assert!(withdrawn_at(&advisory, 2_000_000_000)?);
        let view = assess(&advisory, &Intelligence::default(), true)?;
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
}
