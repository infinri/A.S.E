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
    for matched in findings {
        let withdrawn = by_id
            .get(matched.id.as_str())
            .context("advisory provider omitted metadata for a stored match")?;
        updates.push(OccurrenceUpdate {
            purl: &matched.purl,
            advisory_id: &matched.id,
            withdrawn: *withdrawn,
        });
    }

    let cves: Vec<String> = details
        .iter()
        .filter(|advisory| !by_id[advisory.id.as_str()])
        .flat_map(|advisory| identifiers(advisory, intelligence::is_cve))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sources = intelligence::fetch_signals(&cves).await?;
    let advisories = details
        .iter()
        .map(|advisory| assess(advisory, &sources, by_id[advisory.id.as_str()]))
        .collect::<Result<Vec<_>>>()?;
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
    let priorities = report
        .advisories
        .iter()
        .filter_map(|entry| {
            Some((
                entry.advisory.id.as_str(),
                entry.assessment.as_ref()?.urgent_rank()?,
            ))
        })
        .collect::<BTreeMap<_, _>>();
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
    let assessment = if withdrawn {
        None
    } else {
        let known: Vec<_> = cves.iter().map(|cve| sources.for_cve(cve)).collect();
        Some(priority::assess(Signals {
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
        })?)
    };
    Ok(AssessedAdvisory {
        advisory,
        display_id,
        cves,
        ghsas,
        assessment,
    })
}

fn identifiers(advisory: &Advisory, accepts: fn(&str) -> bool) -> Vec<&str> {
    std::iter::once(advisory.id.as_str())
        .chain(advisory.aliases.iter().map(String::as_str))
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
    fn explicit_aliases_resolve_without_guessing_between_multiple_cves() -> Result<()> {
        let mut advisory = Advisory {
            id: "GHSA-35jh-r3h4-6jhm".into(),
            aliases: vec!["CVE-2021-23337".into(), "CVE-malformed".into()],
            modified: "2026-12-04T00:00:00Z".into(),
            withdrawn: None,
            severity: Vec::new(),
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
