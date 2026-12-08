use std::collections::BTreeSet;
use std::time::SystemTime;

use anyhow::{Context, Result, ensure};
use packageurl::PackageUrl;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::correlation::versioned_purl;
use crate::evaluation::is_ghsa;
use crate::grype;
use crate::grype_remediation::{read_report, require_current_catalog};
use crate::intelligence::is_cve;
use crate::osv::{self, FixedAdvisory};
use crate::providers::Finding;
use crate::store::{StoredScan, advisory::AdvisoryStore, remediation::RemediationCandidate};

#[derive(Deserialize)]
struct ScanEvidence {
    status: String,
    queried_purls: Vec<String>,
    provider_report: Matches,
}

#[derive(Deserialize)]
struct Matches {
    findings: Vec<Finding>,
}

pub fn package_key(purl: &PackageUrl<'_>) -> String {
    // Length-prefix the namespace to keep package identities unambiguous.
    let namespace = purl.namespace().unwrap_or_default();
    format!(
        "{}:{}:{namespace}{}",
        purl.ty(),
        namespace.len(),
        purl.name()
    )
}

pub async fn verify<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    target: i64,
    occurrence: i64,
    provider: &str,
    require_grype_check: bool,
) -> Result<Value> {
    let store = store.into();
    let candidate = store.remediation_candidate(target, occurrence).await?;
    ensure!(
        candidate.provider == provider,
        "the occurrence belongs to a different provider"
    );
    let scan = store
        .latest_scan(target, Some(provider))
        .await?
        .with_context(|| format!("target has no {provider} scan"))?;
    ensure!(
        scan.current_inventory
            && scan.current_provenance
            && scan.provenance.context == "deployed"
            && scan.provenance.id != candidate.affected_observation
            && scan.id > candidate.affected_scan,
        "scan a newer deployed inventory observation before verifying a fix"
    );
    if provider == crate::grype::NAME {
        return crate::grype_remediation::verify(store, &candidate, &scan, occurrence).await;
    }
    let grype_scan = if require_grype_check {
        let grype_scan = store
            .latest_scan(target, Some(grype::NAME))
            .await?
            .context("the requested Grype check requires a saved Grype report")?;
        ensure!(
            same_deployment(&scan, &grype_scan),
            "scan the same current deployed inventory with Grype before verifying an OSV fix"
        );
        Some(grype_scan)
    } else {
        None
    };
    let evidence: ScanEvidence = serde_json::from_slice(&scan.report)
        .context("the scan lacks exact selectors; run a new OSV scan")?;
    let advisory = osv::fixed_advisory(&candidate.advisory_id).await?;
    let (package_key, fixed) = prove(&candidate, &evidence, &advisory)?;
    let checked_grype = grype_scan
        .as_ref()
        .map(|scan| {
            let report = read_report(&scan.report)?;
            require_current_catalog(&report, SystemTime::now().into())?;
            reject_grype_contradiction(
                &report,
                &candidate.advisory_id,
                &advisory.aliases,
                &package_key,
                &fixed,
            )?;
            Ok::<_, anyhow::Error>(scan.id)
        })
        .transpose()?;
    let id = store
        .record_remediation_with_check(
            &candidate,
            &scan,
            &package_key,
            &advisory.modified,
            &serde_json::to_vec(&fixed)?,
            checked_grype,
        )
        .await?;
    let mut result = json!({
        "id": id, "occurrence_id": occurrence, "fixed_scan_id": scan.id, "fixed_purls": fixed
    });
    if let Some(scan_id) = checked_grype {
        result["grype_check"] = json!({
            "scan_id": scan_id,
            "result": "no_relevant_positive_match",
            "coverage": "unknown"
        });
    }
    Ok(result)
}

fn same_deployment(osv: &StoredScan, grype: &StoredScan) -> bool {
    grype.current_inventory
        && grype.current_provenance
        && grype.provenance.context == "deployed"
        && grype.snapshot_id == osv.snapshot_id
        && grype.provenance.id == osv.provenance.id
}

fn reject_grype_contradiction(
    report: &grype::GrypeReport,
    advisory_id: &str,
    aliases: &[String],
    target_package_key: &str,
    fixed: &[&str],
) -> Result<()> {
    ensure!(
        report.coverage.provider_ignored_matches == 0,
        "the selected Grype report has ignored findings; the cross-provider check is inconclusive"
    );
    let identities = std::iter::once(advisory_id)
        .chain(aliases.iter().map(String::as_str))
        .filter(|id| is_cve(id) || is_ghsa(id))
        .collect::<BTreeSet<_>>();
    ensure!(
        !identities.is_empty(),
        "the OSV advisory lacks a CVE or GHSA identity for the Grype check"
    );
    for finding in &report.findings {
        let vulnerability = &finding.vulnerability;
        if !identities.contains(vulnerability.id.as_str()) {
            continue;
        }
        let artifact = &finding.artifact;
        let canonical = artifact
            .purl
            .as_deref()
            .and_then(|purl| versioned_purl(purl, Some(&artifact.version)))
            .context("Grype reports the advisory with an incomplete package selector")?;
        ensure!(
            fixed.binary_search(&canonical.as_str()).is_err(),
            "Grype still reports the advisory or an alias for a fixed package selector"
        );
        let purl = canonical.parse::<PackageUrl>()?;
        ensure!(
            package_key(&purl) != target_package_key,
            "Grype reports the advisory for another selector of the same package"
        );
    }
    Ok(())
}

fn prove<'a>(
    candidate: &RemediationCandidate,
    evidence: &'a ScanEvidence,
    advisory: &FixedAdvisory,
) -> Result<(String, Vec<&'a str>)> {
    ensure!(
        evidence.status == "queried"
            && evidence
                .queried_purls
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
        "resolution requires a complete scan with exact selectors"
    );
    let affected = candidate
        .purl
        .parse::<PackageUrl>()
        .context("invalid affected Package URL")?;
    let key = package_key(&affected);
    let published = advisory
        .fixed
        .iter()
        .filter_map(|(package, version)| {
            let package = package.parse::<PackageUrl>().ok()?;
            (package.version().is_none()
                && package.qualifiers().is_empty()
                && package.subpath().is_none()
                && package_key(&package) == key)
                .then_some(version)
        })
        .flatten()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut fixed = Vec::new();
    for selector in &evidence.queried_purls {
        let package = selector
            .parse::<PackageUrl>()
            .context("invalid scanned Package URL")?;
        if package_key(&package) != key {
            continue;
        }
        ensure!(
            package.version().is_some_and(
                |version| Some(version) != affected.version() && published.contains(version)
            ),
            "each deployed version must have an explicit published OSV fix"
        );
        fixed.push(selector.as_str());
    }
    ensure!(
        !fixed.is_empty(),
        "the deployed package needs a scanned, published fixed version"
    );
    ensure!(
        !evidence.provider_report.findings.iter().any(|finding| {
            fixed.binary_search(&finding.purl.as_str()).is_ok()
                && (finding.id == candidate.advisory_id || advisory.aliases.contains(&finding.id))
        }),
        "the deployed scan still reports the advisory or an alias"
    );
    Ok((key, fixed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proves_only_explicit_fixed_versions_with_complete_nonmatching_evidence() -> Result<()> {
        let candidate = RemediationCandidate::fixture();
        let mut advisory = FixedAdvisory {
            modified: "2026-12-04T00:00:00Z".into(),
            aliases: vec!["ALIAS-1".into()],
            fixed: [("pkg:npm/example".into(), ["1.1.0".into()].into())].into(),
        };
        let mut evidence = ScanEvidence {
            status: "queried".into(),
            queried_purls: vec!["pkg:npm/example@1.1.0".into()],
            provider_report: Matches { findings: vec![] },
        };
        assert_eq!(
            prove(&candidate, &evidence, &advisory)?.1,
            ["pkg:npm/example@1.1.0"]
        );
        evidence.status = "partial".into();
        assert!(prove(&candidate, &evidence, &advisory).is_err());
        evidence.status = "queried".into();
        evidence.provider_report.findings.push(Finding {
            purl: evidence.queried_purls[0].clone(),
            id: "ALIAS-1".into(),
            modified: advisory.modified.clone(),
        });
        assert!(prove(&candidate, &evidence, &advisory).is_err());
        evidence.provider_report.findings.clear();
        evidence
            .queried_purls
            .insert(0, "pkg:npm/example@1.0.0".into());
        assert!(prove(&candidate, &evidence, &advisory).is_err());
        evidence.queried_purls.remove(0);
        advisory.fixed.clear();
        advisory
            .fixed
            .insert("pkg:npm/other".into(), ["1.1.0".into()].into());
        assert!(prove(&candidate, &evidence, &advisory).is_err());
        Ok(())
    }

    #[test]
    fn grype_check_rejects_alias_conflicts_and_preserves_unknown_coverage() -> Result<()> {
        const FIXED: &str = "pkg:npm/example@1.1.0";
        let mut report: grype::GrypeReport = serde_json::from_value(json!({
            "provider": "grype",
            "provider_version": "0.122.0",
            "database": { "schema_version": "v6.1.10", "built": "2026-12-08T00:00:00Z" },
            "coverage": { "inventory_components": 1, "provider_matches": 1, "provider_ignored_matches": 0 },
            "findings": [{
                "vulnerability": {
                    "id": "CVE-2024-12345", "namespace": "github:language:javascript",
                    "severity": "High", "fix": { "state": "fixed", "versions": ["1.1.1"] }
                },
                "artifact": { "name": "example", "type": "npm", "version": "1.1.0", "purl": FIXED },
                "match_types": ["exact-direct-match"]
            }]
        }))?;
        let aliases = vec!["CVE-2024-12345".to_owned()];
        let advisory = "GHSA-35jh-r3h4-6jhm";
        let key = package_key(&FIXED.parse()?);
        let check = |report: &grype::GrypeReport| {
            reject_grype_contradiction(report, advisory, &aliases, &key, &[FIXED])
        };
        assert!(
            check(&report).is_err(),
            "the deployed selector still matches an explicit alias"
        );
        report.findings[0].artifact.version = "1.0.0".into();
        report.findings[0].artifact.purl = Some("pkg:npm/example@1.0.0".into());
        assert!(
            check(&report).is_err(),
            "the alias covers another selector of the same package"
        );
        report.findings[0].artifact.purl = None;
        assert!(
            check(&report).is_err(),
            "an unresolved identity leaves the check inconclusive"
        );
        report.findings[0].artifact.purl = Some("pkg:npm/unrelated@1.0.0".into());
        check(&report)?;
        report.findings.clear();
        report.coverage.provider_matches = 0;
        check(&report)?;
        report.coverage.provider_ignored_matches = 1;
        assert!(
            check(&report).is_err(),
            "ignored evidence leaves the check inconclusive"
        );
        report.coverage.provider_ignored_matches = 0;
        assert!(reject_grype_contradiction(&report, "FIXTURE-1", &[], &key, &[FIXED]).is_err());
        Ok(())
    }
}
