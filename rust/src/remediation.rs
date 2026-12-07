use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use packageurl::PackageUrl;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::osv::{self, FixedAdvisory};
use crate::providers::Finding;
use crate::store::{advisory::AdvisoryStore, remediation::RemediationCandidate};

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
            && scan.provenance.id > candidate.affected_observation
            && scan.id > candidate.affected_scan,
        "scan a newer deployed inventory observation before verifying a fix"
    );
    if provider == crate::grype::NAME {
        return crate::grype_remediation::verify(store, &candidate, &scan, occurrence).await;
    }
    let evidence: ScanEvidence = serde_json::from_slice(&scan.report)
        .context("the scan lacks exact selectors; run a new OSV scan")?;
    let advisory = osv::fixed_advisory(&candidate.advisory_id).await?;
    let (package_key, fixed) = prove(&candidate, &evidence, &advisory)?;
    let id = store
        .record_remediation(
            &candidate,
            &scan,
            &package_key,
            &advisory.modified,
            &serde_json::to_vec(&fixed)?,
        )
        .await?;
    Ok(
        json!({"id": id, "occurrence_id": occurrence, "fixed_scan_id": scan.id, "fixed_purls": fixed}),
    )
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
}
