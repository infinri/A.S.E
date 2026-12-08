use std::collections::BTreeSet;
use std::time::SystemTime;

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use packageurl::PackageUrl;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::grype::{self, Finding, GrypeReport};
use crate::intelligence::is_cve;
use crate::inventory::{Inventory, parse_cyclonedx};
use crate::store::{
    StoredScan,
    advisory::AdvisoryStore,
    lifecycle::{EvaluationEvidence, OccurrenceUpdate},
    remediation::RemediationCandidate,
};

pub(crate) fn debian_package_key(purl: &PackageUrl<'_>) -> Option<String> {
    if purl.ty() != "deb"
        || purl.namespace() != Some("debian")
        || purl.subpath().is_some()
        || purl.qualifiers().len() != 2
    {
        return None;
    }
    let release = purl.qualifiers().get("distro")?.strip_prefix("debian-")?;
    let arch = purl.qualifiers().get("arch")?;
    if release.is_empty()
        || !release.bytes().all(|byte| byte.is_ascii_digit())
        || arch.is_empty()
        || !arch
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return None;
    }
    Some(format!("debian:{release}:{arch}:{}", purl.name()))
}

#[derive(Deserialize)]
struct StoredReport {
    status: String,
    provider_report: GrypeReport,
}

pub(crate) fn read_report(raw: &[u8]) -> Result<GrypeReport> {
    let stored: StoredReport =
        serde_json::from_slice(raw).context("could not read the stored Grype evidence")?;
    let report = stored.provider_report;
    ensure!(
        stored.status == "provider_report"
            && report.provider == grype::NAME
            && report.coverage.provider_matches == report.findings.len(),
        "stored Grype evidence is inconsistent"
    );
    Ok(report)
}

pub(crate) fn require_current_catalog(report: &GrypeReport, now: DateTime<Utc>) -> Result<()> {
    let built = DateTime::parse_from_rfc3339(&report.database.built)
        .context("invalid Grype database build timestamp")?;
    let age = now.signed_duration_since(built);
    ensure!(
        (TimeDelta::zero()..=TimeDelta::days(5)).contains(&age),
        "the Grype database build is not current; refresh it and scan again"
    );
    Ok(())
}

fn debian_release(report: &GrypeReport) -> Option<&str> {
    let distro = report.distro.as_ref()?;
    let version = distro.version.as_str();
    (distro.name == "debian"
        && !version.is_empty()
        && version.bytes().all(|byte| byte.is_ascii_digit()))
    .then_some(version)
}

fn direct_match(finding: &Finding, release: &str) -> Option<PackageUrl<'static>> {
    let advisory = &finding.vulnerability;
    let artifact = &finding.artifact;
    if !is_cve(&advisory.id)
        || advisory.namespace != format!("debian:distro:debian:{release}")
        || artifact.package_type != "deb"
        || finding.match_types.len() != 1
        || !finding.match_types.contains("exact-direct-match")
        || artifact.version.is_empty()
    {
        return None;
    }
    let purl = artifact.purl.as_deref()?.parse::<PackageUrl>().ok()?;
    debian_package_key(&purl)?;
    (purl.qualifiers().get("distro")?.strip_prefix("debian-")? == release
        && purl.name() == artifact.name
        && purl.version() == Some(artifact.version.as_str()))
    .then_some(purl)
}

pub(crate) async fn evaluate(store: AdvisoryStore<'_>, target: i64) -> Result<Value> {
    let scan = store
        .latest_scan(target, Some(grype::NAME))
        .await?
        .context("target has no Grype report; run scan first")?;
    ensure!(
        scan.current_inventory && scan.current_provenance,
        "the Grype report describes a different inventory selection; run scan again"
    );
    let previous = store.evaluation_generation(scan.id).await?;
    let report = read_report(&scan.report)?;
    require_current_catalog(&report, SystemTime::now().into())?;
    let inventory = parse_cyclonedx(&store.inventory_for_snapshot(scan.snapshot_id).await?)?;
    ensure!(
        inventory.components.len() == report.coverage.inventory_components,
        "the stored Grype report and inventory coverage disagree"
    );
    let selectors: BTreeSet<_> = inventory
        .components
        .iter()
        .filter_map(|component| component.purl.as_deref())
        .collect();
    let mut qualified = BTreeSet::new();
    let mut unmatched = 0;
    let release = debian_release(&report);
    for finding in &report.findings {
        let purl = release
            .and_then(|release| direct_match(finding, release))
            .map(|purl| purl.to_string());
        if let Some(purl) = purl.filter(|purl| selectors.contains(purl.as_str())) {
            qualified.insert((purl, finding.vulnerability.id.as_str()));
        } else {
            unmatched += 1;
        }
    }
    let matches: Vec<_> = qualified
        .iter()
        .map(|(purl, id)| OccurrenceUpdate {
            purl,
            advisory_id: id,
            withdrawn: false,
        })
        .collect();
    let evidence = json!({
        "provider": grype::NAME,
        "scan_id": scan.id,
        "snapshot_id": scan.snapshot_id,
        "observation_id": scan.provenance.id,
        "database": report.database,
        "distro": report.distro,
        "tracked_matches": matches.len(),
        "untracked_matches": unmatched,
        "ignored_matches": report.coverage.provider_ignored_matches,
    });
    let id = store
        .record_evaluation(
            target,
            &scan,
            previous,
            &serde_json::to_vec(&evidence)?,
            EvaluationEvidence {
                matches: &matches,
                // Grype scans create positive occurrences. Only explicit fix
                // evidence advances an occurrence to resolved.
                queried_purls: None,
                routing: None,
            },
            None,
        )
        .await?;
    Ok(json!({ "evaluation_id": id, "report": evidence }))
}

pub(crate) async fn verify(
    store: AdvisoryStore<'_>,
    candidate: &RemediationCandidate,
    fixed_scan: &StoredScan,
    occurrence: i64,
) -> Result<Value> {
    let affected = read_report(
        candidate
            .affected_report
            .as_deref()
            .context("the original Grype match evidence is missing")?,
    )?;
    let fixed = read_report(&fixed_scan.report)?;
    let inventory = parse_cyclonedx(&store.inventory_for_snapshot(fixed_scan.snapshot_id).await?)?;
    let (key, fixed_purls) = prove(
        candidate,
        &affected,
        &fixed,
        &inventory,
        SystemTime::now().into(),
    )?;
    let id = store
        .record_remediation(
            candidate,
            fixed_scan,
            &key,
            &fixed.database.built,
            &serde_json::to_vec(&fixed_purls)?,
        )
        .await?;
    Ok(json!({
        "id": id,
        "occurrence_id": occurrence,
        "fixed_scan_id": fixed_scan.id,
        "fixed_purls": fixed_purls,
        "database": fixed.database,
    }))
}

fn prove<'a>(
    candidate: &RemediationCandidate,
    affected: &GrypeReport,
    fixed: &GrypeReport,
    inventory: &'a Inventory,
    now: DateTime<Utc>,
) -> Result<(String, BTreeSet<&'a str>)> {
    let release =
        debian_release(affected).context("the affected Grype report lacks a Debian release")?;
    ensure!(
        debian_release(fixed) == Some(release)
            && affected.provider_version == fixed.provider_version
            && affected.database.schema_version == fixed.database.schema_version
            && affected.database.built == fixed.database.built,
        "scan both Debian inventories with the same Grype version and database build"
    );
    require_current_catalog(fixed, now)?;
    ensure!(
        affected.coverage.provider_ignored_matches == 0
            && fixed.coverage.provider_ignored_matches == 0
            && fixed.coverage.inventory_components == inventory.components.len(),
        "the Grype scans lack complete evidence for verification"
    );

    let original = candidate.purl.parse::<PackageUrl>()?;
    let key =
        debian_package_key(&original).context("missing qualified affected Debian selector")?;
    let published: Vec<_> = affected
        .findings
        .iter()
        .filter(|finding| {
            finding.vulnerability.id == candidate.advisory_id
                && direct_match(finding, release).as_ref() == Some(&original)
        })
        .map(|finding| &finding.vulnerability.fix)
        .collect();
    ensure!(
        !published.is_empty()
            && published
                .iter()
                .all(|fix| fix.state == "fixed" && fix.versions.is_some()),
        "the affected Debian advisory lacks a directly matched published fix"
    );

    let mut fixed_purls = BTreeSet::new();
    for component in &inventory.components {
        let purl = component
            .purl
            .as_deref()
            .and_then(|purl| purl.parse::<PackageUrl>().ok());
        if component.name == original.name() && purl.is_none() {
            anyhow::bail!("the deployed package has incomplete inventory coverage");
        }
        let Some(purl) = purl.filter(|purl| purl.ty() == "deb" && purl.name() == original.name())
        else {
            continue;
        };
        let installed = debian_package_key(&purl)
            .context("the deployed package has an incomplete Debian selector")?;
        if installed != key {
            continue;
        }
        ensure!(
            purl.version().is_some_and(|version| {
                Some(version) != original.version()
                    && published.iter().all(|fix| {
                        fix.versions
                            .as_ref()
                            .is_some_and(|versions| versions.iter().any(|fixed| fixed == version))
                    })
            }),
            "each deployed instance must be at an explicit Debian fixed version"
        );
        fixed_purls.insert(
            component
                .purl
                .as_deref()
                .context("missing deployed selector")?,
        );
    }
    ensure!(
        !fixed_purls.is_empty(),
        "the deployed inventory must contain the same qualified package at a published fix"
    );
    ensure!(
        !fixed.findings.iter().any(|finding| {
            finding.vulnerability.id == candidate.advisory_id
                && (finding.artifact.name == original.name()
                    || finding.artifact.purl.as_deref().is_some_and(|purl| {
                        purl.parse::<PackageUrl>()
                            .is_ok_and(|purl| debian_package_key(&purl).as_ref() == Some(&key))
                    }))
        }),
        "the deployed Grype scan still reports the advisory for this package"
    );
    Ok((key, fixed_purls))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADVISORY: &str = "CVE-2024-2511";
    const AFFECTED: &str = "pkg:deb/debian/openssl@1.0?arch=amd64&distro=debian-12";
    const FIXED: &str = "pkg:deb/debian/openssl@1.1?arch=amd64&distro=debian-12";

    fn report(positive: bool) -> GrypeReport {
        let finding = json!({
            "vulnerability": {
                "id": ADVISORY,
                "namespace": "debian:distro:debian:12",
                "severity": "Medium",
                "fix": {"state": "fixed", "versions": ["1.1"]}
            },
            "artifact": {"name": "openssl", "type": "deb", "version": "1.0", "purl": AFFECTED},
            "match_types": ["exact-direct-match"]
        });
        serde_json::from_value(json!({
            "provider": "grype",
            "provider_version": "0.122.0",
            "database": {"schema_version": "v6.1.10", "built": "2026-12-07T06:29:24Z"},
            "distro": {"name": "debian", "version": "12"},
            "coverage": {
                "inventory_components": 1,
                "provider_ignored_matches": 0,
                "provider_matches": usize::from(positive)
            },
            "findings": if positive { vec![finding] } else { vec![] },
        }))
        .unwrap()
    }

    fn inventory(purls: &[Option<&str>]) -> Result<Inventory> {
        let components: Vec<_> = purls
            .iter()
            .map(|purl| json!({"type": "library", "name": "openssl", "purl": purl}))
            .collect();
        parse_cyclonedx(&serde_json::to_vec(&json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components
        }))?)
    }

    #[test]
    fn grype_proof_requires_complete_deployed_package_and_exact_published_fix() -> Result<()> {
        let mut candidate = RemediationCandidate::fixture();
        candidate.purl = AFFECTED.into();
        candidate.advisory_id = ADVISORY.into();
        let affected = report(true);
        let mut fixed = report(false);
        let now = DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")?.to_utc();
        let valid = inventory(&[Some(FIXED)])?;
        let (_, purls) = prove(&candidate, &affected, &fixed, &valid, now)?;
        assert_eq!(purls, BTreeSet::from([FIXED]));

        for components in [
            vec![],
            vec![None],
            vec![Some(AFFECTED)],
            vec![Some(
                "pkg:deb/debian/openssl@1.2?arch=amd64&distro=debian-12",
            )],
            vec![Some(
                "pkg:deb/debian/openssl@1.1?arch=arm64&distro=debian-12",
            )],
            vec![Some(
                "pkg:deb/debian/openssl@1.1?arch=amd64&distro=debian-11",
            )],
            vec![Some("pkg:deb/debian/openssl@1.1?distro=debian-12")],
            vec![Some(FIXED), Some(AFFECTED)],
            vec![Some(FIXED), None],
        ] {
            fixed.coverage.inventory_components = components.len();
            assert!(prove(&candidate, &affected, &fixed, &inventory(&components)?, now).is_err());
        }
        fixed.coverage.inventory_components = 1;
        assert!(
            prove(
                &candidate,
                &affected,
                &fixed,
                &valid,
                now + TimeDelta::days(6)
            )
            .is_err()
        );
        fixed.coverage.provider_ignored_matches = 1;
        assert!(prove(&candidate, &affected, &fixed, &valid, now).is_err());
        fixed.coverage.provider_ignored_matches = 0;

        fixed.database.schema_version = "v6.2.0".into();
        assert!(prove(&candidate, &affected, &fixed, &valid, now).is_err());
        let fixed = report(true);
        assert!(prove(&candidate, &affected, &fixed, &valid, now).is_err());

        let fixed = report(false);
        let mut affected = report(true);
        affected.findings[0].match_types = BTreeSet::from(["cpe-match".into()]);
        assert!(prove(&candidate, &affected, &fixed, &valid, now).is_err());
        Ok(())
    }
}
