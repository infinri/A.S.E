use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use anyhow::{Context, Result, ensure};
#[cfg(test)]
use chrono::TimeDelta;
use chrono::{DateTime, Utc};
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::grype::{self, Finding, GrypeReport};
use crate::inventory::{Inventory, parse_cyclonedx, parse_inventory};
use crate::providers::{is_cross_provider_id, is_cve};
use crate::store::{
    StoredScan,
    advisory::AdvisoryStore,
    lifecycle::{EvaluationEvidence, OccurrenceUpdate, RoutingEvidence},
    remediation::{RemediationCandidate, RemediationProof},
};
use crate::{config::NotificationRoutes, evaluation::EvaluationOutcome};

fn supported_dpkg_release(distro: &str, release: &str) -> bool {
    match distro {
        "debian" => !release.is_empty() && release.bytes().all(|byte| byte.is_ascii_digit()),
        "ubuntu" => matches!(release, "22.04" | "24.04"),
        _ => false,
    }
}

pub(crate) fn dpkg_package_key(purl: &PackageUrl<'_>) -> Option<String> {
    if purl.ty() != "deb" || purl.subpath().is_some() || purl.qualifiers().len() != 2 {
        return None;
    }
    let (distro, release) = purl.qualifiers().get("distro")?.split_once('-')?;
    if purl.namespace() != Some(distro) || !supported_dpkg_release(distro, release) {
        return None;
    }
    let arch = purl.qualifiers().get("arch")?;
    if arch.is_empty()
        || !arch
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return None;
    }
    Some(format!("{distro}:{release}:{arch}:{}", purl.name()))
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
    grype::require_current_catalog_build(&report.database.built, now)
}

fn dpkg_release(report: &GrypeReport) -> Option<(&str, &str)> {
    let distro = report.distro.as_ref()?;
    supported_dpkg_release(&distro.name, &distro.version)
        .then_some((distro.name.as_str(), distro.version.as_str()))
}

fn direct_match(finding: &Finding, (distro, release): (&str, &str)) -> Option<PackageUrl<'static>> {
    let advisory = &finding.vulnerability;
    let artifact = &finding.artifact;
    if !is_cve(&advisory.id)
        || advisory.namespace != format!("{distro}:distro:{distro}:{release}")
        || artifact.package_type != "deb"
        || !finding.is_exact_direct_match()
        || artifact.version.is_empty()
    {
        return None;
    }
    let purl = artifact.purl.as_deref()?.parse::<PackageUrl>().ok()?;
    dpkg_package_key(&purl)?;
    (purl.qualifiers().get("distro")?.split_once('-')? == (distro, release)
        && purl.name() == artifact.name
        && purl.version() == Some(artifact.version.as_str()))
    .then_some(purl)
}

pub(crate) fn direct_dpkg_selector(
    report: &GrypeReport,
    finding: &Finding,
) -> Option<PackageUrl<'static>> {
    direct_match(finding, dpkg_release(report)?)
}

pub(crate) fn verified_fixed_version<'a>(
    report: &GrypeReport,
    finding: &'a Finding,
) -> Option<&'a str> {
    if let Some((version, _)) = crate::remediation_plan::renovate_rule(finding) {
        return Some(version);
    }
    direct_dpkg_selector(report, finding)?;
    let [fixed] = finding.vulnerability.fix.versions.as_deref()? else {
        return None;
    };
    (finding.vulnerability.fix.state == "fixed" && confirms_fix(finding, fixed)).then_some(fixed)
}

fn application_package_type(finding: &Finding) -> Option<&'static str> {
    match (
        finding.artifact.package_type.as_str(),
        finding.vulnerability.namespace.as_str(),
    ) {
        ("npm", "github:language:javascript") => Some("npm"),
        ("rust-crate", "github:language:rust") => Some("cargo"),
        ("python", "github:language:python") => Some("pypi"),
        ("java-archive", "github:language:java") => Some("maven"),
        ("go-module", "github:language:go") => Some("golang"),
        ("gem", "github:language:ruby") => Some("gem"),
        ("dotnet", "github:language:dotnet") => Some("nuget"),
        ("php-composer", "github:language:php") => Some("composer"),
        _ => None,
    }
}

pub(crate) fn direct_application_selector(
    finding: &Finding,
) -> Option<(PackageUrl<'static>, String)> {
    let artifact = &finding.artifact;
    let advisory = &finding.vulnerability;
    let purl = artifact.purl.as_deref()?.parse::<PackageUrl>().ok()?;
    let canonical = purl.to_string();
    let same_name = match (purl.ty(), purl.namespace()) {
        ("maven", Some(group)) => {
            artifact.name == purl.name()
                && finding.direct_package_name.as_deref()
                    == Some(format!("{group}:{}", purl.name()).as_str())
        }
        (_, Some(scope)) => artifact.name == format!("{scope}/{}", purl.name()),
        (_, None) => artifact.name == purl.name(),
    };
    (finding.is_exact_direct_match()
        && crate::osv::supports_package(&purl, canonical.len())
        && application_package_type(finding) == Some(purl.ty())
        && same_name
        && purl.version() == Some(artifact.version.as_str())
        && is_cross_provider_id(&advisory.id))
    .then_some((purl, canonical))
}

#[derive(Default, Serialize)]
pub(crate) struct TrackingScope {
    pub(crate) eligible_matches: usize,
    pub(crate) eligible_findings: usize,
    pub(crate) incomplete_identity_matches: usize,
    pub(crate) excluded_matches: usize,
    exclusions: BTreeMap<&'static str, usize>,
}

pub(crate) fn tracking_scope(report: &GrypeReport) -> TrackingScope {
    let mut scope = TrackingScope::default();
    let mut eligible = BTreeSet::new();
    let distro_namespace =
        dpkg_release(report).map(|(distro, release)| format!("{distro}:distro:{distro}:{release}"));
    for finding in &report.findings {
        if let Some(purl) = direct_application_selector(finding)
            .map(|(_, canonical)| canonical)
            .or_else(|| direct_dpkg_selector(report, finding).map(|purl| purl.to_string()))
        {
            eligible.insert((finding.vulnerability.id.as_str(), purl));
            scope.eligible_matches += 1;
            continue;
        }
        let namespace = finding.vulnerability.namespace.as_str();
        if finding.is_exact_direct_match()
            && (application_package_type(finding).is_some()
                || (finding.artifact.package_type == "deb"
                    && distro_namespace.as_deref() == Some(namespace)))
        {
            scope.incomplete_identity_matches += 1;
            continue;
        }
        let reason = match namespace {
            _ if !finding.is_exact_direct_match() => "indirect_match",
            "github:language:github-action" => "github_actions",
            "govulndb:language:go" => "go_vulnerability_database",
            source if source.starts_with("nvd:language:") => "nvd_language_advisory",
            _ => "unsupported_advisory_source",
        };
        *scope.exclusions.entry(reason).or_default() += 1;
        scope.excluded_matches += 1;
    }
    scope.eligible_findings = eligible.len();
    scope
}

pub(crate) async fn evaluate_scan(
    store: AdvisoryStore<'_>,
    target: i64,
    scheduled: Option<(
        &crate::store::schedule::EvaluationLease,
        i64,
        &NotificationRoutes,
    )>,
) -> Result<EvaluationOutcome> {
    let scan = store
        .latest_scan(target, Some(grype::NAME))
        .await?
        .context("target has no Grype report; run scan first")?;
    ensure!(
        scan.is_current() && scheduled.is_none_or(|(_, expected, _)| scan.id == expected),
        "the Grype report describes a different inventory selection; run scan again"
    );
    let previous = store.evaluation_generation(scan.id).await?;
    let report = read_report(&scan.report)?;
    require_current_catalog(&report, SystemTime::now().into())?;
    let inventory = parse_inventory(&store.inventory_for_snapshot(scan.snapshot_id).await?)?;
    ensure!(
        grype::inventory_packages(&inventory).count() == report.coverage.inventory_components,
        "the stored Grype report and inventory coverage disagree"
    );
    let selectors: BTreeSet<_> = grype::inventory_packages(&inventory)
        .filter_map(|component| component.purl.as_deref())
        .collect();
    let mut rollbacks = BTreeSet::new();
    let mut qualified = BTreeSet::new();
    let mut unmatched = 0;
    let release = dpkg_release(&report);
    for finding in &report.findings {
        let id = finding.vulnerability.id.as_str();
        if let Some((_, canonical)) = direct_application_selector(finding)
            && let Some(&purl) = selectors.get(canonical.as_str())
        {
            rollbacks.insert((purl, id));
            qualified.insert((purl, id));
            continue;
        }
        let purl = direct_dpkg_selector(&report, finding).map(|purl| purl.to_string());
        if let Some(&purl) = purl.as_deref().and_then(|purl| selectors.get(purl)) {
            qualified.insert((purl, id));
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
    let rollbacks: Vec<_> = rollbacks.into_iter().collect();
    let routing = scheduled
        .filter(|_| !report.findings.is_empty())
        .map(|(_, _, routes)| RoutingEvidence {
            routes,
            priorities: None,
        });
    let evidence = json!({
        "provider": grype::NAME,
        "scan_id": scan.id,
        "snapshot_id": scan.snapshot_id,
        "observation_id": scan.provenance.id,
        "database": report.database,
        "distro": report.distro,
        "dpkg_remediation_coverage": if release.is_some() { "supported_release" } else { "unknown" },
        "tracked_matches": matches.len(),
        "provider_matches": report.coverage.provider_matches,
        "inventory_components": report.coverage.inventory_components,
        "untracked_matches": unmatched,
        "npm_rollback_candidates": rollbacks.iter().filter(|(purl, _)| purl.starts_with("pkg:npm/")).count(),
        "rollback_candidates": rollbacks.len(),
        "ignored_matches": report.coverage.provider_ignored_matches,
    });
    let id = store
        .record_evaluation(
            target,
            &scan,
            previous,
            &serde_json::to_vec(&evidence)?,
            EvaluationEvidence {
                grype_rollbacks: &rollbacks,
                matches: &matches,
                // Grype scans create positive occurrences. Only explicit fix
                // evidence advances an occurrence to resolved.
                queried_purls: None,
                routing,
            },
            scheduled.map(|(lease, _, _)| lease),
        )
        .await?;
    Ok(EvaluationOutcome {
        evaluation_id: id,
        report: scheduled.is_none().then_some(evidence),
    })
}

pub(crate) async fn verify(
    store: AdvisoryStore<'_>,
    candidate: &RemediationCandidate,
    fixed_scan: &StoredScan,
    routes: &NotificationRoutes,
) -> Result<Value> {
    let affected = read_report(
        candidate
            .affected_report
            .as_deref()
            .context("the original Grype match evidence is missing")?,
    )?;
    let fixed = read_report(&fixed_scan.report)?;
    let inventory = parse_cyclonedx(&store.inventory_for_snapshot(fixed_scan.snapshot_id).await?)
        .context(
        "verified Grype distribution remediation requires CycloneDX deployment evidence",
    )?;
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
            RemediationProof {
                package_key: &key,
                advisory_modified: &fixed.database.built,
                fixed_purls: &serde_json::to_vec(&fixed_purls)?,
                checked_grype: None,
            },
            routes,
        )
        .await?;
    Ok(json!({
        "id": id,
        "occurrence_id": candidate.id,
        "fixed_scan_id": fixed_scan.id,
        "fixed_purls": fixed_purls,
        "database": fixed.database,
    }))
}

fn valid_debian_version(raw: &str) -> bool {
    static VERSION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\A[0-9][A-Za-z0-9.+:~]*(?:-[A-Za-z0-9.+:~-]*[A-Za-z0-9.+~])?\z")
            .expect("valid Debian version pattern")
    });
    if raw.len() > 256 {
        return false;
    }
    let version = match raw.split_once(':') {
        Some((epoch, rest))
            if !epoch.is_empty()
                && epoch.bytes().all(|byte| byte.is_ascii_digit())
                && epoch.parse::<i32>().is_ok() =>
        {
            rest
        }
        Some(_) => return false,
        None => raw,
    };
    if let Some((_, revision)) = version.rsplit_once('-')
        && revision.contains(':')
    {
        return false;
    }
    VERSION.is_match(version)
}

fn confirms_fix(finding: &Finding, deployed: &str) -> bool {
    let Some(versions) = finding.vulnerability.fix.versions.as_deref() else {
        return false;
    };
    let affected = finding.artifact.version.as_str();
    if !valid_debian_version(affected)
        || !valid_debian_version(deployed)
        || !deb_version::compare_versions(affected, deployed).is_lt()
    {
        return false;
    }
    if versions.iter().any(|fixed| fixed == deployed) {
        return true;
    }
    let [fixed] = versions else { return false };
    let Some(bound) = finding
        .direct_version_constraint
        .as_deref()
        .and_then(|constraint| constraint.strip_suffix(" (deb)"))
        .and_then(|constraint| constraint.strip_prefix('<'))
        .map(str::trim)
    else {
        return false;
    };
    if bound != fixed {
        return false;
    }
    valid_debian_version(fixed)
        && deb_version::compare_versions(affected, fixed).is_lt()
        && deb_version::compare_versions(deployed, fixed).is_ge()
}

fn prove<'a>(
    candidate: &RemediationCandidate,
    affected: &GrypeReport,
    fixed: &GrypeReport,
    inventory: &'a Inventory,
    now: DateTime<Utc>,
) -> Result<(String, BTreeSet<&'a str>)> {
    let release = dpkg_release(affected)
        .context("the affected Grype report lacks a supported distribution release")?;
    ensure!(
        dpkg_release(fixed) == Some(release)
            && affected.provider_version == fixed.provider_version
            && affected.database.schema_version == fixed.database.schema_version
            && affected.database.built == fixed.database.built,
        "scan both inventories from the same distribution release with the same Grype version and database build"
    );
    require_current_catalog(fixed, now)?;
    ensure!(
        affected.coverage.provider_ignored_matches == 0
            && fixed.coverage.provider_ignored_matches == 0
            && fixed.coverage.inventory_components == inventory.components.len(),
        "the Grype scans lack complete evidence for verification"
    );

    let original = candidate.purl.parse::<PackageUrl>()?;
    let key = dpkg_package_key(&original).context("missing qualified affected dpkg selector")?;
    let published: Vec<_> = affected
        .findings
        .iter()
        .filter(|finding| {
            finding.vulnerability.id == candidate.advisory_id
                && direct_match(finding, release).as_ref() == Some(&original)
        })
        .collect();
    ensure!(
        !published.is_empty()
            && published
                .iter()
                .all(|finding| finding.vulnerability.fix.state == "fixed"
                    && finding.vulnerability.fix.versions.is_some()),
        "the affected distribution advisory lacks a directly matched published fix"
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
        let installed = dpkg_package_key(&purl)
            .context("the deployed package has an incomplete dpkg selector")?;
        if installed != key {
            continue;
        }
        ensure!(
            purl.version().is_some_and(|version| {
                Some(version) != original.version()
                    && published
                        .iter()
                        .all(|finding| confirms_fix(finding, version))
            }),
            "each deployed instance must satisfy the published distribution fix evidence"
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
                            .is_ok_and(|purl| dpkg_package_key(&purl).as_ref() == Some(&key))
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
    fn guarded_rollback_checks_search_coordinates_and_provider_identity() -> Result<()> {
        let mut finding: Finding = serde_json::from_value(json!({
            "artifact":{"name":"log4j-core","type":"java-archive","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","version":"2.14.1"},
            "vulnerability":{"id":"GHSA-jfh8-c2jp-5v3q","namespace":"github:language:java","severity":"Critical","fix":{"state":"fixed"}},
            "match_types":["exact-direct-match"],"direct_package_name":"org.apache.logging.log4j:log4j-core"
        }))?;
        assert!(direct_application_selector(&finding).is_some());
        finding.direct_package_name = Some("other.group:log4j-core".into());
        assert!(direct_application_selector(&finding).is_none());
        finding.direct_package_name = None;
        assert!(direct_application_selector(&finding).is_none());
        finding.artifact = serde_json::from_value(
            json!({"name":"flask","type":"python","version":"0.12.2","purl":"pkg:pypi/flask@0.12.2"}),
        )?;
        assert!(direct_application_selector(&finding).is_none());
        finding.vulnerability.namespace = "github:language:python".into();
        assert!(direct_application_selector(&finding).is_some());
        finding.match_types.insert("cpe-match".into());
        assert!(direct_application_selector(&finding).is_none());
        Ok(())
    }

    #[test]
    fn ubuntu_matches_require_the_same_supported_release_in_all_evidence() {
        let mut finding = report(true).findings.remove(0);
        finding.vulnerability.namespace = "ubuntu:distro:ubuntu:22.04".into();
        finding.artifact.purl =
            Some("pkg:deb/ubuntu/openssl@1.0?arch=amd64&distro=ubuntu-22.04".into());
        assert!(direct_match(&finding, ("ubuntu", "22.04")).is_some());
        assert!(direct_match(&finding, ("debian", "12")).is_none());
        finding.artifact.purl =
            Some("pkg:deb/debian/openssl@1.0?arch=amd64&distro=ubuntu-22.04".into());
        assert!(direct_match(&finding, ("ubuntu", "22.04")).is_none());
        finding.vulnerability.namespace = "ubuntu:distro:ubuntu:24.04".into();
        finding.artifact.purl =
            Some("pkg:deb/ubuntu/openssl@1.0?arch=amd64&distro=ubuntu-24.04".into());
        assert!(direct_match(&finding, ("ubuntu", "24.04")).is_some());
        assert!(direct_match(&finding, ("ubuntu", "22.04")).is_none());
        assert!(direct_match(&finding, ("ubuntu", "26.04")).is_none());
    }

    #[test]
    fn noble_remediation_requires_the_published_fix_on_the_same_deployed_package() -> Result<()> {
        // Canonical USN-6986-1 fixes CVE-2024-6119 in Noble at 3.0.13-0ubuntu3.4.
        let selector = |version: &str| {
            format!("pkg:deb/ubuntu/openssl@{version}?arch=amd64&distro=ubuntu-24.04")
        };
        let mut candidate = RemediationCandidate::fixture();
        candidate.purl = selector("3.0.13-0ubuntu3.3");
        candidate.advisory_id = "CVE-2024-6119".into();
        let mut affected = report(true);
        let mut fixed = report(false);
        affected.distro.as_mut().unwrap().name = "ubuntu".into();
        affected.distro.as_mut().unwrap().version = "24.04".into();
        fixed.distro = Some(grype::Distro {
            name: "ubuntu".into(),
            version: "24.04".into(),
        });
        let finding = &mut affected.findings[0];
        finding.artifact.version = "3.0.13-0ubuntu3.3".into();
        finding.artifact.purl = Some(candidate.purl.clone());
        finding.vulnerability.id.clone_from(&candidate.advisory_id);
        finding.vulnerability.namespace = "ubuntu:distro:ubuntu:24.04".into();
        finding.vulnerability.fix.versions = Some(vec!["3.0.13-0ubuntu3.4".into()]);
        finding.direct_version_constraint = Some("< 3.0.13-0ubuntu3.4 (deb)".into());

        let now = DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")?.to_utc();
        let exact = selector("3.0.13-0ubuntu3.4");
        let later = selector("3.0.13-0ubuntu3.12");
        let check = |affected: &GrypeReport, fixed: &GrypeReport, purl, time| -> Result<()> {
            prove(&candidate, affected, fixed, &inventory(&[purl])?, time)?;
            Ok(())
        };
        check(&affected, &fixed, Some(exact.as_str()), now)?;
        check(&affected, &fixed, Some(later.as_str()), now)?;
        assert!(check(&affected, &fixed, Some(candidate.purl.as_str()), now).is_err());
        let wrong_arch = exact.replace("amd64", "arm64");
        let wrong_release = exact.replace("24.04", "22.04");
        assert!(check(&affected, &fixed, Some(&wrong_arch), now).is_err());
        assert!(check(&affected, &fixed, Some(&wrong_release), now).is_err());
        assert!(check(&affected, &fixed, None, now).is_err());
        assert!(check(&affected, &fixed, Some(&exact), now + TimeDelta::days(6)).is_err());
        fixed.findings = serde_json::from_value(serde_json::to_value(&affected.findings)?)?;
        assert!(check(&affected, &fixed, Some(&exact), now).is_err());
        fixed.findings.clear();
        affected.findings[0]
            .vulnerability
            .fix
            .versions
            .as_mut()
            .unwrap()
            .push("3.0.13-0ubuntu3.5".into());
        assert!(check(&affected, &fixed, Some(&later), now).is_err());
        fixed.distro.as_mut().unwrap().version = "22.04".into();
        assert!(check(&affected, &fixed, Some(&exact), now).is_err());
        Ok(())
    }

    #[test]
    fn grype_proof_accepts_later_debian_revisions_only_with_a_matching_upper_bound() -> Result<()> {
        let mut affected = report(true);
        let mut candidate = RemediationCandidate::fixture();
        candidate.purl = AFFECTED.into();
        candidate.advisory_id = ADVISORY.into();
        let fixed = report(false);
        let now = DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")?.to_utc();
        affected.findings[0].vulnerability.fix.versions = Some(vec!["1.1-1~deb12u2".into()]);
        affected.findings[0].direct_version_constraint = Some("< 1.1-1~deb12u2 (deb)".into());
        let check = |affected: &GrypeReport, version: &str| -> Result<()> {
            let selector = FIXED.replace("@1.1?", &format!("@{version}?"));
            prove(
                &candidate,
                affected,
                &fixed,
                &inventory(&[Some(&selector)])?,
                now,
            )?;
            Ok(())
        };
        check(&affected, "1.1-1~deb12u10")?;
        check(&affected, "1%3A1.0")?;
        for version in ["1.1-1~deb12u1", "1.1-1~deb12u2~rc1", "unknown"] {
            assert!(check(&affected, version).is_err());
        }
        affected.findings[0].vulnerability.fix.versions = Some(vec!["1a".into()]);
        affected.findings[0].direct_version_constraint = Some("< 1a (deb)".into());
        affected.findings[0].artifact.version = "0.9".into();
        // dpkg orders 1a0~1 below 1a even though the numeric run is present.
        assert!(confirms_fix(&affected.findings[0], "1a0"));
        assert!(!confirms_fix(&affected.findings[0], "1a0~1"));
        affected.findings[0].artifact.version = "1.0".into();
        affected.findings[0].vulnerability.fix.versions = Some(vec!["1.1-1~deb12u2".into()]);
        for constraint in [
            None,
            Some("<= 1.1-1~deb12u2 (deb)"),
            Some("< 1.1 (deb)"),
            Some("< 1.1-1~deb12u2 (rpm)"),
        ] {
            affected.findings[0].direct_version_constraint = constraint.map(str::to_string);
            assert!(check(&affected, "1.2").is_err());
        }
        Ok(())
    }

    #[test]
    fn grype_proof_rejects_invalid_or_nonadvancing_exact_debian_fixes() {
        let mut report = report(true);
        let finding = &mut report.findings[0];
        finding.vulnerability.fix.versions =
            Some(vec!["unknown".into(), "1.0-0".into(), "1.1".into()]);
        assert!(!confirms_fix(finding, "unknown"));
        assert!(!confirms_fix(finding, "1.0-0"));
        assert!(confirms_fix(finding, "1.1"));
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
