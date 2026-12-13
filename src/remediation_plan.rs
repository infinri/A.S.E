use std::{borrow::Cow, time::SystemTime};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{grype, grype_remediation, inventory::parse_cyclonedx, store::advisory::AdvisoryStore};

#[derive(clap::Args, Deserialize)]
pub struct Selection {
    #[arg(long)]
    pub advisory: String,
    #[arg(long)]
    pub purl: String,
}

pub async fn build(store: AdvisoryStore<'_>, target: i64, query: &Selection) -> Result<Value> {
    let mut plan = json!({"target":target, "advisory":query.advisory, "purl":query.purl,
        "status":"unknown", "repository_compatibility":"unknown"});
    let Some(scan) = store.latest_scan(target, Some(grype::NAME)).await? else {
        plan["reason"] = json!("no_stored_grype_scan");
        return Ok(plan);
    };
    plan["scan_id"] = json!(scan.id);
    plan["snapshot_id"] = json!(scan.snapshot_id);
    if !(scan.current_inventory && scan.current_provenance) {
        plan["reason"] = json!("inventory_selection_changed");
        return Ok(plan);
    }
    let report = grype_remediation::read_report(&scan.report)?;
    if grype_remediation::require_current_catalog(&report, SystemTime::now().into()).is_err() {
        plan["reason"] = json!("catalog_date_unconfirmed");
        return Ok(plan);
    }
    let inventory = parse_cyclonedx(&store.inventory_for_snapshot(scan.snapshot_id).await?)?;
    if !inventory
        .components
        .iter()
        .any(|c| c.purl.as_ref() == Some(&query.purl))
    {
        plan["reason"] = json!("package_not_in_snapshot");
        return Ok(plan);
    }
    let matches: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.vulnerability.id == query.advisory && f.artifact.purl.as_deref() == Some(&query.purl)
        })
        .collect();
    if let [finding] = matches.as_slice()
        && let Some((fixed, rule)) = renovate_rule(finding)
    {
        let selected = store.latest_scan(target, Some(grype::NAME)).await?;
        ensure!(
            selected.is_some_and(|latest| latest.id == scan.id
                && latest.current_inventory
                && latest.current_provenance),
            "Grype evidence changed while preparing the plan; rerun remediation-plan"
        );
        plan["status"] = json!("candidate_for_review");
        plan["fixed_version"] = json!(fixed);
        plan["renovate_package_rule"] = rule;
    } else {
        plan["reason"] = json!("no_unambiguous_supported_fix");
    }
    Ok(plan)
}

pub async fn renovate_config(
    db: &crate::runtime::Database,
    target: i64,
    query: &Selection,
    approved_scan: Option<i64>,
    reviewers: &[String],
    reviewed: Option<&Value>,
) -> Result<Value> {
    let source = db.advisory().target_source(target).await?;
    let remote = crate::discovery_sources::registered_remote(&source)?
        .context("target must be a hosted repository")?;
    let (platform, repository) = if let Some(path) = remote.strip_prefix("github:") {
        ("github", path)
    } else {
        let path = remote
            .strip_prefix("git+https://gitlab.com/")
            .context("select a GitHub or GitLab repository target")?;
        let path = path.strip_suffix(".git").unwrap_or(path);
        crate::discovery_sources::registered_remote(&format!("gitlab:{path}"))?;
        ("gitlab", path)
    };
    let plan = build(db.advisory(), target, query).await?;
    if let Some(reviewed) = reviewed {
        ensure!(
            reviewed == &plan,
            "reviewed plan differs from current evidence"
        );
    }
    ensure!(
        plan["status"] == "candidate_for_review",
        "no reviewable plan: {}",
        plan["reason"]
    );
    if let Some(approved) = approved_scan {
        ensure!(
            plan["scan_id"].as_i64() == Some(approved),
            "selected scan differs from the reviewed plan"
        );
    }
    let mut rule = plan["renovate_package_rule"].clone();
    rule["enabled"] = json!(true);
    let hash = Sha256::digest(serde_json::to_vec(&(&query.advisory, &query.purl))?);
    let mut config = json!({
        "platform":platform,"repositories":[repository],"autodiscover":false,
        "requireConfig":"ignored","inheritConfig":false,"onboarding":false,
        "automerge":false,"platformAutomerge":false,"pruneStaleBranches":false,
        "branchPrefix":format!("ase-remediation/{target}/{hash:x}/"),
        "dependencyDashboard":{"enabled":true,"title":format!("A.S.E. remediation approval for {} ({})", query.advisory, query.purl)},
        "enabledManagers":rule["matchManagers"],"vulnerabilityAlerts":{"enabled":false},
        "osvVulnerabilityAlerts":false,"lockFileMaintenance":{"enabled":false},
        "allowScripts":false,"allowPlugins":false,"allowedCommands":[],"allowedUnsafeExecutions":[],
        "packageRules":[{"matchManagers":rule["matchManagers"],"enabled":false},rule]
    });
    if !reviewers.is_empty() {
        ensure!(reviewers.len() <= 20, "select at most twenty reviewers");
        for reviewer in reviewers {
            let name = if platform == "github" {
                reviewer.strip_prefix("team:").unwrap_or(reviewer)
            } else {
                reviewer.as_str()
            };
            ensure!(
                !name.is_empty()
                    && name.len() <= 255
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                "invalid repository reviewer"
            );
        }
        config["reviewers"] = json!(reviewers);
    }
    if approved_scan.is_none() {
        config["dryRun"] = json!("full");
    }
    Ok(config)
}

pub(crate) fn registry_name<'a>(ecosystem: &str, name: &'a str) -> Cow<'a, str> {
    match ecosystem {
        "nuget" => name.to_ascii_lowercase().into(),
        "pypi" => name
            .split(['-', '_', '.'])
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-")
            .to_ascii_lowercase()
            .into(),
        _ => name.into(),
    }
}

pub(crate) fn renovate_rule(finding: &grype::Finding) -> Option<(&str, Value)> {
    let selector = grype_remediation::direct_application_selector(finding)?;
    let purl = selector.parse::<packageurl::PackageUrl>().ok()?;
    let versions = finding.vulnerability.fix.versions.as_deref()?;
    let [fixed] = versions else { return None };
    let (managers, datasource): (&[&str], &str) = match purl.ty() {
        "cargo" => (&["cargo"], "crate"),
        "npm" => (&["npm"], "npm"),
        "composer" => (&["composer"], "packagist"),
        "pypi" => (&["poetry", "pep621", "pip_requirements", "pipenv"], "pypi"),
        "maven" => (&["maven", "gradle"], "maven"),
        "nuget" => (&["nuget"], "nuget"),
        "golang" => (&["gomod"], "go"),
        "gem" => (&["bundler"], "rubygems"),
        _ => return None,
    };
    let name = if purl.ty() == "maven" {
        finding.direct_package_name.as_deref()?
    } else {
        &finding.artifact.name
    };
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"@/:._-".contains(&b))
        || finding.vulnerability.fix.state != "fixed"
    {
        return None;
    }
    let current = purl.version()?;
    let mut rule = json!({"matchManagers":managers,"matchDatasources":[datasource],
        "matchPackageNames":[name],"dependencyDashboardApproval":true,
        "rangeStrategy":"in-range-only","automerge":false});
    if matches!(purl.ty(), "cargo" | "npm") {
        let next = semver::Version::parse(fixed).ok()?;
        if next <= semver::Version::parse(current).ok()?
            || !next.pre.is_empty()
            || !next.build.is_empty()
        {
            return None;
        }
        rule["matchCurrentVersion"] = json!(format!("={current}"));
        rule["allowedVersions"] = json!(format!("={fixed}"));
        return Some((fixed, rule));
    }
    let reported_fix = fixed;
    let (current, fixed, prefix) = if purl.ty() == "golang" {
        (
            current.strip_prefix('v').unwrap_or(current),
            fixed.strip_prefix('v').unwrap_or(fixed),
            "v?",
        )
    } else {
        (current, fixed.as_str(), "")
    };
    // Stable dotted numeric releases share the same ordering across these managers.
    let release = |s: &str| {
        if !s.split('.').all(|part| {
            part == "0"
                || (!part.starts_with('0')
                    && !part.is_empty()
                    && part.bytes().all(|b| b.is_ascii_digit()))
        }) {
            return None;
        }
        s.parse::<pep440_rs::Version>().ok()
    };
    if release(fixed)? <= release(current)? {
        return None;
    }
    let exact = |s: &str| format!("/^{prefix}{}$/", s.replace('.', r"\."));
    rule["matchCurrentVersion"] = json!(exact(current));
    rule["allowedVersions"] = json!(exact(fixed));
    if purl.ty() == "pypi"
        && !(name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && name.ends_with(|c: char| c.is_ascii_alphanumeric())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
    {
        return None;
    }
    let name = registry_name(purl.ty(), name);
    let flags = if purl.ty() == "nuget" { "i" } else { "" };
    rule["matchPackageNames"] = json!([format!("/^{}$/{flags}", name.replace('.', r"\."))]);
    if matches!(purl.ty(), "maven" | "golang" | "nuget" | "pypi") {
        let pin_prefix = if purl.ty() == "pypi" { "(==)?" } else { prefix };
        rule["matchCurrentValue"] =
            json!(format!("/^{pin_prefix}{}$/", current.replace('.', r"\.")));
        rule["rangeStrategy"] = json!("bump");
    }
    Some((reported_fix, rule))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystem_rules_bind_the_manager_package_and_stable_fix() {
        for (purl, name, kind, language, coordinate, managers, datasource) in [
            (
                "pkg:composer/acme/widget",
                "acme/widget",
                "php-composer",
                "php",
                "acme/widget",
                vec!["composer"],
                "packagist",
            ),
            (
                "pkg:pypi/widget",
                "widget",
                "python",
                "python",
                "widget",
                vec!["poetry", "pep621", "pip_requirements", "pipenv"],
                "pypi",
            ),
            (
                "pkg:maven/org.acme/widget",
                "widget",
                "java-archive",
                "java",
                "org.acme:widget",
                vec!["maven", "gradle"],
                "maven",
            ),
            (
                "pkg:nuget/Widget",
                "Widget",
                "dotnet",
                "dotnet",
                "Widget",
                vec!["nuget"],
                "nuget",
            ),
            (
                "pkg:golang/example.org/widget",
                "example.org/widget",
                "go-module",
                "go",
                "example.org/widget",
                vec!["gomod"],
                "go",
            ),
            (
                "pkg:gem/widget",
                "widget",
                "gem",
                "ruby",
                "widget",
                vec!["bundler"],
                "rubygems",
            ),
        ] {
            let current = if language == "go" { "v1.2.3" } else { "1.2.3" };
            let mut finding: grype::Finding = serde_json::from_value(json!({
                "artifact":{"name":name,"type":kind,"purl":format!("{purl}@{current}"),"version":current},
                "direct_package_name":coordinate, "match_types":["exact-direct-match"],
                "vulnerability":{"id":"GHSA-m5pq-gvj9-9vr8","namespace":format!("github:language:{language}"),"severity":"High",
                    "fix":{"state":"fixed","versions":["1.2.4"]}}
            })).unwrap();
            let (_, rule) =
                renovate_rule(&finding).unwrap_or_else(|| panic!("missing rule for {purl}"));
            assert_eq!(rule["matchManagers"], json!(managers));
            assert_eq!(rule["matchDatasources"], json!([datasource]));
            assert_eq!(
                rule["matchPackageNames"],
                json!([format!(
                    "/^{}$/{}",
                    registry_name(if language == "dotnet" { "nuget" } else { "" }, coordinate)
                        .replace('.', r"\."),
                    if language == "dotnet" { "i" } else { "" }
                )])
            );
            let prefix = if language == "go" { "v?" } else { "" };
            assert_eq!(rule["allowedVersions"], format!(r"/^{prefix}1\.2\.4$/"));
            assert_eq!(rule["matchCurrentVersion"], format!(r"/^{prefix}1\.2\.3$/"));
            assert_eq!(rule["automerge"], false);
            assert_eq!(rule["dependencyDashboardApproval"], true);
            if language == "ruby" {
                finding.vulnerability.fix.versions = Some(vec!["1.2.3.1".into()]);
                assert_eq!(
                    renovate_rule(&finding).unwrap().1["allowedVersions"],
                    r"/^1\.2\.3\.1$/"
                );
            }
            finding.vulnerability.fix.versions = Some(vec!["1.2.4-rc.1".into()]);
            assert!(renovate_rule(&finding).is_none());
        }
    }

    #[test]
    fn exact_fix_is_scoped_and_requires_review() {
        let mut finding: grype::Finding = serde_json::from_value(json!({
            "artifact":{"name":"regex","type":"rust-crate","purl":"pkg:cargo/regex@1.5.4","version":"1.5.4"},
            "vulnerability":{"id":"GHSA-m5pq-gvj9-9vr8","namespace":"github:language:rust","severity":"High",
                "fix":{"state":"fixed","versions":["1.5.5"]}},
            "match_types":["exact-direct-match"]
        })).unwrap();
        let (_, rule) = renovate_rule(&finding).unwrap();
        assert_eq!(rule["matchCurrentVersion"], "=1.5.4");
        assert_eq!(rule["allowedVersions"], "=1.5.5");
        assert_eq!(rule["automerge"], false);
        assert_eq!(rule["rangeStrategy"], "in-range-only");
        assert_eq!(rule["dependencyDashboardApproval"], true);
        finding.vulnerability.fix.versions = Some(vec!["1.5.4".into()]);
        assert!(renovate_rule(&finding).is_none());
        finding.vulnerability.fix.versions = Some(vec!["1.5.5".into(), "2.0.0".into()]);
        assert!(renovate_rule(&finding).is_none());
    }
}
