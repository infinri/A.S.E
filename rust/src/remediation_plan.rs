use std::time::SystemTime;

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
        && let Some(rule) = renovate_rule(finding)
    {
        let selected = store.latest_scan(target, Some(grype::NAME)).await?;
        ensure!(
            selected.is_some_and(|latest| latest.id == scan.id
                && latest.current_inventory
                && latest.current_provenance),
            "Grype evidence changed while preparing the plan; rerun remediation-plan"
        );
        plan["status"] = json!("candidate_for_review");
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
) -> Result<Value> {
    let source = db.inventory().target_source(target).await?;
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
        "allowScripts":false,"allowPlugins":false,"allowedCommands":[],
        "packageRules":[{"matchPackageNames":["*"],"enabled":false},rule]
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

fn renovate_rule(finding: &grype::Finding) -> Option<Value> {
    let selector = grype_remediation::direct_application_selector(finding)?;
    let purl = selector.parse::<packageurl::PackageUrl>().ok()?;
    let versions = finding.vulnerability.fix.versions.as_deref()?;
    let [fixed] = versions else { return None };
    let name = &finding.artifact.name;
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"@/._-".contains(&b))
        || finding.vulnerability.fix.state != "fixed"
    {
        return None;
    }
    let current = semver::Version::parse(purl.version()?).ok()?;
    let next = semver::Version::parse(fixed).ok()?;
    if next <= current || !next.pre.is_empty() || !next.build.is_empty() {
        return None;
    }
    let (manager, datasource) = match purl.ty() {
        "cargo" => ("cargo", "crate"),
        "npm" => ("npm", "npm"),
        _ => return None,
    };
    Some(
        json!({"matchManagers":[manager],"matchDatasources":[datasource],
        "matchPackageNames":[name],"matchCurrentVersion":format!("={current}"),
        "allowedVersions":format!("={fixed}"),"dependencyDashboardApproval":true,
        "rangeStrategy":"in-range-only","automerge":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_fix_is_scoped_and_requires_review() {
        let mut finding: grype::Finding = serde_json::from_value(json!({
            "artifact":{"name":"regex","type":"rust-crate","purl":"pkg:cargo/regex@1.5.4","version":"1.5.4"},
            "vulnerability":{"id":"GHSA-m5pq-gvj9-9vr8","namespace":"github:language:rust","severity":"High",
                "fix":{"state":"fixed","versions":["1.5.5"]}},
            "match_types":["exact-direct-match"]
        })).unwrap();
        let rule = renovate_rule(&finding).unwrap();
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
