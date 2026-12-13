use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use git2::{Oid, Repository};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::grype::{Finding, GrypeReport};
use crate::provider_setup::{LocalProvider, LocalProviders};

#[derive(clap::Args)]
pub(crate) struct Options {
    /// Local repository containing both commit objects.
    #[arg(long, default_value = ".")]
    repository: PathBuf,
    /// Full baseline commit SHA-1 from trusted CI metadata.
    #[arg(long, value_parser = commit)]
    base: Oid,
    /// Full candidate commit SHA-1 from trusted CI metadata.
    #[arg(long, value_parser = commit)]
    head: Oid,
    /// Require the candidate commit to contain the exact fix from a saved remediation plan.
    #[arg(long)]
    verify_remediation: Option<PathBuf>,
    /// Save both exact CycloneDX inputs to a new tar archive.
    #[arg(long)]
    inventory_archive: Option<PathBuf>,
    /// Authorize verified local Syft and Grype with the configured offline cache.
    #[arg(long)]
    trusted_local_providers: bool,
}

fn commit(value: &str) -> Result<Oid> {
    ensure!(value.len() == 40, "expected full Git commit SHA-1");
    Ok(Oid::from_str(value)?)
}

struct Snapshot {
    commit: Oid,
    report: GrypeReport,
    inventory: Vec<u8>,
    paths: BTreeMap<String, String>,
}

async fn scan(path: &Path, revision: Oid, providers: &LocalProviders) -> Result<Snapshot> {
    let directory = tempfile::tempdir()?;
    let paths = {
        let repo = Repository::open(path)?;
        let object = repo.find_commit(revision).context("missing CI commit")?;
        crate::discovery_sources::stage_manifests(&repo, object.tree_id(), directory.path(), true)?
    };
    let (syft, digest) = providers.executable(LocalProvider::Syft, None, None)?;
    let raw = crate::discovery::discover_git_manifests(
        directory.path(),
        syft,
        digest,
        "ci-repository",
        &revision.to_string(),
    )
    .await?;
    let (grype, digest) = providers.executable(LocalProvider::Grype, None, None)?;
    let report =
        crate::grype::scan_cyclonedx(&raw, grype, digest, providers.grype_cache(None)?).await?;
    ensure!(
        report.coverage.inventory_components > 0,
        "unknown coverage: commit {revision} has no inventoried dependencies"
    );
    ensure!(
        report.coverage.provider_ignored_matches == 0,
        "unknown coverage: Grype ignored matches for {revision}"
    );
    Ok(Snapshot {
        commit: revision,
        inventory: raw,
        report,
        paths,
    })
}

fn identity(finding: &Finding) -> [&str; 6] {
    let artifact = &finding.artifact;
    [
        &finding.vulnerability.namespace,
        &finding.vulnerability.id,
        &artifact.package_type,
        &artifact.name,
        &artifact.version,
        artifact.purl.as_deref().unwrap_or(""),
    ]
}

fn manifest_uri(path: &str) -> Option<String> {
    if path.split('/').any(|name| matches!(name, "" | "." | "..")) {
        return None;
    }
    let mut url = reqwest::Url::parse("https://repository.invalid/").ok()?;
    url.path_segments_mut()
        .ok()?
        .pop_if_empty()
        .extend(path.split('/'));
    Some(format!(".{}", url.path()))
}

fn compare(base: &Snapshot, head: &Snapshot) -> Result<(Value, bool)> {
    ensure!(
        base.report.database.built == head.report.database.built
            && base.report.database.schema_version == head.report.database.schema_version
            && base.report.provider_version == head.report.provider_version,
        "provider or advisory database changed during CI comparison"
    );
    let existing: BTreeSet<_> = base.report.findings.iter().map(identity).collect();
    let mut introduced = BTreeMap::new();
    for finding in &head.report.findings {
        let key = identity(finding);
        if existing.contains(&key) {
            continue;
        }
        let (example, paths) = introduced.entry(key).or_insert((finding, BTreeSet::new()));
        ensure!(
            example.vulnerability.severity == finding.vulnerability.severity,
            "conflicting provider severity for one finding"
        );
        for loc in finding.artifact.locations.iter().flatten() {
            if let Some(uri) = head
                .paths
                .get(loc.path.replace('\\', "/").trim_start_matches('/'))
                .and_then(|p| manifest_uri(p))
            {
                paths.insert(uri);
            }
        }
    }
    let mut results = vec![];
    for (key, (finding, paths)) in introduced {
        let fingerprint = Sha256::digest(serde_json::to_vec(&key)?);
        let locations: Vec<_> = paths
            .into_iter()
            .map(|uri| {
                json!({
                    "physicalLocation": {"artifactLocation": {"uri": uri}}
                })
            })
            .collect();
        results.push(json!({
            "ruleId": finding.vulnerability.id, "baselineState": "new", "level": "error",
            "message": {"text": format!("{} affects {} {} ({})", finding.vulnerability.id,
                finding.artifact.name, finding.artifact.version, finding.vulnerability.severity)},
            "partialFingerprints": {"asePackageAdvisory/v1": format!("{fingerprint:x}")},
            "locations": locations,
            "properties": {"namespace": key[0], "packageType": key[2], "package": key[3],
                "version": key[4], "purl": finding.artifact.purl, "severity": finding.vulnerability.severity,
                "fix": finding.vulnerability.fix}
        }));
    }
    let blocked = !results.is_empty();
    Ok((
        json!({
            "$schema":"https://json.schemastore.org/sarif-2.1.0.json", "version":"2.1.0",
            "runs":[{"tool":{"driver":{"name":"A.S.E. CI", "version": env!("CARGO_PKG_VERSION")}},
                "properties":{"baseCommit":base.commit.to_string(), "headCommit":head.commit.to_string(),
                  "baseInventorySha256":format!("{:x}", Sha256::digest(&base.inventory)),
              "headInventorySha256":format!("{:x}", Sha256::digest(&head.inventory)),
              "provider":head.report.provider, "providerVersion":head.report.provider_version,
                  "database":head.report.database, "baseCoverage":base.report.coverage,
                  "headCoverage":head.report.coverage, "policy":"deny-new-package-advisories"},
                "results":results}]
        }),
        blocked,
    ))
}

#[derive(serde::Deserialize)]
struct ReviewedPlan {
    advisory: String,
    purl: String,
    fixed_version: String,
    status: String,
    renovate_package_rule: Value,
}

fn verify_remediation(base: &Snapshot, head: &Snapshot, bytes: &[u8]) -> Result<Value> {
    let plan: ReviewedPlan = serde_json::from_slice(bytes).context("invalid remediation plan")?;
    ensure!(
        plan.status == "candidate_for_review",
        "expected a reviewable remediation plan"
    );
    let affected: packageurl::PackageUrl = plan.purl.parse()?;
    let canonical_version = |version: &str| {
        if affected.ty() == "golang" {
            version.strip_prefix('v').unwrap_or(version).to_owned()
        } else {
            version.to_owned()
        }
    };
    let matches = base
        .report
        .findings
        .iter()
        .filter(|f| {
            f.vulnerability.id == plan.advisory && f.artifact.purl.as_deref() == Some(&plan.purl)
        })
        .collect::<Vec<_>>();
    let [finding] = matches.as_slice() else {
        anyhow::bail!("baseline has no unambiguous finding for the reviewed plan");
    };
    ensure!(
        crate::remediation_plan::renovate_rule(finding).is_some_and(|(fixed, rule)| fixed
            == plan.fixed_version
            && rule == plan.renovate_package_rule),
        "baseline fix evidence differs from the reviewed plan"
    );
    let inventory = crate::inventory::parse_cyclonedx(&head.inventory)?;
    let registry_name =
        |name: &str| crate::remediation_plan::registry_name(affected.ty(), name).into_owned();
    let package_name = registry_name(affected.name());
    let artifact_name = registry_name(&finding.artifact.name);
    let mut versions = BTreeSet::new();
    let mut ambiguous = false;
    for component in &inventory.components {
        let parsed = component
            .purl
            .as_deref()
            .and_then(|s| s.parse::<packageurl::PackageUrl>().ok());
        if let Some(purl) = parsed {
            if purl.ty() == affected.ty()
                && registry_name(purl.name()) == package_name
                && purl.namespace() == affected.namespace()
            {
                if purl.qualifiers() != affected.qualifiers()
                    || purl.subpath() != affected.subpath()
                {
                    ambiguous = true;
                }
                versions.insert(purl.version().unwrap_or_default().to_owned());
            }
        } else if [artifact_name.as_str(), package_name.as_str()]
            .contains(&registry_name(&component.name).as_str())
        {
            ambiguous = true;
        }
    }
    let still_reported = head.report.findings.iter().any(|f| {
        f.vulnerability.id == plan.advisory
            && registry_name(&f.artifact.name) == artifact_name
            && f.artifact.package_type == finding.artifact.package_type
    });
    let passed = !ambiguous
        && !still_reported
        && !versions.is_empty()
        && versions
            .iter()
            .all(|v| canonical_version(v) == canonical_version(&plan.fixed_version));
    Ok(
        json!({"advisory":plan.advisory,"affectedPurl":plan.purl,"expectedFix":plan.fixed_version,
        "observedVersions":versions,"ambiguousIdentity":ambiguous,"advisoryStillReported":still_reported,
        "passed":passed,"planSha256":format!("{:x}", Sha256::digest(bytes))}),
    )
}

pub(crate) async fn run(options: Options, providers: &LocalProviders) -> Result<()> {
    ensure!(
        options.trusted_local_providers,
        "authorize offline providers with --trusted-local-providers"
    );
    let base = scan(&options.repository, options.base, providers).await?;
    // Only an identical commit in this comparison can share the verified scan.
    let candidate;
    let head = if options.head == options.base {
        &base
    } else {
        candidate = scan(&options.repository, options.head, providers).await?;
        &candidate
    };
    let (mut sarif, blocked) = compare(&base, head)?;
    let mut fix_blocked = false;
    if let Some(path) = options.verify_remediation {
        let bytes = crate::input::read_limited(&path, 64 * 1024)?;
        let check = verify_remediation(&base, head, &bytes)?;
        fix_blocked = check["passed"] != true;
        if fix_blocked {
            sarif["runs"][0]["results"].as_array_mut().unwrap().push(json!({
                "ruleId":"ase-reviewed-fix", "level":"error",
                "message":{"text":"Candidate inventory does not verify the reviewed dependency fix."}
            }));
        }
        sarif["runs"][0]["properties"]["remediationVerification"] = check;
    }
    if let Some(path) = options.inventory_archive {
        let path = std::path::absolute(path)?;
        let mut file = tempfile::NamedTempFile::new_in(
            path.parent().context("expected an archive filename")?,
        )?;
        let mut tar = tar::Builder::new(file.as_file_mut());
        for (name, snapshot) in [("base", &base), ("head", head)] {
            let mut header = tar::Header::new_ustar();
            header.set_mode(0o600);
            header.set_size(snapshot.inventory.len() as u64);
            tar.append_data(
                &mut header,
                format!("{name}-{}.cdx.json", snapshot.commit),
                snapshot.inventory.as_slice(),
            )?;
        }
        tar.into_inner()?;
        file.persist_noclobber(path)
            .context("publishing inventory archive")?;
    }
    crate::print_json(&sarif)?;
    ensure!(!fix_blocked, "CI did not verify the reviewed remediation");
    ensure!(
        !blocked,
        "CI policy blocked newly observed package advisories"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(version: &str) -> Snapshot {
        let report = serde_json::from_value(json!({
            "provider": "grype", "provider_version": "0.122.0",
            "database": {"schema_version":"v6","built":"2026-12-08T00:00:00Z"},
            "coverage":{"inventory_components":1,"provider_matches":1,"provider_ignored_matches":0},
            "findings":[{"vulnerability":{"namespace":"test","id":"TEST-1","severity":"Unknown",
                  "fix":{"state":"unknown","versions":null}},
                "artifact":{"type":"npm","name":"example","version":version,
                    "purl":null,"locations":[{"path":"/abc/package-lock.json"}]},
                "match_types":["exact-direct-match"]}]
        }))
        .unwrap();
        Snapshot {
            commit: Oid::ZERO_SHA1,
            inventory: vec![],
            report,
            paths: BTreeMap::from([(
                "abc/package-lock.json".into(),
                "space #1/package-lock.json".into(),
            )]),
        }
    }

    #[test]
    fn reviewed_fix_requires_one_package_identity_at_the_reported_fix() {
        let captured: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/regex-provider-snapshot.json"
        ))
        .unwrap();
        let mut base = snapshot("1.5.4");
        base.report = serde_json::from_value(captured["grype"]["provider_report"].clone()).unwrap();
        let finding = &base.report.findings[0];
        let (fixed, rule) = crate::remediation_plan::renovate_rule(finding).unwrap();
        let mut plan = json!({"advisory": finding.vulnerability.id, "purl": finding.artifact.purl,
            "status":"candidate_for_review", "renovate_package_rule":rule, "fixed_version":fixed});
        let mut head = snapshot("1.5.5");
        head.report.findings.clear();
        for (versions, expected) in [
            (vec!["1.5.5"], true),
            (vec![], false),
            (vec!["1.5.4", "1.5.5"], false),
            (vec!["1.5.6"], false),
        ] {
            let components = versions
                .iter()
                .map(|v| {
                    json!({"type":"library", "name":"regex",
                "version":v, "purl":format!("pkg:cargo/regex@{v}")})
                })
                .collect::<Vec<_>>();
            head.inventory =
                serde_json::to_vec(&json!({"bomFormat":"CycloneDX","specVersion":"1.6",
                "version":1,"components":components}))
                .unwrap();
            let receipt =
                verify_remediation(&base, &head, &serde_json::to_vec(&plan).unwrap()).unwrap();
            assert_eq!(receipt["passed"], expected);
        }
        plan["fixed_version"] = json!("1.5.6");
        assert!(verify_remediation(&base, &head, &serde_json::to_vec(&plan).unwrap()).is_err());
    }

    #[test]
    fn reviewed_fix_blocks_residual_versions_under_equivalent_registry_names() {
        for (ty, kind, language, name, alternate) in [
            ("nuget", "dotnet", "dotnet", "Example.Core", "example.core"),
            ("pypi", "python", "python", "example.core", "example-core"),
        ] {
            let versioned = |name: &str, version| format!("pkg:{ty}/{name}@{version}");
            let mut base = snapshot("1.0.0");
            let finding = &mut base.report.findings[0];
            finding.artifact.name = name.into();
            finding.artifact.package_type = kind.into();
            finding.artifact.purl = Some(versioned(name, "1.0.0"));
            finding.vulnerability.id = "GHSA-m5pq-gvj9-9vr8".into();
            finding.vulnerability.namespace = format!("github:language:{language}");
            finding.vulnerability.fix.state = "fixed".into();
            finding.vulnerability.fix.versions = Some(vec!["1.0.1".into()]);
            let (fixed, rule) = crate::remediation_plan::renovate_rule(finding).unwrap();
            let plan = serde_json::to_vec(&json!({"advisory":finding.vulnerability.id,
                "purl":finding.artifact.purl, "status":"candidate_for_review",
                "renovate_package_rule":rule, "fixed_version":fixed}))
            .unwrap();
            let mut head = snapshot("1.0.1");
            head.report.findings.clear();
            head.inventory = serde_json::to_vec(&json!({"bomFormat":"CycloneDX","specVersion":"1.6",
                "version":1,"components":[{"type":"library","name":name,"version":"1.0.1","purl":versioned(name,"1.0.1")},
                {"type":"library","name":alternate,"version":"1.0.0","purl":versioned(alternate,"1.0.0")}]})).unwrap();
            let receipt = verify_remediation(&base, &head, &plan).unwrap();
            assert_eq!(receipt["observedVersions"], json!(["1.0.0", "1.0.1"]));
            assert_eq!(receipt["passed"], false);
        }
    }

    #[test]
    fn commit_gate_uses_stable_versioned_identity_and_rejects_different_databases() {
        let base = snapshot("1");
        let mut head = snapshot("2");
        assert!(!compare(&base, &base).unwrap().1);
        let duplicate =
            serde_json::from_value(serde_json::to_value(&head.report.findings[0]).unwrap())
                .unwrap();
        head.report.findings.push(duplicate);
        let (sarif, blocked) = compare(&base, &head).unwrap();
        assert!(blocked);
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "./space%20%231/package-lock.json"
        );
        head.report.database.built = "later".into();
        assert!(compare(&base, &head).is_err());
    }
}
