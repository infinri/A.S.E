use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    report: PathBuf,
    #[arg(long)]
    advisory: String,
    #[arg(long)]
    package: String,
    #[arg(long)]
    version: String,
}

#[derive(Deserialize)]
struct Report {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    results: Option<Vec<Source>>,
}

#[derive(Deserialize)]
struct Source {
    packages: Option<Vec<Finding>>,
}

#[derive(Deserialize)]
struct Finding {
    package: Package,
    vulnerabilities: Option<Vec<Advisory>>,
    groups: Option<Vec<Group>>,
}

#[derive(Deserialize)]
struct Package {
    ecosystem: String,
    name: String,
    version: String,
}

#[derive(Deserialize)]
struct Advisory {
    id: String,
}

#[derive(Deserialize)]
struct Group {
    ids: Vec<String>,
    #[serde(default)]
    experimental_analysis: BTreeMap<String, Analysis>,
}

#[derive(Deserialize)]
struct Analysis {
    called: bool,
}

fn evaluate(raw: &[u8], advisory: &str, package: &str, version: &str) -> Result<Value> {
    ensure!(
        [advisory, package, version]
            .iter()
            .all(|value| !value.trim().is_empty()),
        "supply the provider advisory ID, Cargo package and exact version"
    );
    // Go encodes a nil slice as null. Require the top-level field even for an empty report.
    let report: Report = serde_json::from_slice(raw).context("invalid OSV-Scanner JSON")?;
    let mut findings = 0usize;
    let mut reported_called = 0usize;
    let mut reported_uncalled = 0usize;
    for finding in report
        .results
        .into_iter()
        .flatten()
        .flat_map(|source| source.packages.into_iter().flatten())
    {
        if finding.package.ecosystem != "crates.io"
            || finding.package.name != package
            || finding.package.version != version
            || !finding
                .vulnerabilities
                .iter()
                .flatten()
                .any(|record| record.id == advisory)
        {
            continue;
        }
        findings += 1;
        let mut groups = finding
            .groups
            .iter()
            .flatten()
            .filter(|group| group.ids.iter().any(|id| id == advisory));
        let group = groups.next();
        ensure!(
            groups.next().is_none(),
            "ambiguous OSV-Scanner advisory groups"
        );
        if let Some(analysis) = group.and_then(|group| group.experimental_analysis.get(advisory)) {
            if analysis.called {
                reported_called += 1;
            } else {
                reported_uncalled += 1;
            }
        }
    }
    let evidence = if reported_called + reported_uncalled > 0 {
        "experimental_advisory_symbol_signal"
    } else if findings > 0 {
        "dependency_presence"
    } else {
        "unknown"
    };

    Ok(json!({
        "provider": "osv-scanner",
        "advisory": advisory,
        "ecosystem": "crates.io",
        "package": package,
        "version": version,
        "matching_findings": findings,
        "provider_reported_called": reported_called,
        "provider_reported_uncalled": reported_uncalled,
        "evidence": evidence,
        "reachability": "unknown",
        "deployment_binding": "unknown",
        "authority": "operator_supplied_unverified",
        "report_sha256": format!("{:x}", Sha256::digest(raw)),
    }))
}

pub fn run(options: Options) -> Result<()> {
    let raw = crate::input::read_limited(&options.report, crate::MAX_SBOM_BYTES)?;
    crate::print_json(&evaluate(
        &raw,
        &options.advisory,
        &options.package,
        &options.version,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(analysis: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "results": [{
                "packages": [{
                    "package": {"ecosystem": "crates.io", "name": "example", "version": "1.0.0"},
                    "vulnerabilities": [{"id": "RUSTSEC-EXAMPLE"}],
                    "groups": [{
                        "ids": ["RUSTSEC-EXAMPLE", "GHSA-EXAMPLE"],
                        "experimental_analysis": analysis
                    }]
                }]
            }]
        }))
        .unwrap()
    }

    #[test]
    fn both_symbol_signals_leave_deployment_reachability_unknown() {
        for called in [true, false] {
            let raw = report(json!({"RUSTSEC-EXAMPLE": {"called": called}}));
            let result = evaluate(&raw, "RUSTSEC-EXAMPLE", "example", "1.0.0").unwrap();
            assert_eq!(result["evidence"], "experimental_advisory_symbol_signal");
            assert_eq!(result["provider_reported_called"], usize::from(called));
            assert_eq!(result["provider_reported_uncalled"], usize::from(!called));
            assert_eq!(result["reachability"], "unknown");
            assert_eq!(result["deployment_binding"], "unknown");
        }
    }

    #[test]
    fn unrelated_group_entry_and_other_versions_supply_no_symbol_evidence() {
        let raw = report(json!({"GHSA-EXAMPLE": {"called": true}}));
        let result = evaluate(&raw, "RUSTSEC-EXAMPLE", "example", "1.0.0").unwrap();
        assert_eq!(result["evidence"], "dependency_presence");
        assert_eq!(result["provider_reported_called"], 0);
        let result = evaluate(&raw, "RUSTSEC-EXAMPLE", "example", "2.0.0").unwrap();
        assert_eq!(result["evidence"], "unknown");
        assert_eq!(result["matching_findings"], 0);
    }

    #[test]
    fn rejects_missing_results_and_malformed_symbol_signals() {
        assert!(evaluate(b"{}", "RUSTSEC-EXAMPLE", "example", "1.0.0").is_err());
        let raw = report(json!({"RUSTSEC-EXAMPLE": {}}));
        assert!(evaluate(&raw, "RUSTSEC-EXAMPLE", "example", "1.0.0").is_err());
        let result = evaluate(
            br#"{"results":null}"#,
            "RUSTSEC-EXAMPLE",
            "example",
            "1.0.0",
        )
        .unwrap();
        assert_eq!(result["evidence"], "unknown");
    }
}
