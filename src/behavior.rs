use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Args)]
pub struct Options {
    /// Single-package JSON output from GuardDog 3.2.0.
    #[arg(long)]
    report: PathBuf,
    /// Exact package URL of the analyzed subject, supplied by the operator.
    #[arg(long)]
    purl: String,
}

#[derive(Deserialize)]
struct GuardDogReport {
    package: String,
    issues: usize,
    errors: BTreeMap<String, String>,
    #[serde(default)]
    results: Option<BTreeMap<String, RuleResult>>,
    package_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RuleResult {
    NoMatch(()),
    NoSourceMatch(EmptyResult),
    Metadata(String),
    Source(Vec<Value>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyResult {}

#[derive(Serialize)]
struct Signal {
    rule: String,
    kind: &'static str,
    matches: usize,
}

#[derive(Serialize)]
pub(crate) struct Evidence {
    purl: String,
    provider: &'static str,
    authority: &'static str,
    subject_scope: &'static str,
    report_sha256: String,
    provider_reported_version: Option<String>,
    status: &'static str,
    signals: Vec<Signal>,
    rules_reported: usize,
    failed_rules: Vec<String>,
}

pub(crate) fn inspect(raw: &[u8], purl: &str) -> Result<Evidence> {
    let subject = crate::inventory::usable_purl(Some(purl), None, false)
        .map_err(|_| anyhow::anyhow!("expected an exact versioned package URL"))?;
    let version = subject
        .version()
        .context("supply an exact package version")?;
    ensure!(
        !version.trim().is_empty(),
        "supply an exact package version"
    );
    ensure!(
        matches!(subject.ty(), "pypi" | "npm" | "golang" | "cargo" | "gem"),
        "unsupported GuardDog package ecosystem"
    );
    ensure!(
        subject.qualifiers().is_empty() && subject.subpath().is_none(),
        "use the package URL without qualifiers or a subpath"
    );
    let report: GuardDogReport = serde_json::from_slice(raw)
        .map_err(|_| anyhow::anyhow!("expected a single-package GuardDog JSON scan"))?;
    ensure!(
        !report.package.trim().is_empty(),
        "missing GuardDog scan subject"
    );
    if let Some(reported) = &report.package_version {
        ensure!(
            reported == version,
            "report package version differs from the supplied URL"
        );
        let expected = subject.namespace().map_or_else(
            || subject.name().to_owned(),
            |namespace| format!("{namespace}/{}", subject.name()),
        );
        let normalized =
            |name: &str| crate::remediation_plan::registry_name(subject.ty(), name).into_owned();
        ensure!(
            normalized(&report.package) == normalized(&expected),
            "report package name differs from the supplied URL"
        );
    }
    ensure!(
        report.results.is_some() || !report.errors.is_empty(),
        "expected GuardDog rule results or scan errors"
    );
    let results = report.results.unwrap_or_default();
    let rules_reported = results.len();
    let mut signals = Vec::new();
    for (rule, finding) in results {
        let (kind, matches) = match finding {
            RuleResult::Metadata(message) if !message.trim().is_empty() => {
                ("metadata_heuristic", 1)
            }
            RuleResult::Source(hits) if !hits.is_empty() => {
                ensure!(
                    hits.iter().all(Value::is_object),
                    "invalid GuardDog source matches"
                );
                ("source_heuristic", hits.len())
            }
            _ => continue,
        };
        signals.push(Signal {
            rule,
            kind,
            matches,
        });
    }
    ensure!(
        (report.issues == 0) == signals.is_empty(),
        "GuardDog issue count disagrees with its rule results"
    );
    let status = match (signals.is_empty(), report.errors.is_empty(), rules_reported) {
        (false, true, _) => "heuristic_signals",
        (false, false, _) => "heuristic_signals_with_errors",
        (true, true, 1..) => "no_signals_in_reported_rules",
        _ => "unknown",
    };
    Ok(Evidence {
        purl: subject.to_string(),
        provider: "guarddog",
        authority: "operator_supplied_unverified",
        subject_scope: if report.package_version.is_some() {
            "package_release_identifier_only"
        } else {
            "operator_asserted_package_release"
        },
        report_sha256: format!("{:x}", Sha256::digest(raw)),
        provider_reported_version: report.package_version,
        status,
        signals,
        rules_reported,
        failed_rules: report.errors.into_keys().collect(),
    })
}

pub fn run(options: Options) -> Result<()> {
    let raw = crate::input::read_limited(&options.report, crate::MAX_SBOM_BYTES)?;
    crate::print_json(&inspect(&raw, &options.purl)?)
}
