use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const SCA_SCHEMA: u32 = 20220913;

#[derive(Args)]
pub struct Options {
    /// Saved Semgrep CLI JSON report.
    #[arg(long)]
    report: PathBuf,
    /// Exact Semgrep check_id from the report.
    #[arg(long)]
    rule: String,
    #[arg(long)]
    ecosystem: String,
    #[arg(long)]
    package: String,
    #[arg(long)]
    version: String,
    /// Exact path in dependency_match.lockfile.
    #[arg(long)]
    lockfile: String,
}

#[derive(Deserialize)]
struct Report<'a> {
    version: String,
    #[serde(borrow)]
    results: Vec<Finding<'a>>,
    errors: Vec<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Finding<'a> {
    check_id: String,
    path: String,
    start: Location,
    #[serde(borrow)]
    extra: Extra<'a>,
}

#[derive(Deserialize)]
struct Extra<'a> {
    // Other findings can carry large code traces. Decode only the selected SCA rule.
    #[serde(borrow)]
    sca_info: Option<&'a serde_json::value::RawValue>,
}

#[derive(Deserialize, Serialize)]
struct Location {
    line: u32,
    col: u32,
}

#[derive(Deserialize)]
struct ScaInfo {
    sca_finding_schema: u32,
    reachability_rule: bool,
    reachable: bool,
    dependency_match: DependencyMatch,
    #[serde(default)]
    kind: Value,
}

#[derive(Deserialize)]
struct DependencyMatch {
    lockfile: String,
    dependency_pattern: DependencyPattern,
    found_dependency: Dependency,
}

#[derive(Deserialize)]
struct DependencyPattern {
    ecosystem: String,
    package: Option<String>,
}

#[derive(Deserialize)]
struct Dependency {
    ecosystem: String,
    package: String,
    version: String,
    lockfile_path: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Evidence {
    SourcePatternMatch,
    TransitiveCallgraphMatch,
    TransitiveUnreachableInScope,
    UnconfirmedDependencyPattern,
    Unknown,
    Unsupported,
}

fn versioned_package(package: &Value) -> bool {
    ["ecosystem", "package", "version"].iter().all(|field| {
        package[field]
            .as_str()
            .is_some_and(|value| !value.trim().is_empty())
    })
}

fn third_party_match(entry: &Value) -> bool {
    let Some([package, locations]) = entry.as_array().map(Vec::as_slice) else {
        return false;
    };
    versioned_package(package)
        && locations.as_array().is_some_and(|locations| {
            locations.iter().any(|location| {
                location["path"]
                    .as_str()
                    .is_some_and(|path| !path.trim().is_empty())
                    && location["start"]["line"]
                        .as_u64()
                        .is_some_and(|line| line > 0)
            })
        })
}

fn classify(sca: &ScaInfo, finding: &Finding<'_>, lockfile: &str) -> Evidence {
    if sca.sca_finding_schema != SCA_SCHEMA {
        return Evidence::Unsupported;
    }
    if !sca.reachability_rule {
        return Evidence::Unknown;
    }
    let dependency_match = &sca.dependency_match;
    let ecosystem = &dependency_match.found_dependency.ecosystem;
    let package = &dependency_match.found_dependency.package;
    if !dependency_match
        .dependency_pattern
        .package
        .as_deref()
        .is_some_and(|pattern| {
            crate::inventory::registry_name(ecosystem, pattern)
                == crate::inventory::registry_name(ecosystem, package)
        })
    {
        return Evidence::UnconfirmedDependencyPattern;
    }
    if (sca.kind.is_null() || sca.kind == "DirectReachable")
        && sca.reachable
        && finding.path != lockfile
        && !finding.path.trim().is_empty()
        && finding.start.line > 0
        && finding.start.col > 0
    {
        return Evidence::SourcePatternMatch;
    }
    match sca.kind.as_array().map(Vec::as_slice) {
        Some([tag, detail]) if tag == "TransitiveReachable" => {
            // A pattern match inside a dependency does not prove an application call path.
            if detail["callgraph_reachable"] == json!(["Some", true])
                && detail["matches"]
                    .as_array()
                    .is_some_and(|matches| matches.iter().any(third_party_match))
            {
                Evidence::TransitiveCallgraphMatch
            } else {
                Evidence::Unknown
            }
        }
        Some([tag, detail]) if tag == "TransitiveUnreachable" && !sca.reachable => {
            // Require explicit analyzed scope rather than interpreting an empty match as safety.
            if detail["analyzed_packages"]
                .as_array()
                .is_some_and(|packages| {
                    !packages.is_empty() && packages.iter().all(versioned_package)
                })
            {
                Evidence::TransitiveUnreachableInScope
            } else {
                Evidence::Unknown
            }
        }
        Some([tag, _]) if tag == "LockfileOnlyMatch" || tag == "TransitiveUndetermined" => {
            Evidence::Unknown
        }
        _ if sca.kind.is_null() || sca.kind == "DirectReachable" => Evidence::Unknown,
        _ => Evidence::Unsupported,
    }
}

#[derive(Serialize)]
struct Match {
    evidence: Evidence,
    path: String,
    start: Location,
    sca_finding_schema: u32,
    provider_match_kind: Value,
}

fn evaluate(raw: &[u8], options: &Options) -> Result<Value> {
    ensure!(
        [
            &options.rule,
            &options.ecosystem,
            &options.package,
            &options.version,
            &options.lockfile
        ]
        .iter()
        .all(|selector| !selector.trim().is_empty()),
        "supply the exact Semgrep rule, ecosystem, package, version and lockfile"
    );
    let report: Report<'_> =
        serde_json::from_slice(raw).context("invalid Semgrep CLI JSON report")?;
    ensure!(
        !report.version.trim().is_empty(),
        "missing Semgrep scanner version"
    );

    let mut matches = Vec::new();
    for finding in report.results {
        if finding.check_id != options.rule {
            continue;
        }
        let Some(raw_sca) = finding.extra.sca_info else {
            continue;
        };
        let sca: ScaInfo =
            serde_json::from_str(raw_sca.get()).context("invalid Semgrep SCA finding")?;
        let dependency_match = &sca.dependency_match;
        let dependency = &dependency_match.found_dependency;
        if dependency.ecosystem != options.ecosystem
            || dependency_match.dependency_pattern.ecosystem != options.ecosystem
            || dependency.package != options.package
            || dependency.version != options.version
            || dependency_match.lockfile != options.lockfile
            || dependency.lockfile_path.as_deref() != Some(options.lockfile.as_str())
        {
            continue;
        }
        matches.push(Match {
            evidence: classify(&sca, &finding, &options.lockfile),
            path: finding.path,
            start: finding.start,
            sca_finding_schema: sca.sca_finding_schema,
            provider_match_kind: sca.kind,
        });
    }

    let (status, reason) = if !report.errors.is_empty() {
        ("unknown", "scanner_reported_errors")
    } else if matches.is_empty() {
        ("unknown", "no_matching_finding")
    } else if matches
        .iter()
        .any(|m| m.evidence == Evidence::TransitiveCallgraphMatch)
    {
        ("provider_reported_reachable", "transitive_callgraph_match")
    } else if matches
        .iter()
        .any(|m| m.evidence == Evidence::SourcePatternMatch)
    {
        ("provider_reported_reachable", "source_pattern_match")
    } else if matches
        .iter()
        .all(|m| m.evidence == Evidence::TransitiveUnreachableInScope)
    {
        (
            "provider_reported_unreachable_in_scope",
            "explicit_transitive_analysis",
        )
    } else if matches.iter().all(|m| m.evidence == Evidence::Unsupported) {
        ("unsupported", "unsupported_sca_schema_or_finding_kind")
    } else if matches
        .iter()
        .all(|m| m.evidence == Evidence::UnconfirmedDependencyPattern)
    {
        ("unknown", "unconfirmed_dependency_pattern")
    } else {
        ("unknown", "insufficient_reachability_evidence")
    };
    Ok(json!({
        "provider": "semgrep",
        "provider_version": report.version,
        "authority": "operator_supplied_unverified",
        "report_sha256": crate::input::sha256_hex(raw),
        "rule": options.rule,
        "ecosystem": options.ecosystem,
        "package": options.package,
        "version": options.version,
        "lockfile": options.lockfile,
        "reachability": status,
        "reason": reason,
        "scanner_error_count": report.errors.len(),
        "matches": matches,
    }))
}

pub fn run(options: Options) -> Result<()> {
    let raw = crate::input::read_limited(&options.report, crate::MAX_SBOM_BYTES)?;
    crate::print_json(&evaluate(&raw, &options)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Options, Value) {
        let options = Options {
            report: PathBuf::new(),
            rule: "fixture.python.marker".into(),
            ecosystem: "pypi".into(),
            package: "fixture-marker".into(),
            version: "1.2.3".into(),
            lockfile: "app/requirements.txt".into(),
        };
        let finding = json!({
            "check_id": options.rule,
            "path": "app/main.py",
            "start": {"line": 2, "col": 1, "offset": 12},
            "extra": {
                "sca_info": {
                    "sca_finding_schema": SCA_SCHEMA,
                    "reachability_rule": true,
                    "reachable": true,
                    "dependency_match": {
                        "lockfile": options.lockfile,
                        "dependency_pattern": {"ecosystem": options.ecosystem, "package": options.package},
                        "found_dependency": {
                            "ecosystem": options.ecosystem,
                            "package": options.package,
                            "version": options.version,
                            "lockfile_path": options.lockfile
                        }
                    }
                }
            }
        });
        (
            options,
            json!({"version": "1.166.0", "errors": [], "results": [finding]}),
        )
    }

    fn replay(report: &Value, options: &Options) -> Value {
        evaluate(&serde_json::to_vec(report).unwrap(), options).unwrap()
    }

    #[test]
    fn binds_a_source_pattern_to_the_exact_rule_dependency_and_lockfile() {
        let (options, report) = fixture();
        let result = replay(&report, &options);
        assert_eq!(result["reachability"], "provider_reported_reachable");
        assert_eq!(result["reason"], "source_pattern_match");
        assert_eq!(result["authority"], "operator_supplied_unverified");
        assert_eq!(result["matches"][0]["start"]["line"], 2);

        for (field, value) in [
            ("/results/0/check_id", json!("other-rule")),
            (
                "/results/0/extra/sca_info/dependency_match/found_dependency/package",
                json!("other-marker"),
            ),
            (
                "/results/0/extra/sca_info/dependency_match/found_dependency/version",
                json!("1.2.4"),
            ),
            (
                "/results/0/extra/sca_info/dependency_match/found_dependency/ecosystem",
                json!("npm"),
            ),
            (
                "/results/0/extra/sca_info/dependency_match/found_dependency/lockfile_path",
                json!("other/requirements.txt"),
            ),
            (
                "/results/0/extra/sca_info/dependency_match/lockfile",
                json!("other/requirements.txt"),
            ),
        ] {
            let mut modified = report.clone();
            *modified.pointer_mut(field).unwrap() = value;
            assert_eq!(replay(&modified, &options)["reason"], "no_matching_finding");
        }
    }

    #[test]
    fn treats_incomplete_and_unsupported_reports_as_distinct_states() {
        let (options, mut report) = fixture();
        assert!(evaluate(b"{", &options).is_err());
        report["errors"] = json!([{"message": "partial scan"}]);
        assert_eq!(
            replay(&report, &options)["reason"],
            "scanner_reported_errors"
        );
        report["errors"] = json!([]);
        report["results"][0]["extra"]["sca_info"]["sca_finding_schema"] = json!(999);
        assert_eq!(replay(&report, &options)["reachability"], "unsupported");
        report["results"] = json!([]);
        assert_eq!(replay(&report, &options)["reachability"], "unknown");
    }

    #[test]
    fn requires_the_rule_pattern_to_identify_the_selected_dependency() {
        let (options, mut report) = fixture();
        let pattern = "/results/0/extra/sca_info/dependency_match/dependency_pattern";
        report.pointer_mut(pattern).unwrap()["package"] = json!("Fixture_Marker");
        assert_eq!(
            replay(&report, &options)["reachability"],
            "provider_reported_reachable"
        );
        for package in [json!("other-package"), json!(""), Value::Null] {
            report.pointer_mut(pattern).unwrap()["package"] = package;
            let result = replay(&report, &options);
            assert_eq!(result["reason"], "unconfirmed_dependency_pattern");
            assert_eq!(
                result["matches"][0]["evidence"],
                "unconfirmed_dependency_pattern"
            );
        }
    }

    #[test]
    fn requires_explicit_transitive_scope_and_does_not_infer_from_absence() {
        let (options, mut report) = fixture();
        let sca = "/results/0/extra/sca_info";
        report.pointer_mut(sca).unwrap()["reachable"] = json!(false);
        assert_eq!(replay(&report, &options)["reachability"], "unknown");

        report.pointer_mut(sca).unwrap()["kind"] =
            json!(["TransitiveUnreachable", {"analyzed_packages":[]}]);
        assert_eq!(replay(&report, &options)["reachability"], "unknown");

        report.pointer_mut(sca).unwrap()["kind"][1]["analyzed_packages"] =
            json!([{"ecosystem":"pypi","package":"fixture-caller","version":"2.0.0"}]);
        assert_eq!(
            replay(&report, &options)["reachability"],
            "provider_reported_unreachable_in_scope"
        );

        report.pointer_mut(sca).unwrap()["kind"] = json!(["TransitiveReachable", {
            "callgraph_reachable": "None",
            "matches": [[
                {"ecosystem": "pypi", "package": "fixture-caller", "version": "2.0.0"},
                [{"path": "fixture-caller/call.py", "start": {"line": 3, "col": 2}}]
            ]]
        }]);
        assert_eq!(replay(&report, &options)["reachability"], "unknown");
        report.pointer_mut(sca).unwrap()["kind"][1]["callgraph_reachable"] = json!(["Some", true]);
        assert_eq!(
            replay(&report, &options)["reason"],
            "transitive_callgraph_match"
        );
        report.pointer_mut(sca).unwrap()["kind"][1]["matches"] = json!([["test", []]]);
        assert_eq!(replay(&report, &options)["reachability"], "unknown");
    }
}
