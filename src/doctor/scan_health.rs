use crate::grype_remediation::{
    TrackingScope, read_report, require_current_catalog, tracking_scope,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json};

pub(super) const DAY: i64 = 24 * 60 * 60;

pub(super) fn freshness(timestamp: Option<i64>, now: i64, max_age: i64) -> &'static str {
    match timestamp {
        None => "unknown",
        Some(time) if time < 0 || time > now => "invalid_timestamp",
        Some(time) if now - time > max_age => "stale",
        Some(_) => "current",
    }
}

pub(crate) fn provider_scan_freshness(timestamp: Option<i64>, now: i64) -> &'static str {
    freshness(timestamp, now, DAY)
}

pub(crate) fn grype_coverage(ignored_matches: u64) -> &'static str {
    if ignored_matches > 0 {
        "partial"
    } else {
        "provider_report_only"
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct Scan {
    pub(super) observation_id: i64,
    id: i64,
    completed_at: String,
    report: Vec<u8>,
    evaluation: Option<Vec<u8>>,
}

// Health checks need counts and timestamps, not the finding and advisory trees.
// IgnoredAny is zero-sized, so counting selectors does not retain their strings.
#[derive(Default, Deserialize)]
#[serde(default)]
struct OsvSummary {
    status: Value,
    coverage: Coverage,
    queried_purls: Option<Vec<IgnoredAny>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Coverage {
    skipped: Option<Vec<IgnoredAny>>,
    package_queries: Option<u64>,
    excluded_selectors: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Evaluation {
    provider: Value,
    scan_id: Value,
    observed_at_unix_seconds: Value,
    sources: Option<Sources>,
    tracked_matches: Value,
    untracked_matches: Value,
}

// The full sources object also carries a potentially large per-CVE signal map.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Sources {
    first_epss: Value,
    cisa_kev: Value,
}

fn evaluation_report(
    raw: Option<&[u8]>,
    provider: &str,
    scan: i64,
) -> Result<Evaluation, &'static str> {
    let summary: Evaluation =
        serde_json::from_slice(raw.ok_or("missing")?).map_err(|_| "unreadable")?;
    if summary.provider != provider || summary.scan_id.as_i64() != Some(scan) {
        return Err("scan_mismatch");
    }
    Ok(summary)
}

fn tracking_gaps(scope: &TrackingScope, evaluation: &Evaluation) -> Option<(usize, usize)> {
    let untracked = usize::try_from(evaluation.untracked_matches.as_u64()?).ok()?;
    let tracked = usize::try_from(evaluation.tracked_matches.as_u64()?).ok()?;
    let missing = untracked.checked_sub(scope.excluded_matches)?;
    let missing_inventory = missing.checked_sub(scope.incomplete_identity_matches)?;
    let matched = scope.eligible_matches.checked_sub(missing_inventory)?;
    let missing_findings = scope.eligible_findings.checked_sub(tracked)?;
    (tracked <= matched
        && missing_findings <= missing_inventory
        && (missing_findings == 0) == (missing_inventory == 0))
        .then_some((missing, missing_findings))
}

pub(super) fn scan_health(scan: Option<Scan>, grype: bool, now: DateTime<Utc>) -> (Value, bool) {
    let Some(scan) = scan else {
        return (
            json!({"status":"missing","reason":"No scan is saved for the selected inventory"}),
            false,
        );
    };
    let completed_at = DateTime::parse_from_rfc3339(&scan.completed_at)
        .ok()
        .map(|date| date.timestamp());
    let mut check = json!({"scan_id":scan.id, "completed_at":scan.completed_at});
    let healthy = assessment_health(
        scan.id,
        completed_at,
        &scan.report,
        scan.evaluation.as_deref(),
        if grype { crate::grype::NAME } else { "OSV" },
        now,
        &mut check,
    );
    (check, healthy)
}

pub(crate) fn assessment_health(
    scan: i64,
    completed_at: Option<i64>,
    report: &[u8],
    evaluation: Option<&[u8]>,
    provider: &str,
    now: DateTime<Utc>,
    check: &mut Value,
) -> bool {
    let age = provider_scan_freshness(completed_at, now.timestamp());
    check["scan_freshness"] = json!(age);
    let grype = provider == crate::grype::NAME;
    let evaluation = match evaluation_report(evaluation, provider, scan) {
        Ok(summary) => Some(summary),
        Err(issue) => {
            check["evaluation_issue"] = json!(issue);
            None
        }
    };
    let healthy = if grype {
        if let Ok(report) = read_report(report) {
            let current = require_current_catalog(&report, now).is_ok();
            check["catalog_built"] = json!(report.database.built);
            check["catalog_freshness"] = json!(if current {
                "current"
            } else {
                "stale_or_invalid"
            });
            check["ignored_matches"] = json!(report.coverage.provider_ignored_matches);
            check["coverage"] = json!(grype_coverage(
                report.coverage.provider_ignored_matches as u64
            ));
            let untracked = evaluation
                .as_ref()
                .and_then(|value| value.untracked_matches.as_u64());
            let scope = tracking_scope(&report);
            let gaps = evaluation
                .as_ref()
                .and_then(|value| tracking_gaps(&scope, value));
            check["tracking_scope"] = json!(scope);
            check["tracking_scope"]["status"] = json!(match gaps {
                Some((0, 0)) => "complete",
                Some(_) => "incomplete",
                None => "unknown",
            });
            check["tracking_scope"]["untracked_eligible_matches"] =
                json!(gaps.map(|(matches, _)| matches));
            check["tracking_scope"]["untracked_eligible_findings"] =
                json!(gaps.map(|(_, findings)| findings));
            if scope.excluded_matches > 0 {
                check["scope_note"] = json!(
                    "Findings outside supported lifecycle tracking remain available in the saved Grype evidence."
                );
            }
            check["untracked_matches"] = json!(untracked);
            check["evaluated"] = json!(evaluation.is_some());
            age == "current"
                && current
                && report.coverage.provider_ignored_matches == 0
                && gaps == Some((0, 0))
        } else {
            check["report_issue"] = json!("invalid");
            false
        }
    } else {
        let report: OsvSummary = serde_json::from_slice(report).unwrap_or_else(|_| {
            check["report_issue"] = json!("invalid");
            OsvSummary::default()
        });
        let skipped = report.coverage.skipped.as_ref().map(Vec::len);
        let queried = report.coverage.package_queries;
        let exact = report
            .queried_purls
            .as_ref()
            .is_some_and(|values| Some(values.len() as u64) == queried);
        let complete = report.status == "queried"
            && skipped == Some(0)
            && queried.is_some_and(|count| count > 0)
            && exact;
        check["coverage"] = json!(if complete {
            "all_recorded_selectors_queried"
        } else if report.status == "partial" {
            "partial"
        } else {
            "unknown"
        });
        check["skipped_components"] = json!(skipped);
        check["queried_selectors"] = json!(queried);
        check["excluded_selectors"] = json!(report.coverage.excluded_selectors);
        let evaluation = evaluation.unwrap_or_default();
        let evaluation_age = freshness(
            evaluation.observed_at_unix_seconds.as_i64(),
            now.timestamp(),
            DAY,
        );
        check["evaluation_freshness"] = json!(evaluation_age);
        let mut sources_ok = true;
        let sources = evaluation.sources.unwrap_or_default();
        for (name, source) in [
            ("first_epss", sources.first_epss),
            ("cisa_kev", sources.cisa_kev),
        ] {
            let age = freshness(
                source["checked_at_unix_seconds"].as_i64(),
                now.timestamp(),
                DAY,
            );
            let state = source["state"].as_str().unwrap_or("unknown");
            sources_ok &= state == "not_requested" || state == "available" && age == "current";
            check[name] = json!({
                "state": state,
                "lookup_freshness": if state == "not_requested" { "not_requested" } else { age },
                "checked_at_unix_seconds": source["checked_at_unix_seconds"],
                "published_dates": source["published_dates"],
            });
        }
        age == "current" && complete && evaluation_age == "current" && sources_ok
    };
    check["status"] = json!(if healthy { "current" } else { "degraded" });
    if !healthy {
        check["reason"] = json!(match age {
            "stale" => "The latest saved scan is older than 24 hours",
            "invalid_timestamp" => "The latest saved scan has an invalid completion date",
            "unknown" => "The latest saved scan's completion date is unknown",
            _ if check["report_issue"] == "invalid" => "The saved scan report could not be read",
            _ if check["evaluation_issue"] == "missing" =>
                "The saved scan has no matching assessment",
            _ if !check["evaluation_issue"].is_null() => {
                "The assessment could not be verified for the saved scan"
            }
            _ if grype && check["catalog_freshness"] == "stale_or_invalid" => {
                "The Grype vulnerability catalog is stale or invalid"
            }
            _ if !grype
                && check["coverage"] == "partial"
                && check["excluded_selectors"]
                    .as_u64()
                    .is_some_and(|count| count > 0) =>
                "The saved OSV scan covers the reviewed package subset",
            _ if check["coverage"] == "partial" => "The saved scan reports partial coverage",
            _ if grype && check["tracking_scope"]["status"] == "incomplete" =>
                "Some findings in supported tracking scope lack matching inventory or tracking evidence",
            _ if grype => "Tracking coverage could not be verified for the saved assessment",
            _ if check["coverage"] != "all_recorded_selectors_queried" => {
                "Complete OSV coverage could not be verified"
            }
            _ if check["evaluation_freshness"] != "current" => {
                "A current assessment could not be verified for the saved scan"
            }
            _ => "Current policy enrichment could not be verified",
        });
        check["action"] = json!(if grype {
            if age == "current"
                && check["catalog_freshness"] == "current"
                && check["evaluated"] == true
                && check["tracking_scope"]["status"] == "incomplete"
            {
                "Review the saved Grype findings and check the affected packages against the inventory before assessing again."
            } else {
                "Verify the Grype executable and catalog, scan the selected inventory, and evaluate the new report."
            }
        } else if check["coverage"] == "partial"
            && check["excluded_selectors"]
                .as_u64()
                .is_some_and(|count| count > 0)
        {
            "Review the saved scope. Have an owner review and approve any additional selectors before reassessing."
        } else if ["cisa_kev", "first_epss"]
            .iter()
            .any(|source| { check[*source]["state"] == "unavailable" })
        {
            "Review the saved coverage and check connectivity to the authorized threat intelligence sources before reassessing."
        } else {
            "Review the saved coverage and reassess the current inventory using the authorized OSV workflow."
        });
    }
    healthy
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECKED_AT: &str = "2026-12-23T18:00:00Z";

    fn match_row(namespace: &str, artifact_type: &str, purl: &str, match_type: &str) -> Value {
        json!({
            "vulnerability": {
                "id":"GHSA-2345-6789-cfgh","namespace":namespace,"severity":"High",
                "fix":{"state":"unknown","versions":[]}
            },
            "artifact":{"name":"example","version":"1.0","type":artifact_type,"purl":purl},
            "match_types":[match_type],
        })
    }

    fn health(tracked: usize, untracked: usize, findings: &[Value]) -> (Value, bool) {
        let scan = Scan {
            observation_id: 1,
            id: 2,
            completed_at: CHECKED_AT.to_owned(),
            report: serde_json::to_vec(&json!({
                "status":"provider_report",
                "provider_report":{
                    "provider":"grype","provider_version":"fixture",
                    "database":{"schema_version":"6","built":CHECKED_AT},
                    "coverage":{
                        "inventory_components":1,"provider_matches":findings.len(),"provider_ignored_matches":0
                    },
                    "findings":findings,
                }
            })).unwrap(),
            evaluation: Some(serde_json::to_vec(&json!({
                "provider":"grype","scan_id":2,"tracked_matches":tracked,"untracked_matches":untracked,
            })).unwrap()),
        };
        scan_health(
            Some(scan),
            true,
            DateTime::parse_from_rfc3339(CHECKED_AT).unwrap().into(),
        )
    }

    #[test]
    fn osv_explains_reviewed_partial_coverage_without_a_connectivity_claim() {
        let scan = Scan {
            observation_id: 1,
            id: 2,
            completed_at: CHECKED_AT.to_owned(),
            report: serde_json::to_vec(&json!({
                "status": "partial",
                "coverage": {"package_queries": 1, "skipped": [{}], "excluded_selectors": 2},
                "queried_purls": ["pkg:npm/example@1.0"]
            })).unwrap(),
            evaluation: Some(serde_json::to_vec(&json!({
                "provider": "OSV",
                "scan_id": 2,
                "observed_at_unix_seconds": DateTime::parse_from_rfc3339(CHECKED_AT).unwrap().timestamp(),
                "sources": {
                    "first_epss": {"state": "not_requested"},
                    "cisa_kev": {"state": "not_requested"}
                }
            })).unwrap()),
        };
        let (report, healthy) = scan_health(
            Some(scan),
            false,
            DateTime::parse_from_rfc3339(CHECKED_AT).unwrap().into(),
        );
        assert!(!healthy);
        assert_eq!(report["coverage"], "partial");
        assert_eq!(report["queried_selectors"], 1);
        assert_eq!(report["excluded_selectors"], 2);
        assert_eq!(report["skipped_components"], 1);
        assert_eq!(
            report["reason"],
            "The saved OSV scan covers the reviewed package subset"
        );
        assert!(!report["action"].as_str().unwrap().contains("connectivity"));
    }

    #[test]
    fn grype_retains_excluded_rows_without_marking_supported_tracking_incomplete() {
        let exact = match_row(
            "github:language:javascript",
            "npm",
            "pkg:npm/example@1.0",
            "exact-direct-match",
        );
        let (report, healthy) = health(
            1,
            4,
            &[
                exact.clone(),
                exact,
                match_row(
                    "github:language:github-action",
                    "github-action",
                    "pkg:github/test/example@1.0",
                    "exact-direct-match",
                ),
                match_row(
                    "govulndb:language:go",
                    "go-module",
                    "pkg:golang/example",
                    "exact-direct-match",
                ),
                match_row(
                    "nvd:language:python",
                    "python",
                    "pkg:pypi/example@1.0",
                    "exact-direct-match",
                ),
                match_row(
                    "nvd:cpe",
                    "php-composer",
                    "pkg:composer/test/example@1.0",
                    "cpe-match",
                ),
            ],
        );
        let scope = &report["tracking_scope"];
        assert!(healthy, "{report}");
        assert_eq!(report["untracked_matches"], 4);
        assert!(report["scope_note"].is_string());
        assert_eq!(scope["status"], "complete");
        assert_eq!(scope["eligible_matches"], 2);
        assert_eq!(scope["eligible_findings"], 1);
        assert_eq!(scope["excluded_matches"], 4);
        assert_eq!(scope["untracked_eligible_matches"], 0);
        for reason in [
            "github_actions",
            "go_vulnerability_database",
            "nvd_language_advisory",
            "indirect_match",
        ] {
            assert_eq!(scope["exclusions"][reason], 1);
        }
    }

    #[test]
    fn grype_warns_when_scope_is_supported_but_identity_or_tracking_is_incomplete() {
        let exact = match_row(
            "github:language:javascript",
            "npm",
            "pkg:npm/example@1.0",
            "exact-direct-match",
        );
        let incomplete = match_row(
            "github:language:javascript",
            "npm",
            "pkg:npm/example",
            "exact-direct-match",
        );
        let rows = [exact, incomplete];
        let (report, healthy) = health(0, 2, &rows);
        let scope = &report["tracking_scope"];
        assert!(!healthy);
        assert_eq!(scope["status"], "incomplete");
        assert_eq!(scope["incomplete_identity_matches"], 1);
        assert_eq!(scope["untracked_eligible_matches"], 2);
        assert_eq!(scope["untracked_eligible_findings"], 1);
        assert_eq!(scope["excluded_matches"], 0);

        let (report, healthy) = health(0, 0, &rows);
        assert!(!healthy);
        assert_eq!(report["tracking_scope"]["status"], "unknown");
        assert!(report["tracking_scope"]["untracked_eligible_matches"].is_null());
    }
}
