use crate::grype_remediation::{read_report, require_current_catalog};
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
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Evaluation {
    provider: Value,
    scan_id: Value,
    observed_at_unix_seconds: Value,
    sources: Option<Sources>,
    untracked_matches: Value,
}

// The full sources object also carries a potentially large per-CVE signal map.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Sources {
    first_epss: Value,
    cisa_kev: Value,
}

impl Scan {
    fn evaluation(&self, provider: &str) -> Result<Evaluation, &'static str> {
        let raw = self.evaluation.as_deref().ok_or("missing")?;
        let summary: Evaluation = serde_json::from_slice(raw).map_err(|_| "unreadable")?;
        if summary.provider != provider || summary.scan_id.as_i64() != Some(self.id) {
            return Err("scan_mismatch");
        }
        Ok(summary)
    }
}

pub(super) fn scan_health(scan: Option<Scan>, grype: bool, now: DateTime<Utc>) -> (Value, bool) {
    let Some(scan) = scan else {
        return (json!({"status":"missing"}), false);
    };
    let age = freshness(
        DateTime::parse_from_rfc3339(&scan.completed_at)
            .ok()
            .map(|date| date.timestamp()),
        now.timestamp(),
        DAY,
    );
    let mut check =
        json!({"scan_id":scan.id, "completed_at":scan.completed_at, "scan_freshness":age});
    let provider = if grype { crate::grype::NAME } else { "OSV" };
    let evaluation = match scan.evaluation(provider) {
        Ok(summary) => Some(summary),
        Err(issue) => {
            check["evaluation_issue"] = json!(issue);
            None
        }
    };
    let healthy = if grype {
        if let Ok(report) = read_report(&scan.report) {
            let current = require_current_catalog(&report, now).is_ok();
            check["catalog_built"] = json!(report.database.built);
            check["catalog_freshness"] = json!(if current {
                "current"
            } else {
                "stale_or_invalid"
            });
            check["ignored_matches"] = json!(report.coverage.provider_ignored_matches);
            check["coverage"] = json!(if report.coverage.provider_ignored_matches > 0 {
                "partial"
            } else {
                "provider_report_only"
            });
            let untracked = evaluation
                .as_ref()
                .and_then(|value| value.untracked_matches.as_u64());
            check["untracked_matches"] = json!(untracked);
            check["evaluated"] = json!(evaluation.is_some());
            age == "current"
                && current
                && report.coverage.provider_ignored_matches == 0
                && untracked == Some(0)
        } else {
            check["report_issue"] = json!("invalid");
            false
        }
    } else {
        let report: OsvSummary = serde_json::from_slice(&scan.report).unwrap_or_else(|_| {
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
        check["action"] = json!(if grype {
            if age == "current"
                && check["catalog_freshness"] == "current"
                && check["evaluated"] == true
                && check["untracked_matches"]
                    .as_u64()
                    .is_some_and(|count| count > 0)
            {
                "Review the saved Grype findings. Matches outside supported Grype remediation coverage are kept as scan evidence. Use authorized OSV assessment for eligible application packages."
            } else {
                "Verify the Grype executable and catalog, scan the selected inventory, and evaluate the new report."
            }
        } else {
            "Inspect coverage for this target, refresh authorized OSV matching, and evaluate the current scan. Check KEV and EPSS connectivity for unavailable enrichment."
        });
    }
    (check, healthy)
}
