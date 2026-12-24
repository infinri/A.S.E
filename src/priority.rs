use anyhow::{Result, ensure};
use cvss::Cvss;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::inventory::DependencyScope;

pub(crate) const KEV_REASON: &str = "listed in CISA KEV";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signals {
    pub cvss: Option<f64>,
    pub vector: Option<String>,
    pub epss: Option<f64>,
    #[serde(rename = "kev")]
    pub in_kev: Option<bool>,
    pub ransomware: Option<bool>,
    pub installed: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Priority {
    P0,
    P1,
    BelowThreshold,
    Undetermined,
}

impl Priority {
    pub(crate) fn urgent_rank(&self) -> Option<i64> {
        match self {
            Self::P0 => Some(2),
            Self::P1 => Some(1),
            Self::BelowThreshold | Self::Undetermined => None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Assessment {
    pub(crate) priority: Priority,
    reason: &'static str,
    cvss: Option<f64>,
    epss: Option<f64>,
    missing_signals: Vec<&'static str>,
}

impl Assessment {
    pub(crate) fn apply_business_priority(&mut self, priority: Option<&str>) {
        let promoted = match priority {
            Some("p0") if self.priority != Priority::P0 => Priority::P0,
            Some("p1") if self.urgent_rank().is_none() => Priority::P1,
            _ => return,
        };
        self.priority = promoted;
        self.reason = "matched approved deployment risk policy";
    }

    pub fn urgent_rank(&self) -> Option<i64> {
        self.priority.urgent_rank()
    }
}

#[derive(Serialize)]
pub(crate) struct SavedDecision {
    pub(crate) priority: String,
    pub(crate) reason: String,
    pub(crate) action: &'static str,
    pub(crate) matched_rule: Option<String>,
    pub(crate) reachability_status: String,
    pub(crate) reachability_evidence_id: Option<i64>,
    pub(crate) possible_higher_priority: Option<String>,
    pub(crate) applicability_conflict: Option<String>,
    #[serde(skip)]
    pub(crate) missing_signals: Option<Vec<&'static str>>,
}

pub(crate) fn saved_decision(
    advisory: &Value,
    purl: &str,
    scope: DependencyScope,
) -> Option<SavedDecision> {
    let policy = &advisory["package_policies"][purl];
    let assessment = saved_assessment(advisory, purl)?;
    let priority = assessment["priority"].as_str()?;
    let decision = policy["business_policy"]
        .get("decision")
        .unwrap_or(&advisory["business_policy"]["decision"]);
    let matched_rule = decision["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|rule| rule["status"] == "matched" && rule["priority"] == decision["priority"])
        .and_then(|rule| rule["name"].as_str().map(str::to_owned));
    let reachability = decision
        .get("function_reachability")
        .unwrap_or(&decision["java_reachability"]);
    let reachability_status = reachability["function_reachability"]["status"]
        .as_str()
        .unwrap_or(match decision["evidence"]["reachable"].as_bool() {
            Some(true) => "reachable",
            Some(false) => "scoped_negative",
            None => "unknown",
        });
    let applicability_conflict = reachability["applicability_conflict"]
        .as_str()
        .map(str::to_owned);
    let action = match scope {
        _ if applicability_conflict.is_some() => {
            "Reconcile applicability and keep the finding open"
        }
        DependencyScope::DevelopmentOnly => "Review build or test exposure",
        DependencyScope::Excluded => "Verify the exclusion and review dependency exposure",
        _ if matches!(priority, "p0" | "p1") => "Prioritize remediation",
        _ => "Review and plan remediation",
    };
    Some(SavedDecision {
        priority: priority.to_owned(),
        reason: assessment["reason"].as_str()?.to_owned(),
        action,
        matched_rule,
        reachability_status: reachability_status.to_owned(),
        reachability_evidence_id: reachability["evidence_id"].as_i64(),
        possible_higher_priority: decision["possible_higher_policy_priority"]
            .as_str()
            .map(str::to_owned),
        applicability_conflict,
        missing_signals: assessment["missing_signals"].as_array().map(|fields| {
            ["cvss", "epss", "kev", "ransomware", "installed"]
                .into_iter()
                .filter(|name| fields.iter().any(|field| field == name))
                .collect()
        }),
    })
}

pub(crate) fn saved_assessment<'a>(advisory: &'a Value, purl: &str) -> Option<&'a Value> {
    let package = purl.parse::<packageurl::PackageUrl>().ok()?;
    [
        &advisory["package_policies"][purl]["assessment"],
        &advisory["deployment_assessments"][purl],
        &advisory["package_assessments"][crate::osv::package_selector_key(&package)],
        &advisory["assessment"],
    ]
    .into_iter()
    .find(|assessment| assessment.is_object())
}

pub fn assess(input: Signals) -> Result<Assessment> {
    assess_advisory(input, false)
}

pub(crate) fn assess_advisory(
    input: Signals,
    malicious_package_report: bool,
) -> Result<Assessment> {
    ensure!(
        input.cvss.is_none() || input.vector.is_none(),
        "provide a CVSS base score or a vector"
    );
    let cvss = match input.vector {
        Some(vector) => Some(vector.parse::<Cvss>()?.score()),
        None => input.cvss,
    };
    if let Some(cvss) = cvss {
        ensure!(
            (0.0..=10.0).contains(&cvss),
            "CVSS must be between 0 and 10"
        );
    }
    let epss = input.epss;
    if let Some(epss) = epss {
        ensure!((0.0..=1.0).contains(&epss), "EPSS must be between 0 and 1");
    }

    let critical = cvss.is_some_and(|score| score >= 9.0);
    let high = cvss.is_some_and(|score| score >= 7.0);
    let likely = epss.is_some_and(|score| score >= 0.10);
    let missing_signals = [
        ("cvss", cvss.is_none()),
        ("epss", epss.is_none()),
        ("kev", input.in_kev.is_none()),
        ("ransomware", input.ransomware.is_none()),
        ("installed", input.installed.is_none()),
    ]
    .into_iter()
    .filter_map(|(field, missing)| missing.then_some(field))
    .collect::<Vec<_>>();

    let (priority, reason) = if input.in_kev == Some(true) {
        (Priority::P0, KEV_REASON)
    } else if critical && likely {
        (Priority::P0, "critical severity and high EPSS")
    } else if malicious_package_report {
        (
            Priority::P1,
            "OSV reports malicious package activity for the matched version",
        )
    } else if input.ransomware == Some(true) {
        (Priority::P1, "known ransomware association")
    } else if high && likely {
        (Priority::P1, "high severity and high EPSS")
    } else if high && input.installed == Some(true) {
        (Priority::P1, "high severity on an installed component")
    } else if missing_signals.is_empty() {
        (
            Priority::BelowThreshold,
            "supplied signals fall below urgent policy",
        )
    } else {
        (
            Priority::Undetermined,
            "supplied signals are insufficient for urgent policy",
        )
    };

    Ok(Assessment {
        priority,
        reason,
        cvss,
        epss,
        missing_signals,
    })
}

#[cfg(test)]
mod tests {
    use super::{Priority, Signals, assess};

    fn complete() -> Signals {
        Signals {
            cvss: Some(9.0),
            vector: None,
            epss: Some(0.10),
            in_kev: Some(false),
            ransomware: Some(false),
            installed: Some(false),
        }
    }

    #[test]
    fn preserves_legacy_thresholds_and_signal_order() {
        assert_eq!(assess(complete()).unwrap().priority, Priority::P0);
        let mut input = complete();
        input.cvss = Some(8.9);
        assert_eq!(assess(input).unwrap().priority, Priority::P1);
        let mut input = complete();
        input.cvss = Some(7.0);
        input.epss = Some(0.09);
        input.installed = Some(true);
        assert_eq!(assess(input).unwrap().priority, Priority::P1);
    }

    #[test]
    fn keeps_the_selected_package_decisions_evidence_gaps() {
        let advisory = serde_json::json!({
            "assessment": {
                "priority": "undetermined",
                "reason": "advisory",
                "missing_signals": ["cvss"]
            },
            "package_policies": {
                "pkg:npm/example@1.0.0": {
                    "assessment": {
                        "priority": "undetermined",
                        "reason": "supplied signals are insufficient for urgent policy",
                        "missing_signals": ["epss", "installed"]
                    }
                }
            }
        });
        let decision = super::saved_decision(
            &advisory,
            "pkg:npm/example@1.0.0",
            crate::inventory::DependencyScope::DevelopmentOnly,
        )
        .unwrap();
        assert_eq!(decision.priority, "undetermined");
        assert_eq!(decision.action, "Review build or test exposure");
        assert_eq!(
            decision.missing_signals.as_deref(),
            Some(&["epss", "installed"][..])
        );
        assert!(
            serde_json::to_value(decision)
                .unwrap()
                .get("missing_signals")
                .is_none()
        );
    }

    #[test]
    fn retains_unknown_signals_and_uses_complete_cvss_vector() {
        let input = Signals {
            cvss: None,
            vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N".into()),
            epss: None,
            in_kev: Some(false),
            ransomware: Some(false),
            installed: None,
        };
        let result = assess(input).unwrap();
        assert_eq!(result.cvss, Some(6.1));
        assert_eq!(result.priority, Priority::Undetermined);
        assert_eq!(result.missing_signals, ["epss", "installed"]);
    }
}
