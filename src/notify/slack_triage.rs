use std::collections::{BTreeMap, BTreeSet};

use reqwest::Url;
use serde_json::{Value, json};

use packageurl::PackageUrl;

use super::presentation::{Notice, Tone, grype_url};
use crate::grype_triage::{Severity, SeverityCounts, Triage};
use crate::inventory::Applicability;
use crate::store::advisory::AdvisoryStore;
use crate::store::notifications::{Change, DeliveryLease, NotificationKind, Reason};

pub(super) fn dashboard_base(value: &str) -> Option<Url> {
    if value.len() > 512 {
        return None;
    }
    let url = Url::parse(value).ok()?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    ((url.scheme() == "https" || (url.scheme() == "http" && loopback))
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && matches!(url.query(), None | Some("sso=1"))
        && !value.chars().any(char::is_control))
    .then_some(url)
}

pub(super) fn literal(text: &str, limit: usize) -> String {
    text.chars()
        .take(limit)
        .map(|c| match c {
            '<' => '‹',
            '>' => '›',
            '&' => '＆',
            '*' => '＊',
            '_' => '＿',
            '~' => '～',
            '`' => '＇',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

fn link(url: &str, label: &str) -> String {
    let target = url
        .replace('|', "%7C")
        .replace('<', "%3C")
        .replace('>', "%3E");
    format!("<{target}|{label}>")
}

fn section(text: String) -> Value {
    json!({"type":"section","text":{"type":"mrkdwn","text":text,"verbatim":true}})
}

fn advisory_label(count: usize) -> &'static str {
    if count == 1 { "advisory" } else { "advisories" }
}

pub(super) fn render(notice: &Notice) -> Value {
    let mut blocks =
        vec![json!({"type":"header","text":{"type":"plain_text","text":notice.heading}})];
    if !notice.scope.is_empty() {
        blocks.push(section(format!("*{}*", literal(&notice.scope, 180))));
    }
    for (label, detail) in &notice.sections {
        let text = detail
            .lines()
            .map(|line| literal(line, 1800))
            .collect::<Vec<_>>()
            .join("\n");
        blocks.push(section(format!("*{label}*\n{text}")));
    }
    if !notice.links.is_empty() {
        blocks.push(section(
            notice
                .links
                .iter()
                .map(|(label, url)| link(url.as_str(), label))
                .collect::<Vec<_>>()
                .join(" · "),
        ));
    }
    let footer = notice.footer();
    blocks.push(json!({"type":"context","elements":[{"type":"plain_text","text":footer}]}));
    let fallback = notice
        .plain()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    json!({"text":fallback,"blocks":blocks,"unfurl_links":false,"unfurl_media":false,"mrkdwn":false})
}

pub(super) async fn other_payload(
    store: AdvisoryStore<'_>,
    lease: &DeliveryLease,
    kind: NotificationKind,
    base: Option<&Url>,
    changes: Option<&[Change]>,
) -> anyhow::Result<Value> {
    let mut notice = Notice::for_lease(lease, kind, false);
    let projects = store.portfolio_projects(Some(&[lease.target_id])).await?;
    notice.scope = projects.first().map_or_else(
        || "Project".to_owned(),
        |project| literal(&crate::grype_triage::project_name(&project.name), 180),
    );
    notice.outcome(kind, lease.urgent_priority);
    let occurrence = match kind {
        NotificationKind::Advisory => {
            let saved = store
                .notification_assessment(lease.target_id, lease.evaluation_id, true)
                .await?;
            let report = saved.as_ref().and_then(|saved| {
                notice.assessment_provenance(&saved.provider, saved.evaluated_at);
                saved
                    .osv_report
                    .as_deref()
                    .and_then(|report| serde_json::from_slice::<Value>(report).ok())
            });
            if let Some(report) = &report {
                osv_results(&mut notice, report, lease.urgent_priority, changes);
            } else {
                notice.add(
                    "Assessment coverage",
                    "Saved coverage details are unavailable.",
                );
            }
            if let Some(changes) = changes {
                let change = if let Some(report) = &report {
                    osv_change(store, lease, changes, report)
                        .await
                        .unwrap_or_else(|_| super::change_text(&super::change_summary(changes)))
                } else {
                    super::change_text(&super::change_summary(changes))
                };
                notice.add("What changed", change);
            }
            None
        }
        NotificationKind::VerifiedRemediation if base.is_some() => {
            Some(store.notification_remediation(lease).await?.occurrence)
        }
        _ => None,
    };
    notice.next_step(kind, lease.urgent_priority, changes);
    if let Some(base) = base {
        notice.link_record(base, lease, kind, false, occurrence);
    }
    Ok(render(&notice))
}

fn osv_results(
    notice: &mut Notice,
    report: &Value,
    priority: Option<i64>,
    changes: Option<&[Change]>,
) {
    let coverage = &report["match_coverage"];
    let status = match coverage["status"].as_str() {
        Some("queried") => "Complete for the recorded provider scope",
        Some("partial") => "Partial",
        _ => "Unknown",
    };
    let mut result = status.to_owned();
    for (field, label) in [
        ("package_queries", "package selectors assessed"),
        ("skipped_components", "components skipped"),
        ("excluded_selectors", "selectors excluded"),
    ] {
        if let Some(count) = coverage[field].as_u64()
            && (field == "package_queries" || count > 0)
        {
            result.push_str(&format!(" · {count} {label}"));
        }
    }
    notice.add("Assessment coverage", result);
    if let Some(matches) = report["matched_packages_and_advisories"].as_u64() {
        match matches {
            0 => notice.add(
                "Assessment results",
                "No advisory matches within the recorded assessment scope.",
            ),
            _ => notice.add(
                "Assessment results",
                format!("{matches} recorded package-advisory matches."),
            ),
        }
    }
    let Some((priority, changes)) = priority.zip(changes) else {
        return;
    };
    let priority = match priority {
        2 => "p0",
        1 => "p1",
        _ => return,
    };
    let advisories = report["advisories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| Some((entry["advisory"]["id"].as_str()?, entry)))
        .collect::<BTreeMap<_, _>>();
    let reasons = changes
        .iter()
        .filter_map(|change| {
            let entry = advisories.get(change.advisory.as_str())?;
            let assessment = crate::priority::saved_assessment(entry, change.purl.as_deref()?)?;
            if assessment["priority"] != priority {
                return None;
            }
            match assessment["reason"].as_str()? {
                crate::priority::KEV_REASON => {
                    Some("Listed in CISA's Known Exploited Vulnerabilities catalog")
                }
                "critical severity and high EPSS" => {
                    Some("Critical severity with a high EPSS probability")
                }
                "known ransomware association" => Some("Recorded ransomware association"),
                "high severity and high EPSS" => Some("High severity with a high EPSS probability"),
                "high severity on an installed component" => {
                    Some("High severity on a component recorded as installed")
                }
                "matched approved deployment risk policy" => {
                    Some("Matched an approved deployment risk policy")
                }
                "OSV reports malicious package activity for the matched version" => {
                    Some("OSV reported malicious package activity for the matched release")
                }
                _ => None,
            }
        })
        .collect::<BTreeSet<_>>();
    if !reasons.is_empty() {
        notice.add(
            "Recorded qualifying signals",
            reasons.into_iter().collect::<Vec<_>>().join(" · "),
        );
    }
}

async fn osv_change(
    store: AdvisoryStore<'_>,
    lease: &DeliveryLease,
    changes: &[Change],
    current: &Value,
) -> anyhow::Result<String> {
    let reported: BTreeSet<_> = changes
        .iter()
        .filter(|change| change.reasons.contains(&Reason::Discovered))
        .map(|change| change.advisory.as_str())
        .collect();
    let mut material = super::change_summary(changes);
    material.remove(&Reason::Discovered);
    let mut lines = Vec::new();
    if !reported.is_empty() {
        let prior = store
            .previous_comparable_evaluation(lease.target_id, lease.evaluation_id)
            .await?;
        let previous = match prior {
            Some(id) => saved_osv_report(store, lease.target_id, id).await?,
            None => Value::Null,
        };
        let prior_advisories: BTreeSet<_> = previous["advisories"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry["advisory"]["id"].as_str())
            .collect();
        let already_detected = reported.intersection(&prior_advisories).count();
        if already_detected > 0 {
            let verb = if already_detected == 1 {
                "meets"
            } else {
                "meet"
            };
            lines.push(format!(
                "{already_detected} previously detected {} now {verb} the notification criteria.",
                advisory_label(already_detected)
            ));
        }
        let detected = reported.len() - already_detected;
        let mut counts = [0usize; 3];
        let published: BTreeMap<_, _> = current["advisories"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let advisory = &entry["advisory"];
                let time = chrono::DateTime::parse_from_rfc3339(advisory["published"].as_str()?)
                    .ok()?
                    .timestamp();
                Some((advisory["id"].as_str()?, time))
            })
            .collect();
        for advisory in reported.difference(&prior_advisories) {
            let category = match (
                published.get(advisory).copied(),
                previous["observed_at_unix_seconds"].as_i64(),
                current["observed_at_unix_seconds"].as_i64(),
            ) {
                (Some(time), Some(prior), Some(now)) if prior < now && time <= now => {
                    usize::from(time <= prior)
                }
                _ => 2,
            };
            counts[category] += 1;
        }
        if detected > 0 {
            lines.push(format!(
                "{detected} security {} newly detected for this project.",
                advisory_label(detected)
            ));
        }
        if counts[0] > 0 || counts[1] > 0 {
            lines.push(format!(
                "{} published since the previous assessment · {} already published.",
                counts[0], counts[1]
            ));
        }
        if counts[2] > 0 {
            lines.push(format!(
                "{} with unverified publication timing relative to the previous assessment.",
                counts[2]
            ));
        }
    }
    if !material.is_empty() {
        lines.push(super::change_text(&material));
    }
    Ok(lines.join("\n"))
}

async fn saved_osv_report(
    store: AdvisoryStore<'_>,
    target: i64,
    evaluation: i64,
) -> anyhow::Result<Value> {
    Ok(
        match store
            .notification_assessment(target, evaluation, true)
            .await?
            .and_then(|saved| saved.osv_report)
        {
            Some(report) => serde_json::from_slice(&report)?,
            None => Value::Null,
        },
    )
}

async fn previous_advisories(
    store: AdvisoryStore<'_>,
    triage: &Triage,
) -> anyhow::Result<Option<BTreeSet<(String, String)>>> {
    let Some(id) = store
        .previous_comparable_evaluation(triage.target, triage.evaluation)
        .await?
    else {
        return Ok(None);
    };
    let previous = store
        .grype_evidence(triage.target, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("previous assessment is unavailable"))?;
    let report = crate::grype_remediation::read_report(&previous.report)?;
    Ok(Some(
        report
            .findings
            .into_iter()
            .map(|row| (row.vulnerability.namespace, row.vulnerability.id))
            .collect(),
    ))
}

async fn assessment_change(store: AdvisoryStore<'_>, triage: &Triage) -> String {
    let previous = match previous_advisories(store, triage).await {
        Ok(Some(previous)) => previous,
        Ok(None) => return "First comparable assessment for this project.".to_owned(),
        Err(_) => return "Comparison with the previous assessment is unavailable.".to_owned(),
    };
    let current = triage
        .groups
        .iter()
        .flatten()
        .filter(|row| row.applicability != Applicability::InactiveTestData)
        .map(|row| (row.advisory_namespace.clone(), row.advisory.clone()))
        .collect::<BTreeSet<_>>();
    let new = current.difference(&previous).count();
    let known = current.len() - new;
    format!(
        "Compared with the previous assessment\n{new} newly detected security {} · {known} previously reported {} still present. Detection dates describe this project; publication dates are unavailable here.",
        advisory_label(new),
        advisory_label(known),
    )
}

pub(super) async fn payload(
    store: AdvisoryStore<'_>,
    triage: &Triage,
    base: Option<&Url>,
    changes: Option<&[Change]>,
) -> Value {
    let findings = triage.groups.iter().flatten();
    let actionable = || {
        findings
            .clone()
            .filter(|row| row.applicability != Applicability::InactiveTestData)
    };
    let mut counts = SeverityCounts::default();
    let mut scope = [0_usize; 4];
    for row in findings.clone() {
        let index = match row.applicability {
            Applicability::Production => 0,
            Applicability::DevelopmentOrBuild => 1,
            Applicability::InactiveTestData => 2,
            Applicability::Unknown => 3,
        };
        scope[index] += 1;
        if row.applicability != Applicability::InactiveTestData {
            *counts.at(row.severity) += 1;
        }
    }
    let counts_text = Severity::LEVELS
        .into_iter()
        .filter_map(|severity| {
            let count = counts.count(severity);
            (count > 0).then(|| format!("{count} {}", severity.label().to_ascii_lowercase()))
        })
        .collect::<Vec<_>>()
        .join(" · ");
    let has_matches = !counts_text.is_empty();
    let tone = if counts.critical > 0 {
        Tone::Warning
    } else {
        Tone::Neutral
    };
    let mut notice = Notice::new(
        "Vulnerability assessment summary",
        tone,
        literal(&triage.project, 180),
    );
    notice.assessment_provenance(crate::grype::NAME, triage.evaluated_at);
    let findings = if has_matches {
        counts_text
    } else if scope[2] > 0 {
        "Grype recorded matches in test fixture data.".to_owned()
    } else {
        "No vulnerability matches within this assessment scope.".to_owned()
    };
    notice.add("Security findings (matches)", findings);
    let mut coverage = format!("{} inventory components submitted", triage.components);
    if triage.ignored_matches > 0 {
        coverage.push_str(&format!(
            " · {} matches ignored by Grype",
            triage.ignored_matches
        ));
    }
    notice.add("Assessment scope", coverage);
    if has_matches || scope[2] > 0 {
        let applicability = [
            "production",
            "development or build",
            "test fixture data",
            "applicability unknown",
        ]
        .into_iter()
        .zip(scope)
        .filter(|(_, count)| *count > 0)
        .map(|(label, count)| format!("{count} {label}"))
        .collect::<Vec<_>>()
        .join(" · ");
        notice.add(
            "Evidence by dependency use",
            format!("{applicability}\nProduction exposure requires deployment evidence."),
        );
    }

    let mut change = assessment_change(store, triage).await;
    if let Some(changes) = changes {
        let relevant: BTreeSet<_> = actionable().map(|row| row.id).collect();
        let mut material = BTreeMap::new();
        for change in changes.iter().filter(|change| {
            change.finding_ids.is_empty()
                || change.finding_ids.iter().any(|id| relevant.contains(id))
        }) {
            for &reason in &change.reasons {
                if reason != Reason::Discovered {
                    *material.entry(reason).or_insert(0) += 1;
                }
            }
        }
        if !material.is_empty() {
            change.push('\n');
            change.push_str(&super::change_text(&material));
        }
    }
    notice.add("What changed", change);

    if counts.critical > 0 {
        let critical = actionable().filter(|row| row.severity == Severity::Critical);
        let advisories = critical
            .clone()
            .map(|row| (&row.advisory_namespace, &row.advisory))
            .collect::<BTreeSet<_>>()
            .len();
        let packages = critical
            .filter_map(|row| {
                let mut package = row.purl.as_deref()?.parse::<PackageUrl>().ok()?;
                Some(package.without_version().to_string())
            })
            .collect::<BTreeSet<_>>()
            .len();
        let mut attention = format!(
            "{advisories} critical security {}",
            advisory_label(advisories)
        );
        if packages > 0 {
            let noun = if packages == 1 { "package" } else { "packages" };
            attention.push_str(&format!(" across {packages} identified software {noun}"));
        }
        attention.push('.');
        notice.add("What needs attention", attention);
    }

    if has_matches {
        let action = if actionable().any(|row| row.provider_conflict.is_some()) {
            crate::correlation::REVIEW_PROVIDER_CONFLICT
        } else if scope[0] == 0 && scope[3] > 0 {
            "Confirm whether the affected software is used in production and have your technology team review applicable updates."
        } else if scope[0] == 0 {
            "Ask your development team to review the affected build or test dependencies and apply applicable updates."
        } else if counts.critical > 0 {
            "Ask your developer or technology provider to review critical findings and apply applicable updates."
        } else {
            "Ask your developer or technology provider to review the findings and apply applicable updates."
        };
        notice.add("Recommended action", action);
    }
    if let Some(base) = base {
        if counts.critical > 0 {
            notice.links.push((
                "Review critical findings",
                grype_url(base, triage.target, triage.evaluation, true),
            ));
        }
        notice.links.push((
            "View technical report",
            grype_url(base, triage.target, triage.evaluation, false),
        ));
    }
    render(&notice)
}
