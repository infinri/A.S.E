use std::collections::{BTreeMap, BTreeSet};

use reqwest::Url;
use serde_json::{Value, json};

use packageurl::PackageUrl;

use super::presentation::{Notice, Tone, grype_url, release_label};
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
    let mut blocks = Vec::new();
    if !notice.scope.is_empty() {
        blocks.push(section(format!("*{}*", literal(&notice.scope, 180))));
    }
    blocks.push(json!({"type":"header","text":{"type":"plain_text","text":notice.heading}}));
    for (label, detail) in &notice.sections {
        if *label == "Recommended action"
            && (!notice.fields.is_empty() || notice.sections.len() > 1)
        {
            blocks.push(json!({"type":"divider"}));
        }
        let text = detail
            .lines()
            .map(|line| literal(line, 2420))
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
    let fields = notice.metadata().map(|(label, value)| {
        json!({"type":"mrkdwn","text":format!("*{label}*\n{}", literal(value, 600)),"verbatim":true})
    }).collect::<Vec<_>>();
    if !fields.is_empty() {
        blocks.push(json!({"type":"divider"}));
        blocks.push(json!({"type":"section","fields":fields}));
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

pub(super) async fn other_notice(
    store: AdvisoryStore<'_>,
    lease: &DeliveryLease,
    kind: NotificationKind,
    base: Option<&Url>,
    changes: Option<&[Change]>,
    show_project: bool,
    include_findings: bool,
) -> anyhow::Result<Notice> {
    let saved = if matches!(kind, NotificationKind::Advisory) {
        store
            .notification_assessment(lease.target_id, lease.evaluation_id)
            .await?
    } else {
        None
    };
    let grype = saved
        .as_ref()
        .is_some_and(|row| row.provider == crate::grype::NAME);
    let report = saved
        .as_ref()
        .and_then(|row| serde_json::from_slice::<Value>(&row.report).ok());
    let mut notice = Notice::for_lease(lease, kind, grype);
    if show_project
        && let Some(project) = store
            .portfolio_projects(Some(&[lease.target_id]))
            .await?
            .first()
    {
        notice.scope = literal(&crate::grype_triage::project_name(&project.name), 180);
    }
    let occurrence = match kind {
        NotificationKind::Advisory => {
            if let Some(saved) = &saved {
                notice.assessment_provenance(&saved.provider, saved.evaluated_at);
            }
            if grype {
                if let Some(report) = &report {
                    grype_results(&mut notice, report);
                }
            } else if let Some(report) = &report {
                osv_results(&mut notice, report, lease.urgent_priority, changes);
            } else {
                if lease.urgent_priority.is_some() {
                    notice.heading = "Priority alert needs evidence review";
                    notice.tone = Tone::Information;
                } else {
                    notice.heading = "Assessment evidence unavailable";
                    notice.tone = Tone::Warning;
                }
                notice.fields.push((
                    "Assessment coverage",
                    "Saved coverage details are unavailable.".to_owned(),
                ));
            }
            if let Some(changes) = changes {
                if (notice.heading != "Priority alert needs evidence review")
                    && changes
                        .iter()
                        .any(|change| change.reasons.contains(&Reason::Reopened))
                {
                    notice.reopened();
                }
                let change = if !grype && let Some(report) = &report {
                    osv_change(store, lease, changes, report).await.ok()
                } else {
                    None
                };
                notice.add(
                    "What changed",
                    change.unwrap_or_else(|| super::change_text(&super::change_summary(changes))),
                );
            }
            None
        }
        NotificationKind::VerifiedRemediation => {
            let proof = store.notification_remediation(lease).await?;
            notice.fields.push((
                "Follow-up evidence",
                format!(
                    "{} scan #{}",
                    match proof.provider.as_str() {
                        crate::grype::NAME => "Grype",
                        "OSV" => "OSV",
                        _ => "Provider",
                    },
                    proof.fixed_scan_id
                ),
            ));
            if include_findings {
                let fixes: Vec<String> = serde_json::from_slice(&proof.fixed_purls)?;
                notice.add(
                    "Previously affected",
                    format!(
                        "{} · {}",
                        literal(&release_label(&proof.purl), 170),
                        literal(&proof.advisory, 128)
                    ),
                );
                notice.add(
                    "Verified fixed release",
                    fixes
                        .iter()
                        .take(3)
                        .map(|purl| literal(&release_label(purl), 170))
                        .collect::<Vec<_>>()
                        .join(" · "),
                );
                if fixes.len() > 3 {
                    notice.add(
                        "Results preview",
                        format!("Showing 3 of {} verified releases.", fixes.len()),
                    );
                }
            }
            Some(proof.occurrence)
        }
        NotificationKind::PackageBehavior => {
            if include_findings
                && let Some((package, provider, raw)) =
                    crate::store::package_behavior::notification_review(store, lease).await?
            {
                let provider = match provider.as_str() {
                    "guarddog" => "GuardDog",
                    "openssf_package_analysis" => "OpenSSF Package Analysis",
                    _ => "Provider unavailable",
                };
                notice.add(
                    "Package under review",
                    literal(&release_label(&package), 170),
                );
                notice.fields.extend([
                    ("Review provider", provider.to_owned()),
                    (
                        "Production exposure",
                        "Unverified by this provider review".to_owned(),
                    ),
                ]);
                let report: Value = serde_json::from_slice(&raw)?;
                let signals = report["signals"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|signal| signal["rule"].as_str())
                    .take(4)
                    .map(|rule| literal(rule, 96))
                    .collect::<Vec<_>>();
                if !signals.is_empty() {
                    notice.heading = "Suspicious package behavior reported";
                    notice.add(
                        "Reported behavior rules",
                        signals[..signals.len().min(3)].join(" · "),
                    );
                    if signals.len() > 3 {
                        notice.add("Results preview", "Showing 3 rules. The saved evidence contains additional reported rules.");
                    }
                } else if let Some(phases) = report["phases"].as_object() {
                    let observations = ["install", "import", "execute"]
                        .into_iter()
                        .filter_map(|phase| {
                            let activity = phases.get(phase)?.as_object()?;
                            let counts = [
                                ("socket_records", "socket"),
                                ("command_records", "command"),
                                ("file_write_records", "file-write"),
                            ]
                            .into_iter()
                            .filter_map(|(field, label)| {
                                activity
                                    .get(field)?
                                    .as_u64()
                                    .map(|count| format!("{count} {label}"))
                            })
                            .collect::<Vec<_>>();
                            (!counts.is_empty())
                                .then(|| format!("{phase}: {} records", counts.join(" · ")))
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    notice.add("Recorded sandbox observations", observations);
                }
            }
            None
        }
    };
    notice.outcome(kind);
    if let Some(base) = base {
        notice.link_record(base, lease, kind, grype, occurrence);
    }
    Ok(notice)
}

fn grype_results(notice: &mut Notice, report: &Value) {
    for (key, label) in [
        ("inventory_components", "Inventory components submitted"),
        ("provider_matches", "Provider matches"),
        ("tracked_matches", "Tracked findings"),
        ("ignored_matches", "Provider-ignored matches"),
    ] {
        if let Some(count) = report[key].as_u64() {
            notice.fields.push((label, count.to_string()));
        }
    }
    if report["inventory_components"].as_u64().is_none() {
        notice.heading = "Assessment coverage unavailable";
        notice.tone = Tone::Warning;
        notice.fields.push((
            "Assessment coverage",
            "The saved assessment does not report a submitted-component count.".to_owned(),
        ));
    } else if report["inventory_components"] == 0 {
        notice.heading = "Assessment has no covered inventory";
        notice.tone = Tone::Warning;
        notice.assessment_followup = Some(
            "Review the submitted inventory and rerun the assessment with eligible components.",
        );
    }
}

fn osv_results(
    notice: &mut Notice,
    report: &Value,
    priority: Option<i64>,
    changes: Option<&[Change]>,
) {
    let coverage = &report["match_coverage"];
    let queries = coverage["package_queries"].as_u64();
    let matches = report["matched_packages_and_advisories"].as_u64();
    let status = match (queries, coverage["status"].as_str()) {
        (Some(0), _) => "No package selectors assessed",
        (Some(_), Some("queried")) => "Complete for the recorded provider scope",
        (Some(_), Some("partial")) => "Partial",
        _ => "Unknown",
    };
    if priority.is_none() {
        match status {
            "No package selectors assessed" => notice.heading = "Assessment has zero coverage",
            "Partial" => notice.heading = "Security assessment with partial coverage",
            "Unknown" => notice.heading = "Assessment coverage unavailable",
            _ => {}
        }
        if status != "Complete for the recorded provider scope" {
            notice.tone = Tone::Warning;
        }
    }
    notice.assessment_followup = match (queries, matches, coverage["status"].as_str()) {
        (Some(0), _, _) => Some(
            "Review package eligibility and rerun the assessment with supported versioned selectors.",
        ),
        (Some(_), Some(0), Some("queried")) => Some(
            "Continue monitoring the assessed inventory and reassess when dependencies change.",
        ),
        (_, _, Some("partial")) => Some(
            "Review the covered findings, then assess skipped or excluded dependencies where possible.",
        ),
        _ => None,
    };
    let mut result = status.to_owned();
    for (field, label) in [
        ("package_queries", "package selectors assessed"),
        ("skipped_components", "components skipped"),
        ("excluded_selectors", "selectors excluded"),
    ] {
        if let Some(count) = coverage[field].as_u64()
            && count > 0
        {
            let label = match (field, count) {
                ("package_queries", 1) => "package selector assessed",
                ("skipped_components", 1) => "component skipped",
                ("excluded_selectors", 1) => "selector excluded",
                _ => label,
            };
            result.push_str(&format!(" · {count} {label}"));
        }
    }
    notice.fields.push(("Assessment coverage", result));
    if priority.is_some()
        && (queries.is_none_or(|count| count == 0) || matches.is_none_or(|count| count == 0))
    {
        notice.heading = "Priority alert needs evidence review";
        notice.tone = Tone::Information;
        notice.add("Saved priority", "This assessment does not establish the coverage or matches needed to explain the queued priority.");
        return;
    }
    if queries.is_some_and(|count| count > 0)
        && let Some(matches) = matches
    {
        match matches {
            0 => notice.add(
                "Assessment results",
                "No advisory matches within the recorded assessment scope.",
            ),
            1 => notice.add("Assessment results", "1 recorded package-advisory match."),
            _ => notice.add(
                "Assessment results",
                format!("{matches} recorded package-advisory matches."),
            ),
        }
    }
    if coverage["status"] == "partial" && queries.is_some_and(|count| count > 0) {
        notice.fields.push((
            "Assessment limitations",
            "Results cover the assessed selectors. Skipped or excluded packages still need review."
                .to_owned(),
        ));
    }
    if let Some(applicability) = report["dependency_applicability"].as_object() {
        let production = applicability
            .values()
            .filter(|state| *state == "production")
            .count();
        let unknown = applicability
            .values()
            .filter(|state| *state == "unknown")
            .count();
        if production > 0 || unknown > 0 {
            notice.fields.push((
                "Deployment applicability",
                format!("{production} production dependencies · {unknown} with unknown use"),
            ));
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
        match store.notification_assessment(target, evaluation).await? {
            Some(saved) => serde_json::from_slice(&saved.report)?,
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

pub(super) async fn grype_notice(
    store: AdvisoryStore<'_>,
    triage: &Triage,
    base: Option<&Url>,
    changes: Option<&[Change]>,
    include_findings: bool,
) -> Notice {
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
    notice.record = Some(format!(
        "Project #{} · Assessment #{}",
        triage.target, triage.evaluation
    ));
    if triage.components == 0 {
        notice.heading = "Assessment has no covered inventory";
        notice.tone = Tone::Warning;
    }
    notice.assessment_provenance(crate::grype::NAME, triage.evaluated_at);
    let findings = if has_matches {
        counts_text
    } else if scope[2] > 0 {
        "Grype recorded matches in test fixture data.".to_owned()
    } else if triage.components == 0 {
        "Grype recorded zero submitted inventory components.".to_owned()
    } else {
        "No vulnerability matches within this assessment scope.".to_owned()
    };
    notice.add("Security findings (matches)", findings);
    notice.fields.push((
        "Provider-reported matches",
        scope.iter().sum::<usize>().to_string(),
    ));
    if let Ok(Some(saved)) = store
        .notification_assessment(triage.target, triage.evaluation)
        .await
        && let Some(count) = serde_json::from_slice::<Value>(&saved.report)
            .ok()
            .and_then(|report| report["tracked_matches"].as_u64())
    {
        notice.fields.push(("Tracked findings", count.to_string()));
    }
    let mut coverage = format!("{} inventory components submitted", triage.components);
    if triage.ignored_matches > 0 {
        coverage.push_str(&format!(
            " · {} matches ignored by Grype",
            triage.ignored_matches
        ));
    }
    notice.fields.push(("Assessment scope", coverage));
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
        notice.fields.push((
            "Evidence by dependency use",
            format!("{applicability} · Production exposure requires deployment evidence."),
        ));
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
        if material.contains_key(&Reason::Reopened) {
            notice.reopened();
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

    let mut preview_finding = None;
    if include_findings {
        let changed: BTreeSet<_> = changes
            .into_iter()
            .flatten()
            .flat_map(|change| change.finding_ids.iter().copied())
            .collect();
        let selectors: BTreeSet<_> = changes
            .into_iter()
            .flatten()
            .filter_map(|change| Some((change.advisory.as_str(), change.purl.as_deref()?)))
            .collect();
        let sample = actionable()
            .filter(|row| {
                changes.is_none()
                    || changed.contains(&row.id)
                    || row
                        .purl
                        .as_deref()
                        .is_some_and(|purl| selectors.contains(&(row.advisory.as_str(), purl)))
            })
            .take(4)
            .collect::<Vec<_>>();
        preview_finding = sample.first().map(|row| row.id);
        let start = notice.sections.len();
        for row in sample.iter().take(3) {
            let software = row.purl.as_deref().map(release_label).unwrap_or_else(|| {
                format!(
                    "{} {} ({})",
                    row.package, row.installed_version, row.ecosystem
                )
            });
            let mut detail = format!(
                "{} · {}\nSeverity: {}",
                literal(&software, 220),
                literal(&row.advisory, 128),
                row.severity.label()
            );
            if let Some(priority) = &row.priority {
                let label = match priority {
                    crate::priority::Priority::P0 => "P0",
                    crate::priority::Priority::P1 => "P1",
                    crate::priority::Priority::BelowThreshold => "Below notification threshold",
                    crate::priority::Priority::Undetermined => "Undetermined",
                };
                detail.push_str(&format!("\nAction priority: {label}"));
            }
            if row.provider_conflict.is_some() {
                detail.push_str(&format!(
                    "\n{}",
                    crate::correlation::REVIEW_PROVIDER_CONFLICT
                ));
            } else {
                detail.push_str(&format!(
                    "\nPublisher-reported fix: {}",
                    literal(row.fixed_version.as_deref().unwrap_or("Unknown"), 75)
                ));
            }
            notice.add("Affected software", detail);
        }
        if sample.len() > 3 {
            notice.add(
                "Results preview",
                "Showing 3 findings. The saved assessment contains additional results.",
            );
        }
        let added = notice.sections.len() - start;
        notice.sections.rotate_right(added);
    }

    if has_matches {
        let action = if notice.heading.starts_with("Finding reopened") {
            "Check what changed in the deployment, restore the verified fix where applicable, and verify it again."
        } else if actionable().any(|row| row.provider_conflict.is_some()) {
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
    } else if triage.components == 0 {
        notice.add(
            "Recommended action",
            "Review the submitted inventory and rerun the assessment with eligible components.",
        );
    } else {
        notice.add("Recommended action", "Continue scheduled assessments and review the submitted inventory when software changes.");
    }
    if let Some(base) = base {
        if counts.critical > 0 {
            notice.links.push((
                "Review critical findings",
                grype_url(base, triage.target, triage.evaluation, true),
            ));
        }
        notice.links.push((
            "View complete assessment",
            grype_url(base, triage.target, triage.evaluation, false),
        ));
        if let Some(finding) = preview_finding {
            let mut url = grype_url(base, triage.target, triage.evaluation, false);
            url.query_pairs_mut()
                .append_pair("finding", &finding.to_string());
            notice.links.push(("Open first listed finding", url));
        }
    }
    notice
}
