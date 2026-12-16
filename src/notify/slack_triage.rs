use std::collections::{BTreeMap, BTreeSet};

use reqwest::Url;
use serde_json::{Value, json};

use packageurl::PackageUrl;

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

fn evidence_url(base: &Url, triage: &Triage, critical: bool) -> Url {
    let mut url = base.clone();
    let mut query = url.query_pairs_mut();
    query
        .append_pair("target", &triage.target.to_string())
        .append_pair("evaluation", &triage.evaluation.to_string());
    if critical {
        query
            .append_pair("critical", "1")
            .append_pair("review", "1");
    }
    drop(query);
    url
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

pub(super) async fn other_payload(
    store: AdvisoryStore<'_>,
    lease: &DeliveryLease,
    kind: NotificationKind,
    base: Option<&Url>,
    changes: Option<&[Change]>,
) -> anyhow::Result<Value> {
    let projects = store.portfolio_projects(Some(&[lease.target_id])).await?;
    let project = projects.first().map_or_else(
        || "Project".to_owned(),
        |project| crate::grype_triage::project_name(&project.name),
    );
    let title = format!("Security update: {}", literal(&project, 133));
    let (status, change, action, route, label) = match kind {
        NotificationKind::Advisory => {
            let status = match lease.urgent_priority {
                Some(2..) => "Immediate technical review recommended",
                Some(_) => "Prompt technical review recommended",
                None => "Security assessment available for review",
            };
            let change = match changes {
                Some(changes) => osv_change(store, lease, changes).await?,
                None => "A security assessment is ready to review.".to_owned(),
            };
            let action = if changes.is_some_and(|changes| changes.iter().any(|change| change.reasons.contains(&Reason::Reopened))) {
                "Check what changed in the deployment, restore the verified fix where applicable, and verify it again."
            } else if lease.urgent_priority.is_some() {
                "Ask your technology team to review the priority findings and their evidence, then apply verified updates where appropriate."
            } else {
                "Review the assessment coverage and evidence with your technology team to determine whether action is needed."
            };
            (status, change, action, format!("evidence?target={}&evaluation={}", lease.target_id, lease.evaluation_id), "View technical report")
        }
        NotificationKind::VerifiedRemediation => {
            let proof = store.notification_remediation(lease).await?;
            ("Verified remediation", "A follow-up assessment verified that the previously affected deployment now uses a fixed version.".to_owned(),
             "Continue monitoring for recurrence.", format!("remediation?target={}&occurrence={}", lease.target_id, proof.occurrence), "View verification evidence")
        }
        NotificationKind::PackageBehavior => (
            "Package behavior needs review",
            "A package associated with this project's deployed inventory showed behavior that warrants investigation.".to_owned(),
            "Ask your technology team to verify the package origin and behavior before deciding on remediation.",
            format!("evidence?behavior={}", lease.evaluation_id), "View package behavior evidence"),
    };
    let footer = "Monitored by A.S.E. · Engineered by Infinri";
    let mut blocks = vec![
        json!({"type":"header","text":{"type":"plain_text","text":title}}),
        section(format!("*{status}*")),
        section(format!("*What changed*\n{change}")),
        section(format!("*Recommended action*\n{action}")),
    ];
    let mut fallback =
        format!("{title}\n{status}\nWhat changed\n{change}\nRecommended action\n{action}");
    if let Some(mut url) = base.cloned() {
        url.set_fragment(Some(&route));
        let evidence = link(url.as_str(), label);
        blocks.push(section(evidence.clone()));
        fallback.push_str(&format!("\n{evidence}"));
    }
    blocks.push(json!({"type":"context","elements":[{"type":"plain_text","text":footer}]}));
    fallback.push_str(&format!("\n{footer}"));
    Ok(json!({"text":fallback,"blocks":blocks,"unfurl_links":false,"unfurl_media":false}))
}

async fn osv_change(
    store: AdvisoryStore<'_>,
    lease: &DeliveryLease,
    changes: &[Change],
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
        let current = saved_osv_report(store, lease.target_id, lease.evaluation_id).await?;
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
    Ok(match store.notification_scan(target, evaluation).await? {
        Some((_, _, _, Some(report), _)) => serde_json::from_slice(&report)?,
        _ => Value::Null,
    })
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
    let levels = [
        (Severity::Critical, "🔴", "critical"),
        (Severity::High, "🟠", "high"),
        (Severity::Medium, "🟡", "medium"),
        (Severity::Low, "🔵", "low"),
        (Severity::Negligible, "⚪", "negligible"),
        (Severity::Unknown, "⚪", "unknown"),
    ];
    let summaries: Vec<_> = levels
        .into_iter()
        .filter_map(|(severity, indicator, label)| {
            let count = counts.count(severity);
            (count > 0).then(|| (indicator, format!("{count} {label}")))
        })
        .collect();
    let has_matches = !summaries.is_empty();
    let urgent = actionable().any(|row| {
        (row.severity == Severity::Critical
            && row.applicability != Applicability::DevelopmentOrBuild)
            || row
                .priority
                .as_ref()
                .and_then(crate::priority::Priority::urgent_rank)
                .is_some()
    });
    let (indicator, status) = if urgent {
        ("🔴", "Prompt technical review recommended")
    } else if let Some((indicator, _)) = summaries.first() {
        (*indicator, "Technical review recommended")
    } else if scope[2] > 0 {
        ("⚪", "Test fixture findings recorded for review")
    } else {
        ("⚪", "No vulnerability matches in this assessment")
    };

    let title = format!("Security update: {}", literal(&triage.project, 133));
    let mut fallback = format!("{title}\n{status}");
    let mut blocks = vec![
        json!({"type":"header","text":{"type":"plain_text","text":title}}),
        section(format!("{indicator} *{status}*")),
    ];
    let mut add = |display: String, plain: String| {
        blocks.push(section(display));
        fallback.push_str(&format!("\n{plain}"));
    };
    if has_matches || scope[2] > 0 {
        let coverage = "A.S.E. found known vulnerabilities in software dependencies associated with this project. Production exposure requires deployment evidence.";
        let colored = summaries
            .iter()
            .map(|(indicator, label)| format!("{indicator} {label}"))
            .collect::<Vec<_>>()
            .join(" · ");
        let plain = summaries
            .iter()
            .map(|(_, label)| label.as_str())
            .collect::<Vec<_>>()
            .join(" · ");
        let scope = [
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
        let heading = if colored.is_empty() {
            String::new()
        } else {
            format!("\n\n*Security findings (matches)*\n{colored}")
        };
        let plain_heading = if plain.is_empty() {
            String::new()
        } else {
            format!("\nSecurity findings (matches)\n{plain}")
        };
        add(
            format!("{coverage}{heading}\n\n*Evidence by dependency use*\n{scope}"),
            format!("{coverage}{plain_heading}\nEvidence by dependency use\n{scope}"),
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
    add(
        format!("*What changed*\n{change}"),
        format!("What changed\n{change}"),
    );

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
        add(
            format!("*What needs attention*\n{attention}"),
            format!("What needs attention\n{attention}"),
        );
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
        add(
            format!("*Recommended action*\n{action}"),
            format!("Recommended action\n{action}"),
        );
    }

    if let Some(base) = base {
        let mut links = Vec::new();
        if counts.critical > 0 {
            links.push(link(
                evidence_url(base, triage, true).as_str(),
                "Review critical findings",
            ));
        }
        links.push(link(
            evidence_url(base, triage, false).as_str(),
            "View technical report",
        ));
        let links = links.join(" · ");
        add(links.clone(), links);
    }
    let footer = "Monitored by A.S.E. · Engineered by Infinri";
    blocks.push(json!({"type":"context","elements":[{"type":"plain_text","text":footer}]}));
    fallback.push_str(&format!("\n{footer}"));
    json!({"text":fallback,"blocks":blocks,"unfurl_links":false,"unfurl_media":false})
}
