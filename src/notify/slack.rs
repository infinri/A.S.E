use std::collections::BTreeSet;

use packageurl::PackageUrl;
use reqwest::Url;
use serde_json::{Value, json};

use crate::{
    finding_evidence::{self, Evidence, Finding, Severity},
    store::advisory::AdvisoryStore,
};

pub(super) fn dashboard_base(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    (value.len() <= 512
        && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && matches!(url.query(), None | Some("sso=1"))
        && !value.chars().any(char::is_control))
    .then_some(url)
}

fn evidence_url(base: &Url, target: i64, evaluation: i64, filter: Option<(&str, usize)>) -> Url {
    let mut url = base.clone();
    url.set_query(None);
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("target", &target.to_string())
            .append_pair("evaluation", &evaluation.to_string());
        if let Some((field, index)) = filter {
            query.append_pair(field, &index.to_string());
        }
    }
    url
}

fn literal(text: &str, limit: usize) -> String {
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

fn package_identity(row: &Finding) -> Option<String> {
    let mut purl = row.purl.as_deref()?.parse::<PackageUrl>().ok()?;
    purl.without_version();
    Some(purl.to_string())
}

fn slack_link(url: &Url, label: &str) -> String {
    let url = url.as_str().replace('|', "%7C");
    format!("<{url}|{label}>")
}

fn section(text: String) -> Value {
    json!({"type":"section","text":{"type":"mrkdwn","text":text,"verbatim":true}})
}

fn advisory_label(count: usize) -> &'static str {
    if count == 1 { "advisory" } else { "advisories" }
}

pub(super) async fn assessment_change(
    store: AdvisoryStore<'_>,
    evidence: &Evidence,
    target: i64,
    evaluation: i64,
) -> String {
    let unavailable = "Comparison with the previous assessment is unavailable.";
    let Some(current) = evidence.advisory_ids() else {
        return unavailable.to_owned();
    };
    let previous = match store
        .previous_comparable_evaluation(target, evaluation)
        .await
    {
        Ok(Some(id)) => finding_evidence::load(store, target, id).await,
        Ok(None) => return "First comparable assessment for this project.".to_owned(),
        Err(_) => return unavailable.to_owned(),
    };
    let Ok(Some(previous)) = previous else {
        return unavailable.to_owned();
    };
    let Some(previous) = previous.advisory_ids() else {
        return unavailable.to_owned();
    };
    let new = current.difference(&previous).count();
    let known = current.len() - new;
    format!(
        "Compared with the previous assessment\n{new} newly detected security {} · {known} previously reported {} still present",
        advisory_label(new),
        advisory_label(known),
    )
}

pub(super) fn payload(
    evidence: &Evidence,
    base: Option<&Url>,
    target: i64,
    evaluation: i64,
    change: &str,
) -> Value {
    let count = |severity| evidence.counts.get(&severity).copied().unwrap_or_default();
    let critical = count(Severity::Critical);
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
            let count = count(severity);
            (count > 0).then(|| (indicator, format!("{count} {label}")))
        })
        .collect();
    let has_matches = !summaries.is_empty();
    let urgent = critical > 0 || evidence.findings.iter().any(|row| row.priority.is_some());
    let (indicator, status) = if urgent {
        ("🔴", "Prompt technical review recommended")
    } else if has_matches {
        (summaries[0].0, "Technical review recommended")
    } else {
        ("⚪", "No vulnerability matches in this assessment")
    };

    let title = format!("Security update: {}", literal(&evidence.project, 133));
    let mut fallback = format!("{title}\n{status}");
    let mut blocks = vec![
        json!({"type":"header","text":{"type":"plain_text","text":title}}),
        section(format!("{indicator} *{status}*")),
    ];
    if has_matches {
        let scope = "A.S.E. found known vulnerabilities in software dependencies associated with this project. Your live systems may be affected if they use the vulnerable software.";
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
        blocks.push(section(format!(
            "{scope}\n\n*Security findings (matches)*\n{colored}"
        )));
        fallback.push_str(&format!("\n{scope}\nSecurity findings (matches)\n{plain}"));
    }

    blocks.push(section(format!("*What changed*\n{change}")));
    fallback.push_str(&format!("\nWhat changed\n{change}"));

    if critical > 0 {
        let critical_rows = evidence
            .findings
            .iter()
            .filter(|row| row.severity == Severity::Critical);
        let advisories = critical_rows
            .clone()
            .map(|row| (&row.namespace, &row.advisory))
            .collect::<BTreeSet<_>>()
            .len();
        let packages = critical_rows
            .filter_map(package_identity)
            .collect::<BTreeSet<_>>()
            .len();
        if advisories > 0 {
            let mut attention = format!(
                "{advisories} critical security {}",
                advisory_label(advisories)
            );
            if packages > 0 {
                let package_label = if packages == 1 { "package" } else { "packages" };
                attention.push_str(&format!(
                    " across {packages} identified software {package_label}"
                ));
            }
            attention.push('.');
            blocks.push(section(format!("*What needs attention*\n{attention}")));
            fallback.push_str(&format!("\nWhat needs attention\n{attention}"));
        }
    }

    if has_matches {
        let action = if critical > 0 {
            "Ask your developer or technology provider to review critical findings and apply applicable updates."
        } else {
            "Ask your developer or technology provider to review the findings and apply applicable updates."
        };
        blocks.push(section(format!("*Recommended action*\n{action}")));
        fallback.push_str(&format!("\nRecommended action\n{action}"));
    }

    if let Some(base) = base {
        let mut links = Vec::new();
        if critical > 0 {
            let url = evidence_url(base, target, evaluation, Some(("critical", 1)));
            let label = "Review critical findings";
            links.push(slack_link(&url, label));
        }
        let url = evidence_url(base, target, evaluation, None);
        let label = "View technical report";
        links.push(slack_link(&url, label));
        let links = links.join(" · ");
        fallback.push_str(&format!("\n{links}"));
        blocks.push(section(links));
    }

    let footer = "Monitored by A.S.E. · Engineered by Infinri";
    blocks.push(json!({"type":"context","elements":[{"type":"plain_text","text":footer}]}));
    fallback.push_str(&format!("\n{footer}"));
    json!({"text":fallback,"blocks":blocks,"unfurl_links":false,"unfurl_media":false})
}
