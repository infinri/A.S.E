use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use packageurl::PackageUrl;
use reqwest::Url;
use serde_json::{Value, json};

use crate::finding_evidence::{Evidence, Finding, Severity};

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

fn section(text: String) -> Value {
    json!({"type":"section","text":{"type":"mrkdwn","text":text,"verbatim":true}})
}

pub(super) fn payload(
    evidence: &Evidence,
    base: Option<&Url>,
    target: i64,
    evaluation: i64,
    include_findings: bool,
) -> Value {
    let critical = evidence
        .counts
        .get(&Severity::Critical)
        .copied()
        .unwrap_or_default();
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
        .filter_map(|row| {
            let mut purl = row.purl.as_deref()?.parse::<PackageUrl>().ok()?;
            purl.without_version();
            Some(purl.to_string())
        })
        .collect::<BTreeSet<_>>()
        .len();
    let summary = Severity::LEVELS.into_iter().filter_map(|(severity, name)| {
        let count = evidence.counts.get(&severity)?;
        Some(if severity == Severity::Critical {
            format!("{count} critical matches ({advisories} advisories, {packages} identified packages)")
        } else {
            format!("{count} {name} {}", if *count == 1 { "match" } else { "matches" })
        })
    }).collect::<Vec<_>>().join(" · ");
    let summary = if summary.is_empty() {
        "No matches in saved evaluation".to_owned()
    } else {
        summary
    };
    let title = literal(&evidence.project, 145);
    let mut fallback = format!("{title}\n{summary}");
    let mut blocks = vec![
        json!({"type":"header","text":{"type":"plain_text","text":title}}),
        section(summary),
    ];
    if let Some(base) = base {
        let (action, filter) = if critical > 0 {
            ("Review all critical matches", Some(("critical", 1)))
        } else {
            ("Review evaluation", None)
        };
        let url = evidence_url(base, target, evaluation, filter);
        blocks.push(json!({"type":"actions","elements":[{"type":"button","text":{"type":"plain_text","text":action},"url":url.as_str(),"action_id":"review_saved_evaluation"}]}));
        fallback.push_str(&format!("\n{action}: {url}"));
    }

    if include_findings {
        let mut grouped = BTreeMap::<_, Vec<_>>::new();
        let mut groups = Vec::new();
        for row in &evidence.findings {
            if let Some(key) = row.group_key() {
                grouped.entry(key).or_default().push(row);
            } else if row.severity == Severity::Critical {
                groups.push(vec![row]);
            }
        }
        groups.extend(grouped.into_values());
        let mut ranked = groups
            .into_iter()
            .filter_map(|group| {
                let lead = group
                    .iter()
                    .copied()
                    .filter(|row| row.severity == Severity::Critical)
                    .max_by_key(|row| (row.rank(), Reverse(row.index)))?;
                Some((lead, group))
            })
            .collect::<Vec<_>>();
        ranked.sort_by_key(|(lead, _)| (Reverse(lead.rank()), lead.index));
        ranked.truncate(3);
        let mut paths = BTreeMap::<_, Vec<_>>::new();
        for (lead, _) in &ranked {
            if let Some(path) = lead.source.as_deref() {
                paths.entry(path).or_default().push(lead);
            }
        }
        for (lead, group) in &ranked {
            let row_title = label(lead);
            let mut row = format!("*{row_title}*");
            let ids = group
                .iter()
                .map(|row| (&row.namespace, &row.advisory))
                .collect::<BTreeSet<_>>();
            let detail = if ids.len() == 1 {
                if group.len() == 1 {
                    format!(" · {}", literal(&lead.advisory, 128))
                } else {
                    format!(
                        " · {} · {} matches",
                        literal(&lead.advisory, 128),
                        group.len()
                    )
                }
            } else {
                format!(" · {} advisories · {} matches", ids.len(), group.len())
            };
            let mut row_fallback = row_title;
            row.push_str(&detail);
            row_fallback.push_str(&detail);
            if let Some(fix) = lead
                .fix
                .as_deref()
                .filter(|fix| group.iter().all(|row| row.fix.as_deref() == Some(*fix)))
            {
                let detail = format!(" · Reported fix {}", literal(fix, 100));
                row.push_str(&detail);
                row_fallback.push_str(&detail);
            }
            if let Some(path) = lead.source.as_deref().filter(|path| paths[path].len() == 1) {
                let path = literal(path, 220);
                row.push_str(&format!("\n{path}"));
                row_fallback.push_str(&format!("\n{path}"));
            }
            if ids.len() == 1
                && let Some(url) = &lead.advisory_url
            {
                row.push_str(&format!(" · <{url}|Advisory>"));
                row_fallback.push_str(&format!(" · Advisory: {url}"));
            }
            if let Some(base) = base {
                let filter = if group.len() == 1 { "finding" } else { "group" };
                let url = evidence_url(base, target, evaluation, Some((filter, lead.index)));
                let slack_url = url.as_str().replace('|', "%7C");
                row.push_str(&format!(" · <{slack_url}|Evidence>"));
                row_fallback.push_str(&format!(" · Evidence: {url}"));
            }
            blocks.push(section(row));
            fallback.push_str(&format!("\n{row_fallback}"));
        }
        for (path, rows) in paths.into_iter().filter(|(_, rows)| rows.len() > 1) {
            let packages = rows
                .into_iter()
                .map(|row| label(row))
                .collect::<Vec<_>>()
                .join(", ");
            let detail = format!("Shared source for {packages}: {}", literal(path, 220));
            blocks.push(json!({"type":"context","elements":[{"type":"plain_text","text":detail}]}));
            fallback.push_str(&format!("\n{detail}"));
        }
    }
    let footer = format!("Scan #{} · Evaluation #{evaluation}", evidence.scan);
    blocks.push(json!({"type":"context","elements":[{"type":"plain_text","text":footer}]}));
    fallback.push_str(&format!("\n{footer}"));
    json!({"text":fallback,"blocks":blocks,"unfurl_links":false,"unfurl_media":false})
}

fn label(row: &Finding) -> String {
    let package = literal(&row.package, 110);
    if row.version.is_empty() {
        package
    } else {
        format!("{package} {}", literal(&row.version, 75))
    }
}
