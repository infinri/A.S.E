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
        .filter_map(package_identity)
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
        blocks.push(section(format!("*{}*", slack_link(&url, action))));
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
        ranked.sort_by_key(|(lead, group)| {
            let critical = group
                .iter()
                .filter(|row| row.severity == Severity::Critical)
                .count();
            (Reverse(lead.rank()), Reverse(critical), lead.index)
        });
        let mut displayed = BTreeSet::new();
        let mut ranked = ranked
            .into_iter()
            .map(|(lead, group)| {
                let repeat = package_identity(lead)
                    .is_some_and(|purl| !displayed.insert((lead.rank(), purl)));
                ((Reverse(lead.rank()), repeat), (lead, group))
            })
            .collect::<Vec<_>>();
        ranked.sort_by_key(|(rank, _)| *rank);
        let ranked = ranked
            .into_iter()
            .take(3)
            .map(|(_, group)| group)
            .collect::<Vec<_>>();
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
            let detail = if group.len() == 1 {
                format!(" · {}", literal(&lead.advisory, 128))
            } else {
                let critical = group
                    .iter()
                    .filter(|finding| finding.severity == Severity::Critical)
                    .count();
                let advisories = if ids.len() == 1 {
                    "advisory"
                } else {
                    "advisories"
                };
                format!(
                    " · {critical} critical · {} total matches · {} {advisories}",
                    group.len(),
                    ids.len()
                )
            };
            let mut row_fallback = row_title;
            row.push_str(&detail);
            row_fallback.push_str(&detail);
            let fixes = group
                .iter()
                .filter_map(|finding| finding.fix.as_deref())
                .collect::<BTreeSet<_>>();
            let fix_detail = if fixes.len() > 1 {
                Some(" · Reported fixes vary".to_owned())
            } else {
                lead.fix
                    .as_deref()
                    .filter(|fix| group.iter().all(|row| row.fix.as_deref() == Some(*fix)))
                    .map(|fix| format!(" · Reported fix {}", literal(fix, 100)))
            };
            if let Some(detail) = fix_detail {
                row.push_str(&detail);
                row_fallback.push_str(&detail);
            }
            if let Some(path) = lead.source.as_deref().filter(|path| paths[path].len() == 1) {
                let path: String = path.chars().take(220).collect();
                let code = path
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('`', "＇");
                row.push_str(&format!("\n`{code}`"));
                row_fallback.push_str(&format!("\n{path}"));
            }
            if ids.len() == 1
                && let Some(url) = &lead.advisory_url
            {
                row.push_str(&format!(" · <{url}|Advisory>"));
                row_fallback.push_str(&format!(" · Advisory: {url}"));
            }
            if let Some(base) = base {
                let (filter, evidence_label) = if group.len() == 1 {
                    ("finding", "Evidence")
                } else {
                    ("group", "Evidence (all severities)")
                };
                let url = evidence_url(base, target, evaluation, Some((filter, lead.index)));
                row.push_str(&format!(" · {}", slack_link(&url, evidence_label)));
                row_fallback.push_str(&format!(" · {evidence_label}: {url}"));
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
            let path: String = path.chars().take(220).collect();
            let detail = format!("Shared source for {packages}: {path}");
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
