use reqwest::Url;
use serde_json::{Value, json};

use super::{DeliveryLease, NotificationKind, notification_priority};
use crate::store::notifications::{Change, Reason};

pub(super) const BRAND: &str = "A.S.E. by Infinri";

pub(super) fn grype_url(base: &Url, target: i64, evaluation: i64, critical: bool) -> Url {
    let mut url = base.clone();
    let mut query = url.query_pairs_mut();
    query
        .append_pair("target", &target.to_string())
        .append_pair("evaluation", &evaluation.to_string());
    if critical {
        query
            .append_pair("critical", "1")
            .append_pair("review", "1");
    }
    drop(query);
    url
}

#[derive(Clone, Copy)]
pub(super) enum Tone {
    Neutral,
    Information,
    Success,
    Warning,
    Danger,
}

impl Tone {
    pub(super) fn color(self) -> &'static str {
        match self {
            Self::Neutral => "#DED0B8",
            Self::Information => "#60A5FA",
            Self::Success => "#35D07F",
            Self::Warning => "#F2B84B",
            Self::Danger => "#F87171",
        }
    }

    fn teams_color(self) -> &'static str {
        match self {
            Self::Neutral => "default",
            Self::Information => "accent",
            Self::Success => "good",
            Self::Warning => "warning",
            Self::Danger => "attention",
        }
    }
}

pub(super) struct Notice {
    pub heading: &'static str,
    pub tone: Tone,
    pub scope: String,
    pub fields: Vec<(&'static str, String)>,
    pub sections: Vec<(&'static str, String)>,
    pub links: Vec<(&'static str, Url)>,
    pub provenance: Option<String>,
    pub assessment_followup: Option<&'static str>,
}

impl Notice {
    pub(super) fn new(heading: &'static str, tone: Tone, scope: String) -> Self {
        Self {
            heading,
            tone,
            scope,
            fields: Vec::new(),
            sections: Vec::new(),
            links: Vec::new(),
            provenance: None,
            assessment_followup: None,
        }
    }

    pub(super) fn for_lease(lease: &DeliveryLease, kind: NotificationKind, grype: bool) -> Self {
        let target = lease.target_id;
        let evaluation = lease.evaluation_id;
        let (heading, tone, scope) = match kind {
            NotificationKind::Advisory => {
                let (heading, tone) = match notification_priority(lease) {
                    Some("P0") => ("P0 · Immediate action required", Tone::Danger),
                    Some("P1") => ("P1 · High-priority security review", Tone::Warning),
                    _ if grype => ("Vulnerability assessment summary", Tone::Neutral),
                    _ => ("Security assessment recorded", Tone::Information),
                };
                (
                    heading,
                    tone,
                    format!("Target #{target} · Assessment #{evaluation}"),
                )
            }
            NotificationKind::VerifiedRemediation => (
                "Security remediation verified",
                Tone::Success,
                format!(
                    "Target #{target} · Remediation #{} · Assessment #{evaluation}",
                    lease.remediation_id.unwrap_or_default()
                ),
            ),
            NotificationKind::PackageBehavior => (
                "Package behavior review",
                Tone::Warning,
                format!("Target #{target} · Behavior evidence #{evaluation}"),
            ),
        };
        Self::new(heading, tone, scope)
    }

    pub(super) fn add(&mut self, label: &'static str, detail: impl Into<String>) {
        let mut detail = detail.into();
        if let Some((end, _)) = detail.char_indices().nth(1800) {
            detail.truncate(end);
            detail.push('…');
        }
        if !detail.is_empty() {
            self.sections.push((label, detail));
        }
    }

    pub(super) fn assessment_provenance(&mut self, provider: &str, at: i64) {
        let provider = match provider {
            "OSV" => "OSV",
            crate::grype::NAME => "Grype",
            _ => "Provider unknown",
        };
        let time = chrono::DateTime::from_timestamp(at, 0)
            .map(|time| time.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_else(|| "Assessment time unavailable".to_owned());
        self.provenance = Some(format!("{provider} · {time}"));
    }

    pub(super) fn outcome(&mut self, kind: NotificationKind) {
        match kind {
            NotificationKind::Advisory => {}
            NotificationKind::VerifiedRemediation => self.add(
                "Verification",
                "A follow-up assessment verified resolution within the assessed deployment scope.",
            ),
            NotificationKind::PackageBehavior => self.add(
                "Review status",
                "A provider flagged this release for investigation. Malicious activity remains unconfirmed.",
            ),
        }
    }

    pub(super) fn delivery_next_step(
        &mut self,
        kind: NotificationKind,
        priority: Option<i64>,
        changes: Option<&[Change]>,
    ) {
        let action = match kind {
            NotificationKind::Advisory
                if changes.is_some_and(|changes| {
                    changes
                        .iter()
                        .any(|change| change.reasons.contains(&Reason::Reopened))
                }) =>
            {
                "Check what changed in the deployment, restore the verified fix where applicable, and verify it again."
            }
            NotificationKind::Advisory
                if priority.is_some() && matches!(self.tone, Tone::Information) =>
            {
                "Open the saved assessment and reconcile the recorded priority with its coverage and matches."
            }
            NotificationKind::Advisory => match priority {
                Some(2) => {
                    "Investigate the qualifying evidence immediately. Verify deployment exposure and apply an applicable publisher-reported fix when available."
                }
                Some(1) => {
                    "Review the qualifying evidence, then plan remediation based on exposure and available fixes."
                }
                _ => {
                    self.assessment_followup.unwrap_or("Review the assessment coverage and address findings that apply to the deployment.")
                }
            },
            NotificationKind::VerifiedRemediation => {
                "Continue scheduled monitoring for recurrence."
            }
            NotificationKind::PackageBehavior => {
                "Verify the package origin and review the provider evidence before deciding on remediation."
            }
        };
        self.add("Recommended action", action);
    }

    pub(super) fn link_record(
        &mut self,
        base: &Url,
        lease: &DeliveryLease,
        kind: NotificationKind,
        grype: bool,
        occurrence: Option<i64>,
    ) {
        let target = lease.target_id;
        let evaluation = lease.evaluation_id;
        let mut url = base.clone();
        let (label, route) = match kind {
            NotificationKind::Advisory if grype => {
                self.links.push((
                    "View technical report",
                    grype_url(base, target, evaluation, false),
                ));
                return;
            }
            NotificationKind::Advisory => (
                match lease.urgent_priority {
                    Some(2) => "Investigate priority findings",
                    Some(1) => "Review high-priority findings",
                    _ => "View assessment report",
                },
                format!("evidence?target={target}&evaluation={evaluation}"),
            ),
            NotificationKind::VerifiedRemediation => {
                let Some(occurrence) = occurrence else { return };
                let Some(verification) = lease.remediation_id else {
                    return;
                };
                (
                    "View verification evidence",
                    format!(
                        "remediation?target={target}&occurrence={occurrence}&verification={verification}"
                    ),
                )
            }
            NotificationKind::PackageBehavior => (
                "View package behavior evidence",
                format!("evidence?behavior={evaluation}"),
            ),
        };
        url.set_fragment(Some(&route));
        self.links.push((label, url));
    }

    pub(super) fn footer(&self) -> String {
        match &self.provenance {
            Some(provenance) => format!("{provenance} · {BRAND}"),
            None => BRAND.to_owned(),
        }
    }

    pub(super) fn plain(&self) -> String {
        let mut text = self.heading.to_owned();
        if !self.scope.is_empty() {
            text.push_str(&format!("\n{}", self.scope));
        }
        for (label, value) in &self.fields {
            text.push_str(&format!("\n{label}: {value}"));
        }
        for (label, detail) in &self.sections {
            text.push_str(&format!("\n\n{label}\n{detail}"));
        }
        for (label, url) in &self.links {
            text.push_str(&format!("\n\n{label}\n{url}"));
        }
        text.push_str(&format!("\n\n{}", self.footer()));
        text
    }

    pub(super) fn teams(&self) -> Value {
        let mut body = vec![
            json!({
                "type": "TextBlock", "text": self.heading, "weight": "bolder",
                "size": "medium", "color": self.tone.teams_color(), "wrap": true
            }),
            json!({"type": "TextBlock", "text": self.scope, "wrap": true}),
        ];
        if !self.fields.is_empty() {
            body.push(
                json!({"type":"FactSet","facts": self.fields.iter().map(|(title, value)|
                json!({"title": title, "value": teams_literal(value)})).collect::<Vec<_>>() }),
            );
        }
        for (label, detail) in &self.sections {
            body.push(json!({
                "type": "TextBlock", "text": label, "weight": "bolder", "wrap": true
            }));
            body.push(json!({
                "type": "TextBlock", "text": teams_literal(detail), "spacing": "none", "wrap": true
            }));
        }
        body.push(json!({
            "type": "TextBlock", "text": self.footer(), "isSubtle": true, "wrap": true
        }));
        let mut card = json!({
            "type": "AdaptiveCard",
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "version": "1.0",
            "body": body
        });
        if !self.links.is_empty() {
            card["actions"] = json!(
                self.links
                    .iter()
                    .map(|(title, url)| {
                        json!({"type": "Action.OpenUrl", "title": title, "url": url.as_str()})
                    })
                    .collect::<Vec<_>>()
            );
        }
        json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": card
            }]
        })
    }
}

fn teams_literal(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '<' => '‹',
            '>' => '›',
            '[' => '［',
            ']' => '］',
            '*' => '＊',
            '_' => '＿',
            '`' => '＇',
            c => c,
        })
        .collect()
}
