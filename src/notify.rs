mod context;
mod email;
mod presentation;
mod slack_triage;

use std::collections::{BTreeMap, VecDeque};

use self::context::{FindingSample, finding_text};
use self::presentation::Notice;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::input::retry_after;
use crate::store::{
    advisory::AdvisoryStore,
    notifications::{
        Change, DeliveryLease, DeliveryOutcome, MAX_DESTINATIONS, NotificationKind, Reason,
        is_destination_name,
    },
};

pub(crate) use email::EmailRelay;

pub(crate) const SLACK_WEBHOOK_HOST: &str = "hooks.slack.com";
pub(crate) const GOVSLACK_WEBHOOK_HOST: &str = "hooks.slack-gov.com";

pub(crate) fn is_slack_dashboard_root(value: &str) -> bool {
    slack_triage::dashboard_base(value).is_some_and(|url| {
        url.path() == "/"
            && !matches!(
                url.host_str(),
                Some(SLACK_WEBHOOK_HOST | GOVSLACK_WEBHOOK_HOST)
            )
    })
}

enum HttpProvider {
    Webhook,
    Slack,
    Teams,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "provider", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Destination {
    Webhook(HttpDestination),
    Slack(HttpDestination),
    Teams(HttpDestination),
    Email(email::EmailDestination),
}

pub(crate) fn recovery_email(
    destinations: &BTreeMap<String, Destination>,
    selected: Option<&str>,
) -> Result<Option<EmailRelay>> {
    if let Some(name) = selected {
        let Some(Destination::Email(destination)) = destinations.get(name) else {
            anyhow::bail!("ASE_RECOVERY_SMTP_DESTINATION must name an email destination");
        };
        return destination.prepare_relay().map(Some);
    }
    let mut email = destinations
        .values()
        .filter_map(|destination| match destination {
            Destination::Email(email) => Some(email),
            _ => None,
        });
    let Some(destination) = email.next() else {
        return Ok(None);
    };
    ensure!(
        email.next().is_none(),
        "set ASE_RECOVERY_SMTP_DESTINATION to choose among multiple email destinations"
    );
    destination.prepare_relay().map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpDestination {
    endpoint_env: String,
    allowed_host: String,
    #[serde(default)]
    include_findings: bool,
    dashboard_base_url: Option<String>,
}

enum PreparedDestination {
    Http(Client, HttpProvider, Url, bool, Option<Url>),
    Email(Box<email::PreparedEmail>),
}

impl Destination {
    pub(crate) fn provider_name(&self) -> &'static str {
        match self {
            Self::Webhook(_) => "webhook",
            Self::Slack(_) => "slack",
            Self::Teams(_) => "teams",
            Self::Email(_) => "email",
        }
    }

    pub(crate) fn dashboard_links_enabled(&self) -> bool {
        matches!(self, Self::Slack(destination) | Self::Teams(destination) if destination.dashboard_base_url.is_some())
    }

    pub(crate) fn finding_details_enabled(&self) -> bool {
        matches!(self, Self::Webhook(destination) | Self::Teams(destination) if destination.include_findings)
    }

    pub(crate) fn validate_dashboard_base(&self) -> Result<()> {
        if let Self::Slack(destination) | Self::Webhook(destination) | Self::Teams(destination) =
            self
            && let Some(base) = &destination.dashboard_base_url
        {
            ensure!(
                matches!(self, Self::Slack(_) | Self::Teams(_))
                    && slack_triage::dashboard_base(base).is_some(),
                "Slack or Teams dashboard_base_url requires HTTPS or loopback HTTP, without credentials or a fragment"
            );
        }
        Ok(())
    }

    fn prepare(
        &self,
        http_client: &mut Option<Result<Client, reqwest::Error>>,
    ) -> Result<PreparedDestination> {
        let (provider, destination) = match self {
            Self::Webhook(destination) => (HttpProvider::Webhook, destination),
            Self::Slack(destination) => (HttpProvider::Slack, destination),
            Self::Teams(destination) => (HttpProvider::Teams, destination),
            Self::Email(destination) => {
                return Ok(PreparedDestination::Email(Box::new(destination.prepare()?)));
            }
        };
        let secret = read_env(&destination.endpoint_env)?;
        let endpoint = destination.validate(&provider, &secret)?;
        let client = http_client
            .get_or_insert_with(|| crate::input::https_client(Duration::from_secs(30)).build());
        let client = client
            .as_ref()
            .map_err(|_| anyhow::anyhow!("could not initialize the notification HTTPS client"))?;
        Ok(PreparedDestination::Http(
            client.clone(),
            provider,
            endpoint,
            destination.include_findings,
            destination
                .dashboard_base_url
                .as_deref()
                .and_then(slack_triage::dashboard_base),
        ))
    }
}

pub(crate) fn is_notification_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn read_env(name: &str) -> Result<String> {
    ensure!(
        is_notification_env_name(name),
        "invalid notification environment variable name"
    );
    std::env::var(name)
        .map_err(|_| anyhow::anyhow!("notification environment variable is unavailable"))
}

impl HttpDestination {
    fn validate(&self, provider: &HttpProvider, secret: &str) -> Result<Url> {
        ensure!(
            secret.len() <= 4096 && !secret.chars().any(char::is_control),
            "invalid notification endpoint"
        );
        let endpoint =
            Url::parse(secret).map_err(|_| anyhow::anyhow!("invalid notification endpoint"))?;
        ensure!(
            endpoint.scheme() == "https"
                && endpoint.port_or_known_default() == Some(443)
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.fragment().is_none()
                && self.allowed_host.contains('.')
                && self.allowed_host.len() <= 253
                && endpoint.domain() == Some(self.allowed_host.as_str()),
            "notification endpoint is outside its approved HTTPS host"
        );
        if matches!(provider, HttpProvider::Slack) {
            ensure!(
                matches!(
                    self.allowed_host.as_str(),
                    SLACK_WEBHOOK_HOST | GOVSLACK_WEBHOOK_HOST
                ),
                "Slack destination must use a Slack incoming webhook host"
            );
        }
        Ok(endpoint)
    }
}

fn notification_priority(lease: &DeliveryLease) -> Option<&'static str> {
    match lease.urgent_priority {
        Some(2) => Some("P0"),
        Some(1) => Some("P1"),
        _ => None,
    }
}

fn change_summary(changes: &[Change]) -> BTreeMap<Reason, usize> {
    let mut counts = BTreeMap::new();
    for change in changes {
        for reason in &change.reasons {
            *counts.entry(*reason).or_insert(0) += 1;
        }
    }
    counts
}

fn change_text(counts: &BTreeMap<Reason, usize>) -> String {
    counts
        .iter()
        .map(|(reason, count)| {
            let label = match reason {
                Reason::Discovered => "newly reported",
                Reason::SeverityChanged => "severity changed",
                Reason::FixAvailable => "new fix available",
                Reason::PriorityEscalated => "priority escalated",
                Reason::Reopened => "reopened after verified remediation",
            };
            format!("{count} {label}")
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn webhook_payload(lease: &DeliveryLease, kind: NotificationKind) -> Value {
    let mut payload = match kind {
        NotificationKind::Advisory => json!({
            "type": "ase.evaluation.saved",
            "schema_version": 1,
            "target_id": lease.target_id,
            "evaluation_id": lease.evaluation_id,
        }),
        NotificationKind::VerifiedRemediation => json!({
            "type": "ase.remediation.verified",
            "schema_version": 1,
            "target_id": lease.target_id,
            "evaluation_id": lease.evaluation_id,
            "remediation_id": lease.remediation_id,
        }),
        NotificationKind::PackageBehavior => json!({
            "type": "ase.package_behavior.review",
            "schema_version": 1,
            "target_id": lease.target_id,
            "evidence_id": lease.evaluation_id,
            "maliciousness": "unconfirmed",
        }),
    };
    if let Some(priority) = notification_priority(lease) {
        payload["priority"] = json!(priority);
    }
    payload
}

async fn restricted_notice(
    store: AdvisoryStore<'_>,
    lease: &DeliveryLease,
    kind: NotificationKind,
    summary: Option<&BTreeMap<Reason, usize>>,
) -> (Notice, bool) {
    let assessment = if matches!(kind, NotificationKind::Advisory) {
        store
            .notification_assessment(lease.target_id, lease.evaluation_id, false)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let grype = assessment
        .as_ref()
        .is_some_and(|item| item.provider == crate::grype::NAME);
    let mut notice = Notice::for_lease(lease, kind, grype);
    if let Some(assessment) = assessment {
        notice.assessment_provenance(&assessment.provider, assessment.evaluated_at);
    }
    notice.outcome(kind, lease.urgent_priority);
    if let Some(summary) = summary {
        notice.add("What changed", change_text(summary));
    }
    (notice, grype)
}

#[derive(Subcommand)]
pub enum NotifyCommand {
    /// Explicitly enqueue a saved evaluation for configured destinations.
    Enqueue {
        #[arg(long)]
        evaluation: i64,
        #[arg(long, required = true, action = clap::ArgAction::Append)]
        destination: Vec<String>,
    },
    /// Show persisted per-destination status for an evaluation.
    Status {
        #[arg(long)]
        evaluation: i64,
    },
    /// Send due deliveries to the explicitly selected destinations.
    Deliver {
        #[arg(long, required = true, action = clap::ArgAction::Append)]
        destination: Vec<String>,
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=16))]
        max_jobs: u8,
        #[arg(long)]
        allow_notification_delivery: bool,
    },
}

pub(crate) async fn enqueue(
    store: AdvisoryStore<'_>,
    configured: &BTreeMap<String, Destination>,
    evaluation: i64,
    names: Vec<String>,
) -> Result<Value> {
    for name in &names {
        ensure!(
            is_destination_name(name) && configured.contains_key(name),
            "unknown notification destination"
        );
    }
    let ids = store
        .enqueue_notification(evaluation, &names, crate::runtime::unix_seconds()?)
        .await?;
    Ok(json!({ "evaluation_id": evaluation, "delivery_ids": ids }))
}

#[derive(Serialize)]
pub struct DeliverySummary {
    blocked_destinations: Vec<String>,
    attempts: Vec<DeliveryAttempt>,
}

impl DeliverySummary {
    pub(crate) fn attempt_count(&self) -> usize {
        self.attempts.len()
    }

    pub fn clean(&self) -> bool {
        self.blocked_destinations.is_empty()
            && self
                .attempts
                .iter()
                .all(|attempt| attempt.status == "delivered")
    }
}

#[derive(Serialize)]
struct DeliveryAttempt {
    kind: NotificationKind,
    target_id: i64,
    attempt: i32,
    id: i64,
    destination: String,
    status: &'static str,
}

pub(crate) async fn deliver(
    store: AdvisoryStore<'_>,
    config: &crate::Config,
    names: &[String],
    limit: u8,
) -> Result<DeliverySummary> {
    ensure!(
        names.len() <= MAX_DESTINATIONS,
        "at most {MAX_DESTINATIONS} destinations may be selected"
    );
    let mut http_client = None;
    let mut blocked_destinations = Vec::new();
    let mut endpoints = BTreeMap::new();
    for name in names {
        ensure!(
            is_destination_name(name),
            "invalid notification destination name"
        );
        if endpoints.contains_key(name.as_str()) || blocked_destinations.contains(name) {
            continue;
        }
        let destination = config.notifications.get(name);
        match destination.and_then(|destination| destination.prepare(&mut http_client).ok()) {
            Some(endpoint) => {
                endpoints.insert(name.as_str(), endpoint);
            }
            None => blocked_destinations.push(name.clone()),
        }
    }

    let allowed = endpoints
        .keys()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    let routes =
        crate::store::package_behavior::authorized_routes(&allowed, &config.notification_routes);
    let mut sample = FindingSample::default();
    let mut attempts = Vec::new();
    // Rotate after a claim. Once a queue returns no work, leave it
    // out until the next bounded batch.
    let mut queues = VecDeque::from([
        NotificationKind::Advisory,
        NotificationKind::PackageBehavior,
    ]);
    while attempts.len() < usize::from(limit) {
        let Some(kind) = queues.pop_front() else {
            break;
        };
        let at = crate::runtime::unix_seconds()?;
        let lease = match kind {
            NotificationKind::Advisory | NotificationKind::VerifiedRemediation => {
                store.claim_notification(at, &allowed).await?
            }
            NotificationKind::PackageBehavior => {
                crate::store::package_behavior::claim(store, &routes, at).await?
            }
        };
        let Some(lease) = lease else { continue };
        queues.push_back(kind);
        let kind = if matches!(kind, NotificationKind::PackageBehavior) {
            kind
        } else {
            lease.advisory_kind()
        };
        let destination = endpoints
            .get(lease.destination.as_str())
            .context("claimed notification destination is unavailable")?;
        let changes = if matches!(kind, NotificationKind::Advisory) {
            store.notification_changes(lease.id).await?
        } else {
            None
        };
        let summary = changes.as_deref().map(change_summary);
        let outcome = match destination {
            PreparedDestination::Http(client, provider, endpoint, include_findings, base) => {
                let payload = match provider {
                    HttpProvider::Slack => {
                        let triage = if matches!(kind, NotificationKind::Advisory)
                            && lease.urgent_priority.is_none()
                        {
                            crate::grype_triage::load(
                                store,
                                lease.target_id,
                                lease.evaluation_id,
                                None,
                            )
                            .await?
                        } else {
                            None
                        };
                        if let Some(triage) = triage {
                            slack_triage::payload(store, &triage, base.as_ref(), changes.as_deref())
                                .await
                        } else {
                            slack_triage::other_payload(
                                store,
                                &lease,
                                kind,
                                base.as_ref(),
                                changes.as_deref(),
                            )
                            .await?
                        }
                    }
                    HttpProvider::Webhook => {
                        let mut payload = webhook_payload(&lease, kind);
                        if let Some(summary) = &summary {
                            payload["finding_changes"] = json!(summary);
                        }
                        if *include_findings {
                            match kind {
                                NotificationKind::Advisory => {
                                    match sample.get(store, &lease, changes.as_deref()).await {
                                        Ok([]) => {}
                                        Ok(findings) => payload["finding_sample"] = json!(findings),
                                        Err(_) => payload["finding_context"] = json!("unavailable"),
                                    }
                                }
                                NotificationKind::VerifiedRemediation => {
                                    let proof = store.notification_remediation(&lease).await?;
                                    let fixes: Vec<String> =
                                        serde_json::from_slice(&proof.fixed_purls)?;
                                    payload["advisory"] = json!(proof.advisory);
                                    payload["affected_purl"] = json!(proof.purl);
                                    payload["fixed_purls"] = json!(fixes);
                                }
                                NotificationKind::PackageBehavior => {}
                            }
                        }
                        payload
                    }
                    HttpProvider::Teams => {
                        let (mut notice, grype) =
                            restricted_notice(store, &lease, kind, summary.as_ref()).await;
                        let mut occurrence = None;
                        if *include_findings && matches!(kind, NotificationKind::Advisory) {
                            match sample.get(store, &lease, changes.as_deref()).await {
                                Ok([]) => {}
                                Ok(findings) => notice.add(
                                    "Finding sample from the saved assessment",
                                    finding_text(findings),
                                ),
                                Err(_) => notice
                                    .add("Assessment results", "Finding context is unavailable."),
                            }
                        }
                        if (*include_findings || base.is_some())
                            && matches!(kind, NotificationKind::VerifiedRemediation)
                        {
                            let proof = store.notification_remediation(&lease).await?;
                            occurrence = Some(proof.occurrence);
                            if *include_findings {
                                let fixes: Vec<String> =
                                    serde_json::from_slice(&proof.fixed_purls)?;
                                let fixed = fixes
                                    .iter()
                                    .take(4)
                                    .map(|purl| slack_triage::literal(purl, 170))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                notice.add("Verification evidence", format!(
                                    "Advisory: {}\nPrevious release: {}\nVerified release: {fixed}",
                                    slack_triage::literal(&proof.advisory, 128),
                                    slack_triage::literal(&proof.purl, 170),
                                ));
                            }
                        }
                        notice.next_step(kind, lease.urgent_priority, changes.as_deref());
                        if let Some(base) = base {
                            notice.link_record(base, &lease, kind, grype, occurrence);
                        }
                        notice.teams()
                    }
                };
                send_http(client, provider, endpoint, &lease, &payload).await
            }
            PreparedDestination::Email(destination) => {
                let (mut notice, _) =
                    restricted_notice(store, &lease, kind, summary.as_ref()).await;
                notice.next_step(kind, lease.urgent_priority, changes.as_deref());
                destination.send(&lease, &notice).await
            }
        };
        let at = crate::runtime::unix_seconds()?;
        let applied = store
            .complete_notification(kind, &lease, at, outcome)
            .await?;
        let status = match applied {
            Some("retry_requested") => "retryable_failure",
            Some(reason) => reason,
            None => "lease_lost",
        };
        attempts.push(DeliveryAttempt {
            kind,
            target_id: lease.target_id,
            attempt: lease.attempt,
            id: lease.id,
            destination: lease.destination,
            status,
        });
    }
    Ok(DeliverySummary {
        blocked_destinations,
        attempts,
    })
}

async fn send_http(
    client: &Client,
    provider: &HttpProvider,
    endpoint: &Url,
    lease: &DeliveryLease,
    payload: &Value,
) -> DeliveryOutcome {
    let response = client
        .post(endpoint.clone())
        .header("Idempotency-Key", &lease.idempotency_key)
        .json(payload)
        .send()
        .await;
    let Ok(mut response) = response else {
        return DeliveryOutcome::Retry { retry_after: None };
    };
    let retry = retry_after(response.headers().get(reqwest::header::RETRY_AFTER));
    let status = response.status().as_u16();
    let outcome = classify(status, retry);
    if matches!(provider, HttpProvider::Slack) && matches!(outcome, DeliveryOutcome::Delivered) {
        let mut body = [0; 16];
        let mut used = 0;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) if chunk.len() <= body.len() - used => {
                    let end = used + chunk.len();
                    body[used..end].copy_from_slice(&chunk);
                    used = end;
                }
                Ok(None) if body[..used].trim_ascii() == b"ok" => break,
                _ => return DeliveryOutcome::Retry { retry_after: retry },
            }
        }
    }
    outcome
}

fn classify(status: u16, retry_after: Option<u32>) -> DeliveryOutcome {
    match status {
        200..=299 => DeliveryOutcome::Delivered,
        408 | 425 | 429 | 500..=599 => DeliveryOutcome::Retry { retry_after },
        _ => DeliveryOutcome::PermanentFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};

    fn receive_request(stream: &mut TcpStream) -> std::io::Result<(String, String)> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = BufReader::new(stream);
        let mut headers = String::new();
        let mut content_length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || line == "\r\n" {
                break;
            }
            if let Some(length) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = length.trim().parse::<usize>().unwrap();
            }
            headers.push_str(&line);
        }
        let mut body = vec![0; content_length];
        reader.read_exact(&mut body)?;
        Ok((headers, String::from_utf8(body).unwrap()))
    }

    #[test]
    fn sends_only_to_the_exact_approved_tls_authority() {
        let destination = HttpDestination {
            endpoint_env: "ASE_TEST_ENDPOINT".into(),
            allowed_host: "notify.example.org".into(),
            include_findings: false,
            dashboard_base_url: None,
        };
        assert!(
            destination
                .validate(
                    &HttpProvider::Webhook,
                    "https://notify.example.org/ase?token=secret"
                )
                .is_ok()
        );
        for rejected in [
            "http://notify.example.org/ase",
            "https://notify.example.org.evil.invalid/ase",
            "https://user:pass@notify.example.org/ase",
            "https://notify.example.org:8443/ase",
            "https://notify.example.org/ase#credential",
        ] {
            assert!(
                destination
                    .validate(&HttpProvider::Webhook, rejected)
                    .is_err()
            );
        }
    }

    #[test]
    fn renders_each_contract_without_endpoint_or_credentials() {
        let mut lease = DeliveryLease {
            id: 1,
            destination: "route".into(),
            evaluation_id: 2,
            target_id: 3,
            attempt: 1,
            expires_at: 100,
            urgent_priority: None,
            remediation_id: None,
            idempotency_key: "stable".into(),
        };
        let manual = webhook_payload(&lease, NotificationKind::Advisory);
        assert_eq!(manual["evaluation_id"], 2);
        assert!(manual.get("priority").is_none());
        lease.urgent_priority = Some(2);
        assert_eq!(
            webhook_payload(&lease, NotificationKind::Advisory)["priority"],
            "P0"
        );
        let mut notice = Notice::for_lease(&lease, NotificationKind::Advisory, false);
        assert!(
            slack_triage::render(&notice)["text"]
                .as_str()
                .unwrap()
                .starts_with("P0 · Immediate action required")
        );
        let message = notice.teams();
        assert_eq!(message["attachments"][0]["content"]["type"], "AdaptiveCard");
        assert!(!message.to_string().contains("ASE_SECRET"));
        assert!(
            message["attachments"][0]["content"]
                .get("actions")
                .is_none()
        );
        let base = slack_triage::dashboard_base("https://console.example.org/?sso=1").unwrap();
        notice.link_record(&base, &lease, NotificationKind::Advisory, false, None);
        let message = notice.teams();
        let action = &message["attachments"][0]["content"]["actions"][0];
        assert_eq!(action["type"], "Action.OpenUrl");
        assert_eq!(
            action["url"],
            "https://console.example.org/?sso=1#evidence?target=3&evaluation=2"
        );
    }

    #[tokio::test]
    async fn delivers_expected_request_to_an_inert_receiving_server() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = Url::parse(&format!("http://{}/fixture", listener.local_addr()?))?;
        let server = std::thread::spawn(move || -> std::io::Result<(String, String)> {
            let (mut stream, _) = listener.accept()?;
            let request = receive_request(&mut stream)?;
            stream.write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            Ok(request)
        });
        let lease = DeliveryLease {
            id: 9,
            destination: "inert".into(),
            evaluation_id: 11,
            target_id: 12,
            attempt: 1,
            expires_at: 100,
            urgent_priority: None,
            remediation_id: None,
            idempotency_key: "test-stable-key".into(),
        };
        // Use an inert loopback receiver to test the HTTP contract. The CLI
        // constructs its own HTTPS-only, non-redirecting client.
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?;
        let outcome = send_http(
            &client,
            &HttpProvider::Webhook,
            &url,
            &lease,
            &webhook_payload(&lease, NotificationKind::Advisory),
        )
        .await;
        assert!(matches!(
            outcome,
            DeliveryOutcome::Retry {
                retry_after: Some(45)
            }
        ));
        let (headers, body) = server.join().unwrap()?;
        assert!(headers.starts_with("POST /fixture HTTP/1.1"));
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("idempotency-key: test-stable-key")
        );
        assert_eq!(serde_json::from_str::<Value>(&body)?["evaluation_id"], 11);
        Ok(())
    }

    #[tokio::test]
    async fn slack_requires_a_complete_acknowledgment_within_the_body_limit() -> Result<()> {
        let cases = [
            (
                "chunked ok",
                "Transfer-Encoding: chunked",
                "1\r\no\r\n1\r\nk\r\n0\r\n\r\n",
                true,
            ),
            (
                "exact limit",
                "Content-Length: 16",
                "       ok       ",
                true,
            ),
            (
                "over limit",
                "Content-Length: 17",
                "        ok       ",
                false,
            ),
            ("truncated after ok", "Content-Length: 3", "ok", false),
            ("empty", "Content-Length: 0", "", false),
            ("unexpected text", "Content-Length: 3", "no!", false),
        ];
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = Url::parse(&format!("http://{}/fixture", listener.local_addr()?))?;
        let server = std::thread::spawn(move || -> std::io::Result<()> {
            for (_, framing, body, _) in cases {
                let (mut stream, _) = listener.accept()?;
                receive_request(&mut stream)?;
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nRetry-After: 45\r\n{framing}\r\nConnection: close\r\n\r\n{body}"
                )?;
            }
            Ok(())
        });
        let lease = DeliveryLease {
            id: 1,
            destination: "inert".into(),
            evaluation_id: 2,
            target_id: 3,
            attempt: 1,
            expires_at: 100,
            urgent_priority: None,
            remediation_id: None,
            idempotency_key: "test-stable-key".into(),
        };
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?;
        let provider = HttpProvider::Slack;
        let payload = slack_triage::render(&Notice::for_lease(
            &lease,
            NotificationKind::Advisory,
            false,
        ));
        for (name, _, _, delivered) in cases {
            let outcome = send_http(&client, &provider, &url, &lease, &payload).await;
            assert!(
                matches!(
                    (delivered, outcome),
                    (true, DeliveryOutcome::Delivered)
                        | (
                            false,
                            DeliveryOutcome::Retry {
                                retry_after: Some(45)
                            }
                        )
                ),
                "{name}"
            );
        }
        server.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn classifies_http_outcomes_and_bounds_retry_after() {
        assert!(matches!(classify(202, None), DeliveryOutcome::Delivered));
        assert!(matches!(
            classify(302, None),
            DeliveryOutcome::PermanentFailure
        ));
        assert!(matches!(
            classify(403, None),
            DeliveryOutcome::PermanentFailure
        ));
        assert!(matches!(
            classify(429, Some(40)),
            DeliveryOutcome::Retry {
                retry_after: Some(40)
            }
        ));
        assert!(matches!(
            classify(503, None),
            DeliveryOutcome::Retry { retry_after: None }
        ));
        assert_eq!(
            retry_after(Some(&reqwest::header::HeaderValue::from_static("100000"))),
            Some(3600)
        );
    }
}
