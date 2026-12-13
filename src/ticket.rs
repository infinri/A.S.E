use std::time::Duration;

use anyhow::{Context, Result, ensure};
use clap::Args;
use reqwest::{Client, header};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{discovery_sources, input, runtime::Database};

const LABEL: &str = "ase:verified-resolved";
const BINDING_PREFIX: &str = "<!-- ase-ticket-v1:";

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    target: i64,
    #[arg(long)]
    occurrence: i64,
    #[arg(long)]
    issue: u64,
    /// Contact GitHub and synchronize the dedicated issue label.
    #[arg(long)]
    apply: bool,
}

#[derive(Args)]
pub struct Candidates {
    #[arg(long)]
    pub(crate) target: i64,
    #[arg(long)]
    pub(crate) destination: String,
    #[arg(long, default_value_t = 0)]
    pub(crate) after: i64,
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=100))]
    pub(crate) limit: u16,
}

pub async fn candidates(db: &Database, options: Candidates) -> Result<Value> {
    ensure!(
        options.target > 0 && options.after >= 0,
        "invalid target or cursor"
    );
    ensure!(
        crate::store::notifications::is_destination_name(&options.destination),
        "invalid destination"
    );
    let store = db.advisory();
    let source = store.target_source(options.target).await?;
    let selected = store
        .routed_occurrences(
            options.target,
            &options.destination,
            options.after,
            options.limit,
        )
        .await?;
    let next_after = selected.last().map(|row| row.occurrence.id);
    let rows: Vec<_> = selected.into_iter().map(|row| {
        json!({"occurrence":row.occurrence,"priority":if row.urgent_priority == 2 {"P0"} else {"P1"}})
    }).collect();
    Ok(json!({"target":options.target,"source":source,"candidates":rows,"next_after":next_after}))
}

#[derive(PartialEq)]
struct Ticket {
    repo: String,
    marker: String,
    episode: Option<i64>,
    resolved: Option<bool>,
}

async fn ticket(db: &Database, options: &Options) -> Result<Ticket> {
    let source = db.advisory().target_source(options.target).await?;
    let remote = discovery_sources::registered_remote(&source)?
        .context("target must be a GitHub repository")?;
    let repo = remote
        .strip_prefix("github:")
        .context("target must be a GitHub repository")?;
    let (_, rows) = db
        .advisory()
        .lifecycle(options.target, options.occurrence - 1, 1, false)
        .await?;
    let row = rows
        .first()
        .filter(|r| r.id == options.occurrence)
        .context("occurrence is absent from the selected target")?;
    let row = serde_json::to_value(row)?;
    let digest = Sha256::digest(serde_json::to_vec(&(
        repo.to_ascii_lowercase(),
        options.issue,
        options.target,
        options.occurrence,
        &row["provider"],
        &row["purl"],
        &row["advisory_id"],
    ))?);
    let resolved = match row["remediation_status"].as_str() {
        Some("resolved") => Some(true),
        Some("reopened") => Some(false),
        _ => None,
    };
    Ok(Ticket {
        repo: repo.to_owned(),
        marker: format!("{BINDING_PREFIX}{digest:x} -->"),
        episode: row["latest_remediation_id"].as_i64(),
        resolved,
    })
}

#[derive(Deserialize)]
struct Issue {
    number: u64,
    repository_url: String,
    body: Option<String>,
    pull_request: Option<Value>,
    labels: Vec<Label>,
}

#[derive(Deserialize)]
struct Label {
    name: String,
}

fn label_present(issue: &Issue, ticket: &Ticket, number: u64) -> Result<bool> {
    ensure!(
        issue.number == number
            && issue.pull_request.is_none()
            && issue
                .repository_url
                .eq_ignore_ascii_case(&format!("https://api.github.com/repos/{}", ticket.repo)),
        "expected an issue in the bound GitHub repository"
    );
    let mut markers = issue
        .body
        .as_deref()
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with(BINDING_PREFIX));
    ensure!(
        markers.next() == Some(ticket.marker.as_str()) && markers.next().is_none(),
        "issue must contain the unique binding marker from the preview"
    );
    Ok(issue
        .labels
        .iter()
        .any(|l| l.name.eq_ignore_ascii_case(LABEL)))
}

fn client(repo: &str) -> Result<Client> {
    ensure!(
        std::env::var("ASE_TICKET_SCOPE").is_ok_and(|s| s == format!("github:{repo}")),
        "bind ASE_TICKET_SCOPE to the selected GitHub repository"
    );
    let token = std::env::var("ASE_TICKET_TOKEN").context("supply a dedicated ASE_TICKET_TOKEN")?;
    ensure!(
        !token.is_empty() && token.len() <= 16384 && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid ticket credential"
    );
    let mut value = header::HeaderValue::from_str(&format!("Bearer {token}"))
        .context("invalid ticket credential")?;
    value.set_sensitive(true);
    let mut headers = header::HeaderMap::new();
    headers.insert(header::AUTHORIZATION, value);
    headers.insert(
        header::ACCEPT,
        header::HeaderValue::from_static("application/vnd.github+json"),
    );
    Ok(Client::builder()
        .default_headers(headers)
        .user_agent(concat!(
            "ase/",
            env!("CARGO_PKG_VERSION"),
            " (issue synchronization)"
        ))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?)
}

async fn sync_remote(
    http: &Client,
    url: &str,
    ticket: &Ticket,
    issue: u64,
    resolved: bool,
) -> Result<&'static str> {
    let fetched: Issue = input::read_json(http.get(url), 1024 * 1024).await?;
    if label_present(&fetched, ticket, issue)? == resolved {
        return Ok("already_synchronized");
    }
    let request = if resolved {
        http.post(format!("{url}/labels"))
            .json(&json!({"labels":[LABEL]}))
    } else {
        http.delete(format!("{url}/labels/{LABEL}"))
    };
    let labels: Vec<Label> = input::read_json(request, 1024 * 1024).await?;
    ensure!(
        labels.iter().any(|l| l.name.eq_ignore_ascii_case(LABEL)) == resolved,
        "GitHub did not confirm the requested label state"
    );
    Ok("synchronized")
}

pub async fn sync(db: &Database, options: Options) -> Result<Value> {
    ensure!(
        options.target > 0 && options.occurrence > 0 && options.issue > 0,
        "select a positive target, occurrence and GitHub issue number"
    );
    let selected = ticket(db, &options).await?;
    let mut status = "preview";
    if options.apply {
        let resolved = selected
            .resolved
            .context("no verified resolution or reopening for this occurrence")?;
        let http = client(&selected.repo)?;
        let url = format!(
            "https://api.github.com/repos/{}/issues/{}",
            selected.repo, options.issue
        );
        status = sync_remote(&http, &url, &selected, options.issue, resolved).await?;
        ensure!(
            selected == ticket(db, &options).await?,
            "local remediation evidence changed during ticket sync; rerun to reconcile"
        );
    }
    Ok(
        json!({"status":status,"repository":selected.repo,"issue":options.issue,"target":options.target,
        "occurrence":options.occurrence,"remediation_episode":selected.episode,"binding":selected.marker,
        "label":LABEL,"desired_label_present":selected.resolved}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::get};
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn syncs_one_label_and_rejects_unbound_issues() -> Result<()> {
        let selected = Ticket {
            repo: "example/app".into(),
            marker: format!("{BINDING_PREFIX}fixture -->"),
            episode: Some(3),
            resolved: Some(true),
        };
        let issue = Arc::new(Mutex::new(
            json!({"number":7,"repository_url":"https://api.github.com/repos/example/app",
            "body":format!("Owner notes\n{}\n",selected.marker),"labels":[{"name":"keep"}]}),
        ));
        let body = issue.lock().unwrap()["body"].clone();
        let reads = issue.clone();
        let adds = issue.clone();
        let removals = issue.clone();
        let app = Router::new()
            .route(
                "/issues/7",
                get(move || async move { Json(reads.lock().unwrap().clone()) }),
            )
            .route(
                "/issues/7/labels",
                axum::routing::post(move |Json(request): Json<Value>| async move {
                    assert_eq!(request, json!({"labels":[LABEL]}));
                    let mut stored = adds.lock().unwrap();
                    let labels = stored["labels"].as_array_mut().unwrap();
                    assert!(!labels.iter().any(|l| l["name"] == LABEL));
                    labels.push(json!({"name":LABEL}));
                    Json(labels.clone())
                }),
            )
            .route(
                "/issues/7/labels/ase:verified-resolved",
                axum::routing::delete(move || async move {
                    let mut stored = removals.lock().unwrap();
                    let labels = stored["labels"].as_array_mut().unwrap();
                    labels.retain(|l| l["name"] != LABEL);
                    Json(labels.clone())
                }),
            );
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/issues/7", socket.local_addr()?);
        let server = tokio::spawn(async { axum::serve(socket, app).await });
        let client = Client::builder().no_proxy().build()?;
        assert_eq!(
            sync_remote(&client, &url, &selected, 7, true).await?,
            "synchronized"
        );
        assert_eq!(
            sync_remote(&client, &url, &selected, 7, true).await?,
            "already_synchronized"
        );
        assert_eq!(
            sync_remote(&client, &url, &selected, 7, false).await?,
            "synchronized"
        );
        assert_eq!(issue.lock().unwrap()["body"], body);
        for (key, bad) in [
            ("body", json!("no binding")),
            (
                "body",
                json!(format!("{}\n{}", selected.marker, selected.marker)),
            ),
            ("pull_request", json!({})),
            ("number", json!(8)),
            (
                "repository_url",
                json!("https://api.github.com/repos/example/another"),
            ),
        ] {
            let saved = issue.lock().unwrap()[key].clone();
            issue.lock().unwrap()[key] = bad;
            assert!(
                sync_remote(&client, &url, &selected, 7, true)
                    .await
                    .is_err()
            );
            issue.lock().unwrap()[key] = saved;
        }
        assert_eq!(issue.lock().unwrap()["labels"], json!([{"name":"keep"}]));
        server.abort();
        Ok(())
    }
}
