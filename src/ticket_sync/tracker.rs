use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Client, Method, header};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(tag = "provider", rename_all = "lowercase")]
pub(super) enum Tracker {
    Github {
        repository: String,
        p0_label: Option<String>,
    },
    Jira {
        host: String,
        project: String,
        issue_type: String,
        p0_priority: Option<String>,
        user_env: String,
        closed_transition: String,
        reopened_transition: String,
        closed_state: String,
        reopened_state: String,
    },
    Linear {
        team: String,
        closed_state: String,
        reopened_state: String,
    },
}

pub(super) trait Transport {
    async fn request(&self, method: Method, url: &str, body: Option<Value>) -> Result<Value>;
}

impl Transport for Client {
    async fn request(&self, method: Method, url: &str, body: Option<Value>) -> Result<Value> {
        let mut req = self.request(method, url);
        if let Some(value) = body {
            req = req.json(&value);
        }
        let response = req
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("tracker request failed"))?;
        let raw = crate::input::read_success_body(response, 1024 * 1024).await?;
        if raw.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&raw).context("invalid tracker response")
    }
}

fn valid(value: &str, pattern: &str) -> bool {
    regex::Regex::new(pattern)
        .expect("static pattern")
        .is_match(value)
}
fn numeric(id: &str) -> bool {
    (1..=19).contains(&id.len()) && !id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit())
}
fn secret(name: &str) -> Result<String> {
    ensure!(
        valid(name, "^[A-Z][A-Z0-9_]{0,127}$"),
        "invalid credential variable"
    );
    let value = std::env::var(name).unwrap_or_default();
    ensure!(
        (1..=8192).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic()),
        "missing or invalid tracker credential"
    );
    Ok(value)
}
fn uuid(value: &str) -> Result<String> {
    Ok(Uuid::parse_str(value)?.to_string())
}

async fn graphql(http: &impl Transport, query: &str, variables: Value) -> Result<Value> {
    let mut result = http
        .request(
            Method::POST,
            "https://api.linear.app/graphql",
            Some(json!({"query":query,"variables":variables})),
        )
        .await?;
    ensure!(
        (result["errors"].is_null() || result["errors"] == json!([])) && result["data"].is_object(),
        "Linear rejected the GraphQL request"
    );
    Ok(result["data"].take())
}

impl Tracker {
    pub(super) fn scope(&self) -> (&'static str, Vec<String>) {
        match self {
            Self::Github { repository, .. } => ("github", vec![repository.to_lowercase()]),
            Self::Jira { host, project, .. } => {
                ("jira", vec![host.to_lowercase(), project.to_lowercase()])
            }
            Self::Linear { team, .. } => ("linear", vec![team.to_lowercase()]),
        }
    }
    pub(super) fn validate(&self) -> Result<()> {
        match self {
            Self::Github {
                repository,
                p0_label,
            } => {
                ensure!(
                    valid(repository, "^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$")
                        && !matches!(repository.split('/').next_back(), Some("." | "..")),
                    "invalid repository"
                );
                ensure!(
                    p0_label
                        .as_ref()
                        .is_none_or(|v| valid(v, "^[A-Za-z0-9][A-Za-z0-9 :._-]{0,49}$")),
                    "invalid priority label"
                );
            }
            Self::Jira {
                host,
                project,
                issue_type,
                p0_priority,
                closed_transition,
                reopened_transition,
                closed_state,
                reopened_state,
                ..
            } => {
                ensure!(
                    valid(host, r"^[a-z0-9][a-z0-9-]*\.atlassian\.net$")
                        && valid(project, "^[A-Z][A-Z0-9]{0,31}$"),
                    "invalid Jira tenant or project"
                );
                ensure!(
                    [
                        issue_type,
                        closed_transition,
                        reopened_transition,
                        closed_state,
                        reopened_state
                    ]
                    .iter()
                    .all(|id| numeric(id))
                        && closed_state != reopened_state
                        && p0_priority.as_deref().is_none_or(numeric),
                    "invalid Jira mappings"
                );
            }
            Self::Linear {
                team,
                closed_state,
                reopened_state,
            } => {
                uuid(team)?;
                ensure!(
                    uuid(closed_state)? != uuid(reopened_state)?,
                    "Linear workflow states must differ"
                );
            }
        }
        Ok(())
    }
    pub(super) fn client(&self, token_env: &str) -> Result<Client> {
        let token = secret(token_env)?;
        let auth = match self {
            Self::Github { .. } => format!("Bearer {token}"),
            Self::Jira { user_env, .. } => {
                let user = secret(user_env)?;
                ensure!(!user.contains(':'), "invalid Jira account");
                format!("Basic {}", STANDARD.encode(format!("{user}:{token}")))
            }
            Self::Linear { .. } => token,
        };
        let mut authorization = header::HeaderValue::from_str(&auth)?;
        authorization.set_sensitive(true);
        let mut headers = header::HeaderMap::new();
        headers.insert(header::AUTHORIZATION, authorization);
        headers.insert(
            header::ACCEPT,
            header::HeaderValue::from_static("application/json"),
        );
        Ok(Client::builder()
            .user_agent("ase-ticket-sync")
            .default_headers(headers)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()?)
    }

    pub(super) async fn create(
        &self,
        http: &impl Transport,
        title: &str,
        body: &str,
        marker: &str,
        p0: bool,
    ) -> Result<String> {
        let description = format!("{body}\n\nASE binding: {marker}");
        match self {
            Self::Github {
                repository,
                p0_label,
            } => {
                let mut payload = json!({"title":title,"body":description});
                if p0 && let Some(label) = p0_label {
                    payload["labels"] = json!([label]);
                }
                let issue = http
                    .request(
                        Method::POST,
                        &format!("https://api.github.com/repos/{repository}/issues"),
                        Some(payload),
                    )
                    .await?;
                Ok(issue["number"]
                    .as_u64()
                    .context("missing GitHub issue number")?
                    .to_string())
            }
            Self::Jira {
                host,
                project,
                issue_type,
                p0_priority,
                ..
            } => {
                let content: Vec<_> = body
                    .lines()
                    .filter(|line| !line.is_empty())
                    .map(|line| json!({"type":"paragraph","content":[{"type":"text","text":line}]}))
                    .collect();
                let mut fields = json!({
                    "project": {"key": project}, "issuetype": {"id": issue_type},
                    "summary": title, "labels": [marker],
                    "description": {"version": 1, "type": "doc", "content": content}
                });
                if p0 && let Some(id) = p0_priority {
                    fields["priority"] = json!({"id":id});
                }
                let issue = http
                    .request(
                        Method::POST,
                        &format!("https://{host}/rest/api/3/issue"),
                        Some(json!({"fields":fields})),
                    )
                    .await?;
                Ok(issue["key"]
                    .as_str()
                    .context("missing Jira issue key")?
                    .into())
            }
            Self::Linear { team, .. } => {
                let result = graphql(
                    http,
                    "mutation($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id } } }",
                    json!({"input":{"teamId":uuid(team)?,"title":title,"priority":if p0{1}else{2},"description":description}}),
                ).await?;
                ensure!(
                    result["issueCreate"]["success"] == true,
                    "Linear did not confirm issue creation"
                );
                uuid(
                    result["issueCreate"]["issue"]["id"]
                        .as_str()
                        .context("missing Linear issue ID")?,
                )
            }
        }
    }

    pub(super) async fn get(
        &self,
        http: &impl Transport,
        id: &str,
        marker: &str,
    ) -> Result<String> {
        let line = format!("ASE binding: {marker}");
        let bound = |value: &Value| {
            value
                .as_str()
                .is_some_and(|body| body.lines().any(|s| s == line))
        };
        let state = match self {
            Self::Github { repository, .. } => {
                ensure!(numeric(id), "invalid GitHub issue number");
                let repo = format!("https://api.github.com/repos/{repository}");
                let issue = http
                    .request(Method::GET, &format!("{repo}/issues/{id}"), None)
                    .await?;
                ensure!(
                    issue["number"]
                        .as_u64()
                        .is_some_and(|n| n.to_string() == id)
                        && issue["repository_url"]
                            .as_str()
                            .is_some_and(|v| v.eq_ignore_ascii_case(&repo))
                        && issue.get("pull_request").is_none()
                        && bound(&issue["body"]),
                    "GitHub issue does not match repository and binding"
                );
                issue["state"].clone()
            }
            Self::Jira { host, project, .. } => {
                ensure!(
                    id.strip_prefix(&format!("{project}-")).is_some_and(numeric),
                    "invalid Jira issue key"
                );
                let issue = http
                    .request(
                        Method::GET,
                        &format!(
                            "https://{host}/rest/api/3/issue/{id}?fields=project,labels,status"
                        ),
                        None,
                    )
                    .await?;
                let fields = &issue["fields"];
                ensure!(
                    issue["key"] == id
                        && fields["project"]["key"] == *project
                        && fields["labels"]
                            .as_array()
                            .is_some_and(|labels| labels.contains(&json!(marker))),
                    "Jira issue does not match project and binding"
                );
                fields["status"]["id"].clone()
            }
            Self::Linear { team, .. } => {
                ensure!(uuid(id)? == id, "invalid Linear issue ID");
                let result = graphql(
                    http,
                    "query($id: String!) { issue(id: $id) { id description team { id } state { id } } }",
                    json!({"id":id}),
                ).await?;
                let issue = &result["issue"];
                ensure!(
                    issue["id"] == id
                        && issue["team"]["id"] == uuid(team)?
                        && bound(&issue["description"]),
                    "Linear issue does not match team and binding"
                );
                issue["state"]["id"].clone()
            }
        };
        Ok(state
            .as_str()
            .filter(|v| !v.is_empty())
            .context("missing tracker state")?
            .into())
    }

    pub(super) async fn transition(
        &self,
        http: &impl Transport,
        id: &str,
        marker: &str,
        closed: bool,
    ) -> Result<()> {
        let current = self.get(http, id, marker).await?;
        let desired = match self {
            Self::Github { .. } => if closed { "closed" } else { "open" }.to_owned(),
            Self::Jira {
                closed_state,
                reopened_state,
                ..
            } => if closed { closed_state } else { reopened_state }.clone(),
            Self::Linear {
                closed_state,
                reopened_state,
                ..
            } => uuid(if closed { closed_state } else { reopened_state })?,
        };
        if current == desired {
            return Ok(());
        }
        match self {
            Self::Github { repository, .. } => {
                let payload = json!({
                    "state": desired,
                    "state_reason": if closed { "completed" } else { "reopened" }
                });
                http.request(
                    Method::PATCH,
                    &format!("https://api.github.com/repos/{repository}/issues/{id}"),
                    Some(payload),
                )
                .await?;
            }
            Self::Jira {
                host,
                closed_transition,
                reopened_transition,
                ..
            } => {
                let url = format!("https://{host}/rest/api/3/issue/{id}/transitions");
                let transition = if closed {
                    closed_transition
                } else {
                    reopened_transition
                };
                let allowed = http.request(Method::GET, &url, None).await?;
                ensure!(
                    allowed["transitions"].as_array().is_some_and(|items| items
                        .iter()
                        .any(|item| item["id"] == *transition && item["to"]["id"] == desired)),
                    "Jira workflow disallows transition"
                );
                http.request(
                    Method::POST,
                    &url,
                    Some(json!({"transition":{"id":transition}})),
                )
                .await?;
            }
            Self::Linear { .. } => {
                let result = graphql(
                    http,
                    "mutation($id: String!, $input: IssueUpdateInput!) { issueUpdate(id: $id, input: $input) { success } }",
                    json!({"id":id,"input":{"stateId":desired}}),
                ).await?;
                ensure!(
                    result["issueUpdate"]["success"] == true,
                    "Linear update rejected"
                );
            }
        }
        ensure!(
            self.get(http, id, marker).await? == desired,
            "tracker did not confirm requested state"
        );
        Ok(())
    }
}
