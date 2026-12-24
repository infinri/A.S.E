use super::*;
use reqwest::Method;
use std::{cell::RefCell, collections::VecDeque};

#[derive(Default)]
struct Script {
    responses: RefCell<VecDeque<Value>>,
    requests: RefCell<Vec<(Method, Option<Value>)>>,
}
impl Script {
    fn queue(&self, values: impl IntoIterator<Item = Value>) {
        self.responses.borrow_mut().extend(values)
    }
}
impl Transport for Script {
    async fn request(&self, method: Method, url: &str, body: Option<Value>) -> Result<Value> {
        assert!(url.starts_with("https://"));
        self.requests.borrow_mut().push((method, body));
        let response = self
            .responses
            .borrow_mut()
            .pop_front()
            .expect("unexpected tracker request");
        ensure!(!response.is_null(), "lost response");
        Ok(response)
    }
}

fn github() -> Tracker {
    Tracker::Github {
        repository: "example/project".into(),
        p0_label: Some("priority: high".into()),
    }
}
fn entry(state: &str) -> Value {
    json!({"number":7,"repository_url":"https://api.github.com/repos/example/project","state":state,"body":"ASE binding: binding"})
}
fn candidate() -> Value {
    json!({"priority":"P0","occurrence":{"id":1,"state":"observed","advisory_id":"TEST","purl":"pkg:npm/test@1","last_match_evaluation_id":2}})
}

#[tokio::test]
async fn verified_episodes_only_apply_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state.db");
    let mut state = State::new(&path).await?;
    assert!(State::new(&path).await.is_err());
    let http = Script::default();
    let github = github();
    let mut item = candidate();
    macro_rules! check {
        ($status:literal) => {
            assert_eq!(
                state
                    .reconcile(&github, &http, "binding", &item, None)
                    .await?,
                $status
            )
        };
    }
    item["occurrence"]["active_exception_id"] = json!(3);
    check!("ineligible");
    item["occurrence"]["active_exception_id"] = Value::Null;
    item["occurrence"]["state"] = json!("not_observed");
    check!("ineligible");
    item = candidate();
    http.queue([json!({"number":7}), entry("open")]);
    check!("created");
    check!("unchanged");
    {
        let requests = http.requests.borrow();
        let issue = requests[0].1.as_ref().unwrap();
        assert_eq!(issue["labels"], json!(["priority: high"]));
        assert_eq!(issue["title"], "[A.S.E. P0] TEST · pkg:npm/test@1");
        let body = issue["body"].as_str().unwrap();
        assert!(body.contains("Investigate immediately"));
        assert!(body.contains("A.S.E. by Infinri\n\nASE binding: binding"));
    }
    item["occurrence"]["state"] = json!("not_observed");
    check!("unchanged");
    item["occurrence"]["remediation_status"] = json!("resolved");
    check!("unchanged");
    item["occurrence"]["latest_remediation_id"] = json!(4);
    let mut pr = entry("open");
    pr["pull_request"] = json!({});
    http.queue([pr, entry("open"), json!({}), entry("open")]);
    for _ in 0..2 {
        assert!(
            state
                .reconcile(&github, &http, "binding", &item, None)
                .await
                .is_err()
        );
    }
    http.queue([entry("open"), json!({}), entry("closed")]);
    check!("resolved");
    check!("unchanged");
    assert_eq!(
        http.requests.borrow()[7],
        (
            Method::PATCH,
            Some(json!({"state":"closed","state_reason":"completed"}))
        )
    );
    item["occurrence"]["remediation_status"] = json!("reopened");
    http.queue([entry("closed"), json!({}), entry("open")]);
    check!("reopened");
    check!("unchanged");
    assert!(http.responses.borrow().is_empty());
    Ok(())
}

#[tokio::test]
async fn lost_create_survives_restart_and_requires_verified_adoption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state.db");
    let mut state = State::new(&path).await?;
    let http = Script::default();
    let tracker = github();
    let item = candidate();
    http.queue([Value::Null]);
    assert!(
        state
            .reconcile(&tracker, &http, "binding", &item, None)
            .await
            .is_err()
    );
    state._lock.close().await?;
    state.db.close().await?;
    let mut state = State::new(&path).await?;
    assert_eq!(
        state
            .reconcile(&tracker, &http, "binding", &item, None)
            .await?,
        "creation_uncertain"
    );
    http.queue([entry("open"), entry("open")]);
    assert!(
        state
            .reconcile(&tracker, &http, "binding", &item, Some("8"))
            .await
            .is_err()
    );
    assert_eq!(
        state
            .reconcile(&tracker, &http, "binding", &item, Some("7"))
            .await?,
        "adopted"
    );
    assert_eq!(
        state
            .reconcile(&tracker, &http, "binding", &item, None)
            .await?,
        "unchanged"
    );
    assert_eq!(
        http.requests
            .borrow()
            .iter()
            .filter(|(method, _)| *method == Method::POST)
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn jira_checks_project_and_available_transition() -> Result<()> {
    let mut route: Route = serde_json::from_value(
        json!({"installation":"installation","target":12,"destination":"ticketing","provider":"jira","host":"example.atlassian.net","project":"SEC","issue_type":"1","closed_transition":"7","closed_state":"4","reopened_transition":"8","reopened_state":"2","p0_priority":"1","user_env":"ASE_TEST_JIRA_USER"}),
    )?;
    let binding = |route: &Route| route.binding(&json!("source"), &candidate()["occurrence"]);
    let key = binding(&route);
    let tracker = &route.tracker;
    tracker.validate()?;
    let http = Script::default();
    let issue = |state: &str| json!({"key":"SEC-1","fields":{"project":{"key":"SEC"},"labels":["binding"],"status":{"id":state}}});
    http.queue([
        json!({"key":"SEC-1"}),
        issue("2"),
        json!({"transitions":[{"id":"7","to":{"id":"4"}}]}),
        json!({}),
        issue("4"),
    ]);
    assert_eq!(
        tracker
            .create(&http, "title", "body", "binding", true)
            .await?,
        "SEC-1"
    );
    assert_eq!(
        http.requests.borrow()[0].1.as_ref().unwrap()["fields"]["priority"],
        json!({"id":"1"})
    );
    tracker.transition(&http, "SEC-1", "binding", true).await?;
    let mut wrong = issue("4");
    wrong["fields"]["project"]["key"] = json!("OTHER");
    http.queue([
        wrong,
        issue("4"),
        json!({"transitions":[{"id":"8","to":{"id":"9"}}]}),
    ]);
    for _ in 0..2 {
        assert!(
            tracker
                .transition(&http, "SEC-1", "binding", false)
                .await
                .is_err()
        );
    }
    if let Tracker::Jira { closed_state, .. } = &mut route.tracker {
        *closed_state = "8".into();
    }
    assert_eq!(key, binding(&route));
    if let Tracker::Jira { project, .. } = &mut route.tracker {
        *project = "OPS".into();
    }
    assert_ne!(key, binding(&route));
    Ok(())
}

#[tokio::test]
async fn linear_requires_matching_team_and_successful_graphql() -> Result<()> {
    let [team, closed, opened, id] =
        [0, 1, 2, 3].map(|n| format!("00000000-0000-4000-8000-00000000000{n}"));
    let tracker = Tracker::Linear {
        team: team.clone(),
        closed_state: closed.clone(),
        reopened_state: opened.clone(),
    };
    tracker.validate()?;
    let http = Script::default();
    let issue = |state: &str, team: &str| json!({"data":{"issue":{"id":id,"team":{"id":team},"state":{"id":state},"description":"ASE binding: binding"}}});
    http.queue([
        json!({"data":{"issueCreate":{"success":true,"issue":{"id":id}}}}),
        issue(&opened, &team),
        json!({"data":{"issueUpdate":{"success":true}}}),
        issue(&closed, &team),
        issue(&closed, &opened),
        json!({"errors":[{"message":"unauthorized"}]}),
    ]);
    assert_eq!(
        tracker
            .create(&http, "title", "body", "binding", true)
            .await?,
        id
    );
    assert_eq!(
        http.requests.borrow()[0].1.as_ref().unwrap()["variables"]["input"]["priority"],
        1
    );
    tracker.transition(&http, &id, "binding", true).await?;
    for _ in 0..2 {
        assert!(
            tracker
                .transition(&http, &id, "binding", false)
                .await
                .is_err()
        );
    }
    Ok(())
}
