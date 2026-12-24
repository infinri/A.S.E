use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::NaiveDate;
use serde::Deserialize;
use serde_json::json;

use crate::{
    api::{ApiResult, Shared, access::Session, stored},
    store::portfolio::{ACTIVITY_LIMIT, ActivityRecord, ActivitySearch},
};

use super::{AdvisoryStore, Filters, PAGE_SIZE, Row, View, audit_title, project_name};

const OUTCOMES: &[(&str, &str)] = &[
    ("success", "Completed"),
    ("recorded", "Recorded change"),
    ("rejected", "Validation or processing rejected"),
    ("denied", "Authorization denied"),
    ("failed", "Failed"),
    ("pending", "Pending"),
    ("other", "Other HTTP outcome"),
];

fn boundary(value: Option<&str>, end: bool) -> Result<Option<i64>, StatusCode> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| {
            let mut day = value
                .parse::<NaiveDate>()
                .ok()
                .filter(|day| day.to_string() == value && value.len() == 10)
                .ok_or(StatusCode::BAD_REQUEST)?;
            if end {
                day = day.succ_opt().ok_or(StatusCode::BAD_REQUEST)?;
            }
            Ok(day
                .and_hms_opt(0, 0, 0)
                .unwrap()
                .and_utc()
                .timestamp_millis())
        })
        .transpose()
}

pub(super) async fn view(
    store: AdvisoryStore<'_>,
    scope: Option<&[i64]>,
    filters: &Filters,
    page: usize,
) -> ApiResult {
    let from = boundary(filters.from.as_deref(), false)?;
    let to = boundary(filters.to.as_deref(), true)?;
    let actor = filters
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|actor| !actor.is_empty());
    let outcome = filters
        .outcome
        .as_deref()
        .filter(|outcome| !outcome.is_empty());
    let delivery_state = filters
        .delivery_state
        .as_deref()
        .filter(|value| !value.is_empty());
    let destination = filters
        .destination
        .as_deref()
        .filter(|value| !value.is_empty());
    let sort = filters.sort.as_deref().unwrap_or_default();
    if from.zip(to).is_some_and(|(from, to)| from >= to)
        || actor.is_some_and(|value| value.len() > 256)
        || outcome.is_some_and(|value| !OUTCOMES.iter().any(|(key, _)| *key == value))
        || ((delivery_state.is_some() || destination.is_some()) && filters.filter != "notification")
        || delivery_state.is_some_and(|value| {
            !matches!(
                value,
                "pending" | "leased" | "retry_wait" | "delivered" | "failed"
            )
        })
        || destination.is_some_and(|value| !crate::store::notifications::is_destination_name(value))
        || !matches!(sort, "" | "newest" | "oldest")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let rows = store
        .activity_records(ActivitySearch {
            targets: scope,
            project: filters.target,
            category: &filters.filter,
            actor,
            outcome,
            delivery_state,
            destination,
            from,
            to,
            needle: &filters.q.trim().to_lowercase(),
            oldest: sort == "oldest",
            page,
            page_size: PAGE_SIZE as i64,
            event: None,
        })
        .await
        .map_err(stored)?;
    let limited = rows[0].total > ACTIVITY_LIMIT;
    let total = rows[0].total.min(ACTIVITY_LIMIT) as usize;
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let rows: Vec<_> = rows.into_iter().filter_map(activity_row).collect();
    let choices: Vec<_> = View::Activity
        .filters()
        .iter()
        .filter(|(key, _)| {
            scope.is_none() || !matches!(*key, "audit" | "remediation" | "notification")
        })
        .map(|(key, label)| json!({"value":key,"label":label}))
        .collect();
    Ok(Json(json!({
        "rows":rows,"total":total,"pages":pages,"page":page.min(pages),"limited":limited,
        "filters":choices,
        "outcomes":OUTCOMES.iter().map(|(key,label)| json!({"value":key,"label":label})).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub(in crate::api) struct ActivityDetail {
    raw: Option<bool>,
}

pub(in crate::api) async fn view_activity_detail(
    State(app): State<Shared>,
    Extension(session): Extension<Session>,
    Path(event): Path<String>,
    Query(query): Query<ActivityDetail>,
) -> ApiResult {
    let (event, recorded) = if event.starts_with("assessment-failure-") {
        let (event, recorded) = event.rsplit_once('-').ok_or(StatusCode::BAD_REQUEST)?;
        let recorded = recorded
            .parse::<i64>()
            .ok()
            .filter(|value| *value >= 0 && value.to_string() == recorded)
            .and_then(|value| value.checked_mul(1000))
            .and_then(chrono::DateTime::from_timestamp_millis)
            .ok_or(StatusCode::BAD_REQUEST)?;
        (event, Some(recorded.timestamp_millis()))
    } else {
        (event.as_str(), None)
    };
    let (kind, raw_id) = event.rsplit_once('-').ok_or(StatusCode::BAD_REQUEST)?;
    let id = raw_id
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == raw_id)
        .ok_or(StatusCode::BAD_REQUEST)?;
    if !matches!(
        kind,
        "audit"
            | "inventory"
            | "evaluation"
            | "occurrence"
            | "behavior"
            | "remediation"
            | "reopened"
            | "delivery"
            | "package-delivery"
            | "review"
            | "assessment-failure"
    ) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let scope = session.target_scope();
    let store = app.db.advisory();
    if query.raw == Some(true) {
        if kind != "audit" {
            return Err(StatusCode::BAD_REQUEST);
        }
        if scope.is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
        return store
            .audit_event(id)
            .await
            .map_err(stored)?
            .map(Json)
            .ok_or(StatusCode::NOT_FOUND);
    }
    store
        .activity_records(ActivitySearch {
            targets: scope,
            project: None,
            category: "",
            actor: None,
            outcome: None,
            delivery_state: None,
            destination: None,
            from: recorded,
            to: recorded.map(|time| time + 1),
            needle: "",
            oldest: false,
            page: 1,
            page_size: 1,
            event: Some((kind, id)),
        })
        .await
        .map_err(stored)?
        .into_iter()
        .find_map(activity_row)
        .map(|row| Json(json!(row)))
        .ok_or(StatusCode::NOT_FOUND)
}

fn activity_row(record: ActivityRecord) -> Option<Row> {
    let (id, kind) = (record.id?, record.kind.as_deref()?);
    let (subject, context) = (
        record.subject.as_deref().unwrap_or_default(),
        record.description.as_deref().unwrap_or_default(),
    );
    let outcome = record.outcome.as_deref().unwrap_or("other");
    let (title, description, label, status) = match kind {
        "inventory" => (
            match subject {
                "import" => "Inventory imported",
                "syft" => "Inventory collected",
                _ => "Inventory recorded",
            }
            .into(),
            String::new(),
            "Inventory",
            "Inventory saved",
        ),
        "evaluation" => (
            format!(
                "{} assessment recorded",
                if subject == "grype" { "Grype" } else { subject }
            ),
            match (record.findings_added, record.findings_changed) {
                (Some(added), Some(changed)) if added + changed > 0 => {
                    format!("{added} new · {changed} changed")
                }
                _ => String::new(),
            },
            "Evaluation",
            "Assessment saved",
        ),
        "occurrence" => (
            format!("{subject} finding recorded"),
            context.into(),
            "Security",
            "Finding recorded",
        ),
        "behavior" => (
            "Package evidence recorded".into(),
            subject.into(),
            "Security",
            "Evidence saved",
        ),
        "remediation" => (
            format!("Fix verified for {subject}"),
            context.into(),
            "Remediation",
            "Verified resolution",
        ),
        "reopened" => (
            format!("{subject} finding reopened"),
            context.into(),
            "Remediation",
            "Reopened after verification",
        ),
        "assessment-failure" => (
            "Scheduled assessment failed".into(),
            String::new(),
            "Evaluation",
            "Execution failed",
        ),
        "review" => (
            match record.state.as_deref() {
                Some("escalate") => "Package review escalated",
                Some("dismiss") => "Package review dismissed",
                Some("reopen") => "Package review reopened",
                Some("except") => "Package review exception recorded",
                Some("revoke") => "Package review exception revoked",
                _ => "Package review updated",
            }
            .into(),
            subject.into(),
            "Security",
            "Review recorded",
        ),
        "delivery" | "package-delivery" => (
            format!("Notification to {subject}"),
            if kind == "package-delivery" {
                "Package review update"
            } else if record.verification.is_some() {
                "Verified resolution update"
            } else {
                "Assessment update"
            }
            .into(),
            "Notification",
            match record.state.as_deref() {
                Some("delivered") => "Accepted by destination",
                Some("failed") => "Delivery failed",
                Some("retry_wait") => "Retry scheduled",
                Some("leased") => "Sending",
                _ => "Queued",
            },
        ),
        "audit" => (
            if subject.strip_prefix("/api").unwrap_or(subject) == "/package-behavior" {
                match outcome {
                    "rejected" => "Package evidence import rejected",
                    "denied" => "Package evidence import denied",
                    "failed" => "Package evidence import request failed",
                    _ => "Package evidence import requested",
                }
                .into()
            } else {
                audit_title(subject).into()
            },
            String::new(),
            "API change",
            OUTCOMES
                .iter()
                .find(|(key, _)| *key == outcome)
                .map_or("Unknown outcome", |(_, label)| label),
        ),
        _ => return None,
    };
    let id = if kind == "assessment-failure" {
        format!("{kind}-{id}-{}", record.recorded? / 1000)
    } else {
        format!("{kind}-{id}")
    };
    let mut details = json!({
        "event":kind,"outcome":outcome,"actor":record.actor,"subject":record.subject,
        "context":context,"state":record.state,"relation":record.relation,"evidence":record.evidence,
        "verification":record.verification,"http_status":record.http_status,
        "findings_added":record.findings_added,"findings_changed":record.findings_changed
    });
    if let Some(attempts) = record.delivery_attempts {
        details["attempts"] = json!(attempts);
        details["queued_at"] = json!(record.delivery_queued_at);
        details["next_attempt_at"] = json!(record.delivery_next_attempt);
        details["lease_expires_at"] = json!(record.delivery_lease_expires);
    }
    Some(Row {
        id,
        title,
        description,
        kind: label,
        status,
        target_id: record.target_id,
        target_name: record.target_name.as_deref().map(project_name),
        date: record
            .recorded
            .and_then(chrono::DateTime::from_timestamp_millis)
            .map(|time| time.to_rfc3339()),
        details,
        filters: vec![],
    })
}
