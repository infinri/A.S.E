use std::collections::HashMap;
use std::time::SystemTime;

use futures_util::TryStreamExt;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::QueryBuilder;

use super::readiness::{self, INVENTORY_MAX_AGE};
use super::scan_health::{DAY, Scan, scan_health};
use crate::config::Config;
use crate::store::schedule::ScheduleFacts;

#[derive(Serialize)]
pub(super) struct Operations {
    pub(super) checks_passed: bool,
    monitoring_status: &'static str,
    checked_at_unix_seconds: i64,
    issues: Vec<&'static str>,
    inventory_max_age_seconds: i64,
    advisory_max_age_seconds: i64,
    targets: Vec<Value>,
    notifications: Value,
}

#[derive(sqlx::FromRow)]
pub(super) struct Target {
    id: i64,
    source: String,
    observation_id: Option<i64>,
    refreshed_at: Option<i64>,
    #[sqlx(flatten)]
    schedule: ScheduleFacts,
}

#[derive(sqlx::FromRow, Serialize)]
struct PackageIssue {
    delivery_id: i64,
    evidence_id: i64,
    target_id: i64,
    destination: String,
    state: String,
    outcome: Option<String>,
}

#[derive(sqlx::FromRow, Serialize)]
struct Failure {
    delivery_id: i64,
    evaluation_id: i64,
    destination: String,
    outcome: Option<String>,
}

#[derive(sqlx::FromRow)]
struct DeliveryCounts {
    source: String,
    delivery_state: String,
    total: i64,
    expired: i64,
    due: i64,
    earliest: Option<i64>,
}

pub(super) struct DeliverySummary {
    counts: Vec<DeliveryCounts>,
    recent_failures: Vec<Failure>,
    package_issues: Vec<PackageIssue>,
}

fn queue_summary<'a>(counts: impl Iterator<Item = &'a DeliveryCounts>) -> Value {
    let mut summary = json!({"pending":0,"retry_wait":0,"leased":0,"delivered":0,"failed":0});
    let mut expired_leases = 0;
    let mut due = 0;
    let mut oldest_due = None;
    for row in counts {
        summary[&row.delivery_state] = json!(row.total);
        expired_leases += row.expired;
        due += row.due;
        if row.due > 0 {
            oldest_due = oldest_due.into_iter().chain(row.earliest).min();
        }
    }
    summary["due"] = json!(due);
    summary["oldest_due_at"] = json!(oldest_due);
    summary["expired_leases"] = json!(expired_leases);
    summary
}

type Checks = HashMap<i64, (Value, bool)>;

pub(super) trait Reader {
    async fn targets(&mut self) -> Result<Vec<Target>>;
    async fn checks(&mut self, provider: &str, now: DateTime<Utc>) -> Result<Checks>;
    async fn deliveries(&mut self, now: i64) -> Result<DeliverySummary>;
}

macro_rules! reader {
    ($connection:ty, $driver:ty, $timestamp:literal, $state:literal, $destination:literal, $outcome:literal) => {
        impl Reader for $connection {
            async fn targets(&mut self) -> Result<Vec<Target>> {
                Ok(sqlx::query_as(
                    "SELECT t.id, t.source, h.observation_id, h.refreshed_at, s.interval_seconds, s.enabled,
                            s.scan_grype, s.refresh_inventory, s.evaluate_osv, s.rematch_observation_id,
                            s.next_due_at, s.lease_expires_at, s.consecutive_failures, s.last_succeeded_at, s.last_failed_at
                     FROM targets t LEFT JOIN inventory_heads h ON h.target_id=t.id
                     LEFT JOIN evaluation_schedules s ON s.target_id=t.id ORDER BY t.id"
                ).fetch_all(self).await?)
            }
            async fn checks(&mut self, provider: &str, now: DateTime<Utc>) -> Result<Checks> {
                // Stream one latest report at a time. Keep only the health summary.
                let mut query = QueryBuilder::<$driver>::new(concat!(
                    "SELECT sc.observation_id, sc.id, ", $timestamp, " AS completed_at, sc.report,
                     (SELECT e.report FROM advisory_evaluations e WHERE e.scan_id=sc.id ORDER BY e.id DESC LIMIT 1) AS evaluation
                     FROM inventory_heads h JOIN provider_scans sc ON sc.id = (
                        SELECT max(p.id) FROM provider_scans p
                        WHERE p.observation_id=h.observation_id AND p.provider="));
                query.push_bind(provider).push(")");
                let mut rows = query.build_query_as::<Scan>().fetch(self);
                let mut checks = HashMap::new();
                while let Some(scan) = rows.try_next().await? {
                    checks.insert(scan.observation_id, scan_health(Some(scan), provider == crate::grype::NAME, now));
                }
                Ok(checks)
            }
            async fn deliveries(&mut self, now:i64) -> Result<DeliverySummary> {
                // Compute all counts from the same statement snapshot.
                let mut query = QueryBuilder::<$driver>::new("");
                for (source, table) in [("'advisory'", "notification_deliveries"), ("'package'", "package_behavior_deliveries")] {
                    if source == "'package'" {
                        query.push(" UNION ALL ");
                    }
                    query.push("SELECT ").push(source).push(concat!(
                        " AS source, ", $state, " AS delivery_state, COUNT(*) AS total,
                         COUNT(CASE WHEN state='leased' AND lease_expires_at <= "))
                        .push_bind(now)
                        .push(" THEN 1 END) AS expired,
                               COUNT(CASE WHEN state IN ('pending','retry_wait') AND next_attempt_at <= ")
                        .push_bind(now)
                        .push(" THEN 1 END) AS due, MIN(next_attempt_at) AS earliest FROM ")
                        .push(table).push(" GROUP BY state");
                }
                let counts = query.build_query_as::<DeliveryCounts>().fetch_all(&mut *self).await?;
                let recent_failures = sqlx::query_as(concat!("SELECT id AS delivery_id, evaluation_id, ", $destination, " AS destination, ", $outcome, " AS outcome FROM notification_deliveries WHERE state='failed' ORDER BY id DESC LIMIT 20"))
                    .fetch_all(&mut *self).await?;
                let mut package = QueryBuilder::<$driver>::new(concat!(
                    "SELECT id AS delivery_id,evidence_id,target_id,", $destination, " AS destination,",
                    $state, " AS state,", $outcome, " AS outcome FROM package_behavior_deliveries
                    WHERE state IN ('failed','retry_wait') OR (state='leased' AND lease_expires_at <= "));
                package.push_bind(now).push(") ORDER BY id DESC LIMIT 20");
                let package_issues = package.build_query_as().fetch_all(&mut *self).await?;
                Ok(DeliverySummary { counts, recent_failures, package_issues })
            }
        }
    };
}

reader!(
    sqlx::SqliteConnection,
    sqlx::Sqlite,
    "sc.completed_at",
    "state",
    "destination",
    "last_outcome"
);
reader!(
    sqlx::PgConnection,
    sqlx::Postgres,
    "sc.completed_at",
    "state",
    "destination",
    "last_outcome"
);
reader!(
    sqlx::MySqlConnection,
    sqlx::MySql,
    "CONCAT(LEFT(DATE_FORMAT(sc.completed_at, '%Y-%m-%dT%H:%i:%s.%f'),23),'Z')",
    "CONVERT(state USING utf8mb4)",
    "CONVERT(destination USING utf8mb4)",
    "CONVERT(last_outcome USING utf8mb4)"
);

pub(super) async fn collect(reader: &mut impl Reader, config: &Config) -> Result<Operations> {
    let now = DateTime::<Utc>::from(SystemTime::now());
    let mut inventory_issue = false;
    let mut schedule_issue = false;
    let mut assessment_issue = false;
    let base = reader.targets().await?;
    let (mut osv, mut grype) = if base.iter().any(|t| t.observation_id.is_some()) {
        (
            reader.checks("OSV", now).await?,
            reader.checks(crate::grype::NAME, now).await?,
        )
    } else {
        (Checks::new(), Checks::new())
    };
    let mut targets = Vec::with_capacity(base.len());
    let mut active_schedules = 0;
    for target in base {
        let (age, inventory_diagnostic) =
            readiness::inventory(target.observation_id, target.refreshed_at, now.timestamp());
        let schedule = &target.schedule;
        active_schedules += usize::from(schedule.enabled == Some(true));
        let (status, schedule_diagnostic) = schedule.readiness(
            now.timestamp(),
            config,
            &target.source,
            target.observation_id,
        );
        let mut scheduler = json!({
            "status":status, "next_due_at":schedule.next_due_at,
            "last_succeeded_at":schedule.last_succeeded_at, "last_failed_at":schedule.last_failed_at,
            "consecutive_failures":schedule.consecutive_failures,
            "configured_tasks":schedule.task_names().collect::<Vec<_>>()
        });
        if let Some(issue) = schedule_diagnostic {
            schedule_issue = true;
            scheduler["reason"] = json!(issue.reason);
            scheduler["action"] = json!(issue.action);
        } else if status == "unconfigured" {
            scheduler["action"] = json!("Configure a schedule to enable recurring monitoring.");
        }
        let mut item = json!({
            "id": target.id,
            "observation_id": target.observation_id,
            "inventory":{"status":age,"refreshed_at":target.refreshed_at},
            "scheduler":scheduler
        });
        if let Some(issue) = inventory_diagnostic {
            inventory_issue = true;
            item["inventory"]["reason"] = json!(issue.reason);
            item["inventory"]["action"] = json!(issue.action);
        }
        let observed = target
            .observation_id
            .is_some_and(|id| osv.contains_key(&id) || grype.contains_key(&id));
        for (provider, scheduled, checks) in [
            ("OSV", schedule.evaluate_osv, &mut osv),
            (crate::grype::NAME, schedule.scan_grype, &mut grype),
        ] {
            let scan = target.observation_id.and_then(|id| checks.remove(&id));
            let present = scan.is_some();
            let grype = provider == crate::grype::NAME;
            let (mut check, healthy) = scan.unwrap_or_else(|| scan_health(None, grype, now));
            let scheduled = schedule.enabled == Some(true) && scheduled == Some(true);
            let part_of_health = present || scheduled;
            assessment_issue |= part_of_health && !healthy;
            check["scheduled"] = json!(scheduled);
            check["part_of_health"] = json!(part_of_health);
            if !present && target.observation_id.is_some() && (scheduled || !observed) {
                check["action"] = json!(if grype {
                    "Scan the selected inventory with a verified local Grype provider if this target uses Grype."
                } else {
                    "Review target coverage and authorize OSV matching if this target uses OSV."
                });
            }
            item["providers"][provider] = check;
        }
        assessment_issue |= !observed;
        targets.push(item);
    }
    let delivery = reader.deliveries(now.timestamp()).await?;
    let mut notifications = queue_summary(
        delivery
            .counts
            .iter()
            .filter(|row| row.source == "advisory"),
    );
    notifications["package_behavior"] =
        queue_summary(delivery.counts.iter().filter(|row| row.source == "package"));
    notifications["configured_destinations"] = json!(config.notifications.len());
    notifications["recent_failures"] = json!(delivery.recent_failures);
    notifications["package_behavior_issues"] = json!(delivery.package_issues);
    let advisory_degraded = !delivery.recent_failures.is_empty()
        || notifications["expired_leases"].as_i64().unwrap_or_default() > 0
        || notifications["oldest_due_at"]
            .as_i64()
            .is_some_and(|t| t < now.timestamp() - 3600)
        || notifications["retry_wait"].as_i64().unwrap_or_default() > 0;
    let degraded = advisory_degraded || !delivery.package_issues.is_empty();
    if !delivery.package_issues.is_empty() {
        notifications["package_behavior_action"] = json!(
            "Use package-behavior-review show --evidence ID to inspect delivery history and current routing."
        );
    }
    let due = notifications["due"].as_i64().unwrap_or_default();
    notifications["status"] = json!(if degraded {
        "degraded"
    } else if due > 0 {
        "due"
    } else {
        "idle"
    });
    if due > 0 || advisory_degraded {
        notifications["action"] = json!(
            "Use notify status --evaluation ID to inspect a failed destination. Verify its configuration and run the authorized delivery worker for due work."
        );
    }
    let issues: Vec<_> = [
        (inventory_issue, "inventory"),
        (schedule_issue, "schedule"),
        (assessment_issue, "assessment"),
        (degraded, "notification"),
    ]
    .into_iter()
    .filter_map(|(applies, issue)| applies.then_some(issue))
    .collect();
    let checks_passed = issues.is_empty();
    let monitoring_status = if targets.is_empty() {
        "no_targets"
    } else if !checks_passed {
        "degraded"
    } else if active_schedules == 0 {
        "manual_only"
    } else if active_schedules < targets.len() {
        "partially_scheduled"
    } else {
        "scheduled"
    };
    Ok(Operations {
        monitoring_status,
        issues,
        checked_at_unix_seconds: now.timestamp(),
        inventory_max_age_seconds: INVENTORY_MAX_AGE,
        advisory_max_age_seconds: DAY,
        checks_passed,
        targets,
        notifications,
    })
}
