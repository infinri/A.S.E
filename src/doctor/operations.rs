use std::collections::HashMap;
use std::time::SystemTime;

use futures_util::TryStreamExt;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::QueryBuilder;

use super::scan_health::{DAY, Scan, freshness, scan_health};
use crate::config::Config;
use crate::provider_setup::LocalProvider;

const WEEK: i64 = 7 * DAY;

#[derive(Serialize)]
pub(super) struct Operations {
    pub(super) checks_passed: bool,
    monitoring_status: &'static str,
    checked_at_unix_seconds: i64,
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
    interval_seconds: Option<i64>,
    enabled: Option<bool>,
    scan_grype: Option<bool>,
    refresh_inventory: Option<bool>,
    evaluate_osv: Option<bool>,
    rematch_observation_id: Option<i64>,
    next_due_at: Option<i64>,
    lease_expires_at: Option<i64>,
    consecutive_failures: Option<i64>,
    last_succeeded_at: Option<i64>,
}

impl Target {
    fn scheduler(&self, now: i64, config: &Config) -> (&'static str, Value) {
        let status = match self.enabled {
            None => "unconfigured",
            Some(false) => "paused",
            _ if self.scan_grype == Some(true)
                && config
                    .providers
                    .configured_executable(LocalProvider::Grype)
                    .is_none()
                || self.refresh_inventory == Some(true)
                    && !crate::discovery_sources::is_remote_source(&self.source)
                    && config
                        .providers
                        .configured_executable(LocalProvider::Syft)
                        .is_none() =>
            {
                "provider_unconfigured"
            }
            _ if self.rematch_observation_id.is_some()
                && self.rematch_observation_id != self.observation_id =>
            {
                "consent_outdated"
            }
            _ if self.consecutive_failures.unwrap_or_default() > 0 => "failing",
            _ if self.lease_expires_at.is_some_and(|t| t <= now) => "expired_lease",
            _ if self.lease_expires_at.is_some() => "running",
            _ if self
                .next_due_at
                .zip(self.interval_seconds)
                .is_some_and(|(due, interval)| due.saturating_add(interval) < now) =>
            {
                "overdue"
            }
            _ if self.next_due_at.is_some_and(|due| due <= now) => "due",
            _ => "scheduled",
        };
        let mut result = json!({"status":status, "next_due_at":self.next_due_at, "last_succeeded_at":self.last_succeeded_at,"consecutive_failures":self.consecutive_failures});
        if matches!(status, "failing" | "expired_lease" | "overdue") {
            result["action"] = json!(
                "Inspect schedule show for this target and run the due worker with the configured permissions."
            );
        } else if status == "provider_unconfigured" {
            result["action"] =
                json!("Configure and verify the local providers required by this schedule.");
        } else if status == "consent_outdated" {
            result["action"] = json!(
                "Review the new selected inventory before renewing OSV rematch upload consent."
            );
        } else if status == "unconfigured" {
            result["action"] =
                json!("Configure a schedule for this target to enable recurring monitoring.");
        }
        (status, result)
    }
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
                            s.next_due_at, s.lease_expires_at, s.consecutive_failures, s.last_succeeded_at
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
                let mut query = QueryBuilder::<$driver>::new(concat!(
                    "SELECT ", $state, " AS delivery_state, COUNT(*) AS total,
                     COUNT(CASE WHEN state='leased' AND lease_expires_at <= "));
                query.push_bind(now)
                    .push(" THEN 1 END) AS expired,
                           COUNT(CASE WHEN state IN ('pending','retry_wait') AND next_attempt_at <= ")
                    .push_bind(now)
                    .push(" THEN 1 END) AS due, MIN(next_attempt_at) AS earliest
                           FROM notification_deliveries GROUP BY state");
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
    let mut checks_passed = true;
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
        let age = if target.observation_id.is_none() {
            "missing"
        } else {
            freshness(target.refreshed_at, now.timestamp(), WEEK)
        };
        active_schedules += usize::from(target.enabled == Some(true));
        let (scheduler_status, scheduler) = target.scheduler(now.timestamp(), config);
        let mut item = json!({
            "id": target.id,
            "observation_id": target.observation_id,
            "inventory":{"status":age,"refreshed_at":target.refreshed_at},
            "scheduler":scheduler
        });
        if age != "current" {
            checks_passed = false;
            item["inventory"]["action"] =
                json!("Refresh discovery or import the current inventory for this target.");
        }
        checks_passed &= !matches!(
            scheduler_status,
            "failing" | "overdue" | "expired_lease" | "consent_outdated" | "provider_unconfigured"
        );
        let mut observed = false;
        for (provider, scheduled, checks) in [
            ("OSV", target.evaluate_osv, &mut osv),
            (crate::grype::NAME, target.scan_grype, &mut grype),
        ] {
            let scan = target.observation_id.and_then(|id| checks.remove(&id));
            let present = scan.is_some();
            let grype = provider == crate::grype::NAME;
            let (mut check, healthy) = scan.unwrap_or_else(|| scan_health(None, grype, now));
            observed |= present;
            if present || (target.enabled == Some(true) && scheduled == Some(true)) {
                checks_passed &= healthy;
            }
            if !present && target.observation_id.is_some() {
                check["action"] = json!(if grype {
                    "Scan the selected inventory with a verified local Grype provider if this target uses Grype."
                } else {
                    "Review target coverage and authorize OSV matching if this target uses OSV."
                });
            }
            item["providers"][provider] = check;
        }
        checks_passed &= observed;
        targets.push(item);
    }
    let delivery = reader.deliveries(now.timestamp()).await?;
    let mut notifications = json!({"configured_destinations":config.notifications.len(), "pending":0,"retry_wait":0,"leased":0,"delivered":0,"failed":0});
    let mut expired_leases = 0;
    let mut due = 0;
    let mut oldest_due: Option<i64> = None;
    for row in delivery.counts {
        notifications[&row.delivery_state] = json!(row.total);
        expired_leases += row.expired;
        due += row.due;
        // A future-only group has a minimum timestamp but no due work.
        if row.due > 0 {
            oldest_due = oldest_due.into_iter().chain(row.earliest).min();
        }
    }
    notifications["due"] = json!(due);
    notifications["oldest_due_at"] = json!(oldest_due);
    notifications["expired_leases"] = json!(expired_leases);
    notifications["recent_failures"] = json!(delivery.recent_failures);
    notifications["package_behavior_issues"] = json!(delivery.package_issues);
    let advisory_degraded = !delivery.recent_failures.is_empty()
        || expired_leases > 0
        || oldest_due.is_some_and(|t| t < now.timestamp() - 3600)
        || notifications["retry_wait"].as_i64().unwrap_or_default() > 0;
    let degraded = advisory_degraded || !delivery.package_issues.is_empty();
    if !delivery.package_issues.is_empty() {
        notifications["package_behavior_action"] = json!(
            "Use package-behavior-review show --evidence ID to inspect delivery history and current routing."
        );
    }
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
    checks_passed &= !degraded;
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
        checked_at_unix_seconds: now.timestamp(),
        inventory_max_age_seconds: WEEK,
        advisory_max_age_seconds: DAY,
        checks_passed,
        targets,
        notifications,
    })
}
