use serde::Serialize;

use super::scan_health::{DAY, freshness};
use crate::{
    Config, discovery_sources, provider_setup::LocalProvider, store::schedule::ScheduleFacts,
};

pub(crate) const INVENTORY_MAX_AGE: i64 = 7 * DAY;

#[derive(Clone, Copy, Serialize)]
pub(crate) struct Issue {
    pub check: &'static str,
    pub code: &'static str,
    pub reason: &'static str,
    pub action: &'static str,
}

pub(crate) fn inventory(
    observation: Option<i64>,
    refreshed_at: Option<i64>,
    now: i64,
) -> (&'static str, Option<Issue>) {
    let status = if observation.is_some() {
        freshness(refreshed_at, now, INVENTORY_MAX_AGE)
    } else {
        "missing"
    };
    let (reason, action) = match status {
        "missing" => (
            "No software inventory is saved",
            "Refresh discovery or import the project's software inventory before assessing vulnerabilities.",
        ),
        "stale" => (
            "The software inventory is older than 7 days",
            "Refresh the inventory to assess the versions currently in use.",
        ),
        "unknown" => (
            "The inventory refresh date is unknown",
            "Refresh or re-import the software inventory to record a current date.",
        ),
        "invalid_timestamp" => (
            "The inventory refresh date is invalid",
            "Check the worker's clock and refresh the software inventory.",
        ),
        _ => return (status, None),
    };
    (
        status,
        Some(Issue {
            check: "inventory",
            code: status,
            reason,
            action,
        }),
    )
}

impl ScheduleFacts {
    pub(crate) fn task_names(&self) -> impl Iterator<Item = &'static str> {
        [
            (self.refresh_inventory, "Refresh the software inventory"),
            (self.scan_grype, "Scan the inventory with Grype"),
            (self.evaluate_osv, "Check OSV advisories"),
        ]
        .into_iter()
        .filter_map(|(enabled, name)| (enabled == Some(true)).then_some(name))
    }

    pub(crate) fn readiness(
        &self,
        now: i64,
        config: &Config,
        source: &str,
        observation: Option<i64>,
    ) -> (&'static str, Option<Issue>) {
        match self.enabled {
            None => return ("unconfigured", None),
            Some(false) => return ("paused", None),
            Some(true) => {}
        }
        let missing_grype = self.scan_grype == Some(true)
            && config
                .providers
                .configured_executable(LocalProvider::Grype)
                .is_none();
        let missing_syft = self.refresh_inventory == Some(true)
            && !discovery_sources::is_remote_source(source)
            && config
                .providers
                .configured_executable(LocalProvider::Syft)
                .is_none();
        let (status, code, reason, action) = if missing_grype || missing_syft {
            let (code, reason, action) = match (missing_grype, missing_syft) {
                (true, true) => (
                    "local_providers_unconfigured",
                    "Grype and Syft are required by this schedule and are unconfigured",
                    "Ask an administrator to configure and verify Grype and Syft for the worker.",
                ),
                (true, false) => (
                    "grype_unconfigured",
                    "Grype is required by this schedule and is unconfigured",
                    "Ask an administrator to configure and verify Grype for the worker.",
                ),
                _ => (
                    "syft_unconfigured",
                    "Syft is required by this schedule and is unconfigured",
                    "Ask an administrator to configure and verify Syft for the worker.",
                ),
            };
            ("provider_unconfigured", code, reason, action)
        } else if self.rematch_observation_id.is_some()
            && self.rematch_observation_id != observation
        {
            (
                "consent_outdated",
                "consent_outdated",
                "OSV upload approval refers to a previous inventory",
                "Review the selected inventory before renewing approval to share it with OSV.",
            )
        } else if self.consecutive_failures.unwrap_or_default() > 0 {
            (
                "failing",
                "last_run_failed",
                "The last scheduled run failed",
                "Check the worker log at the recorded failure time to identify what needs fixing.",
            )
        } else if let Some(expires) = self.lease_expires_at {
            if expires > now {
                return ("running", None);
            }
            (
                "expired_lease",
                "expired_lease",
                "A scheduled run expired before it finished",
                "Check that the authorized worker is running and review its log for the interrupted run.",
            )
        } else if self
            .next_due_at
            .zip(self.interval_seconds)
            .is_some_and(|(due, interval)| due.saturating_add(interval) < now)
        {
            (
                "overdue",
                "overdue",
                "Scheduled monitoring is overdue",
                "Check that the authorized worker is running and able to start the scheduled tasks.",
            )
        } else if self.next_due_at.is_some_and(|due| due <= now) {
            return ("due", None);
        } else {
            return ("scheduled", None);
        };
        (
            status,
            Some(Issue {
                check: "schedule",
                code,
                reason,
                action,
            }),
        )
    }
}
