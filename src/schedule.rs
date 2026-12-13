use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use serde::Serialize;

use crate::config::Config;
use crate::evaluation;
use crate::providers::AdvisoryProvider;
use crate::scan;
use crate::store::InventoryOrigin;
use crate::store::advisory::AdvisoryStore;
use crate::store::schedule::{EvaluationLease, ScheduledActions, WorkerPermissions};

#[derive(clap::Args, serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    #[arg(long, value_parser = clap::value_parser!(u32).range(300..=604_800))]
    every_seconds: u32,
    /// Scan the selected inventory with the configured offline Grype provider.
    #[arg(long)]
    #[serde(default)]
    scan_grype: bool,
    /// Recapture the registered local source with verified Syft before scanning.
    #[arg(long, conflicts_with = "rematch")]
    #[serde(default)]
    refresh_inventory: bool,
    /// Authorize recurring acquisition of the registered remote SBOM.
    #[arg(long, requires = "refresh_inventory")]
    #[serde(default)]
    allow_source_lookup: bool,
    /// Match the selected inventory again before each evaluation.
    #[arg(long, requires = "allow_provider_upload")]
    #[serde(default)]
    rematch: bool,
    /// Authorize recurring OSV uploads for this selected inventory.
    #[arg(long, requires = "rematch")]
    #[serde(default)]
    allow_provider_upload: bool,
    /// Authorize scheduling lookups of public advisory and CVE identifiers.
    #[arg(long)]
    #[serde(default)]
    allow_advisory_lookup: bool,
}

impl Settings {
    pub(crate) fn offline(every_seconds: u32) -> Self {
        Self {
            every_seconds,
            scan_grype: true,
            ..Self::default()
        }
    }

    pub(crate) fn has_action(&self) -> bool {
        self.scan_grype || self.refresh_inventory || self.allow_advisory_lookup
    }

    pub(crate) async fn apply(
        self,
        store: AdvisoryStore<'_>,
        target: i64,
    ) -> Result<crate::store::schedule::EvaluationSchedule> {
        ensure!(self.has_action(), "select an authorized schedule action");
        let Self {
            every_seconds,
            rematch,
            allow_source_lookup,
            refresh_inventory,
            scan_grype,
            allow_advisory_lookup,
            allow_provider_upload,
        } = self;
        ensure!(
            (300..=604_800).contains(&every_seconds),
            "invalid schedule interval"
        );
        ensure!(
            !allow_source_lookup || refresh_inventory,
            "source lookup requires inventory refresh"
        );
        ensure!(
            !allow_provider_upload || rematch,
            "provider upload requires rematch"
        );
        ensure!(
            !rematch || (allow_advisory_lookup && allow_provider_upload && !refresh_inventory),
            "rematch requires upload and advisory consent for an existing observation"
        );
        if refresh_inventory {
            let registered = store.target_source(target).await?;
            if allow_source_lookup {
                crate::discovery_sources::validate_remote_inventory(&registered)?;
            } else {
                crate::discovery::resolve_registered_source(&registered)?;
            }
        }
        let mut rematch_observation_id = None;
        if !refresh_inventory || allow_advisory_lookup {
            let snapshot = scan::require_snapshot(store, target).await?;
            if rematch {
                rematch_observation_id = Some(snapshot.provenance.id);
            } else if allow_advisory_lookup {
                ensure!(
                    store
                        .latest_osv_scan_id(snapshot.provenance.id)
                        .await?
                        .is_some(),
                    "run an OSV scan for the current selection before scheduling evaluation"
                );
            }
        }
        let actions = ScheduledActions {
            evaluate_osv: allow_advisory_lookup,
            scan_grype,
            refresh_inventory,
        };
        store
            .set_schedule(
                target,
                every_seconds,
                crate::runtime::unix_seconds()?,
                rematch_observation_id,
                actions,
            )
            .await
    }
}

#[derive(Subcommand)]
pub enum ScheduleCommand {
    /// Enable recurring evaluation of a target's saved OSV matches.
    Set {
        #[arg(long)]
        target: i64,
        #[command(flatten)]
        settings: Settings,
    },
    /// Pause new evaluation attempts and fence any active attempt.
    Pause {
        #[arg(long)]
        target: i64,
    },
    /// Show a target's configured interval, next due time and latest outcomes.
    Show {
        #[arg(long)]
        target: i64,
    },
}

pub(crate) async fn pause(store: AdvisoryStore<'_>, target: i64) -> Result<serde_json::Value> {
    Ok(serde_json::json!({
        "target": target,
        "paused": store.pause_evaluation_schedule(target).await?,
    }))
}

pub async fn configure<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    command: ScheduleCommand,
) -> Result<serde_json::Value> {
    let store = store.into();
    match command {
        ScheduleCommand::Set { target, settings } => {
            Ok(serde_json::to_value(settings.apply(store, target).await?)?)
        }
        ScheduleCommand::Pause { target } => pause(store, target).await,
        ScheduleCommand::Show { target } => Ok(serde_json::json!({
            "target": target,
            "schedule": store.evaluation_schedule(target).await?,
        })),
    }
}

#[derive(Debug, Serialize)]
pub struct RunSummary {
    pub attempts: Vec<Attempt>,
    rematch_upload_enabled: bool,
}

impl RunSummary {
    pub fn clean(&self) -> bool {
        self.attempts
            .iter()
            .all(|attempt| attempt.status == "succeeded")
    }
}

#[derive(Debug, Serialize)]
pub struct Attempt {
    target: i64,
    status: &'static str,
    scan_id: Option<i64>,
    refreshed_snapshot_id: Option<i64>,
    grype_scan_id: Option<i64>,
    grype_evaluation_id: Option<i64>,
    evaluation_id: Option<i64>,
    error: Option<String>,
}

pub async fn run_due<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    limit: u8,
    permissions: &WorkerPermissions<'_>,
    provider: &impl AdvisoryProvider,
    config: &Config,
) -> Result<RunSummary> {
    let store = store.into();
    let mut attempts = Vec::new();
    for _ in 0..limit {
        let Some(lease) = store
            .claim_schedule(crate::runtime::unix_seconds()?, *permissions)
            .await?
        else {
            break;
        };
        let mut scan_id = None;
        let mut grype_scan_id = None;
        let mut grype_evaluation_id = None;
        let mut refreshed_snapshot_id = None;
        let result = async {
            if lease.actions.refresh_inventory {
                refreshed_snapshot_id = Some(refresh(store, &lease, config, permissions).await?.id);
            }
            if lease.actions.scan_grype {
                let (scan, evaluation) = scan_grype(store, &lease, config).await?;
                grype_scan_id = Some(scan);
                grype_evaluation_id = Some(evaluation);
            }
            if !lease.actions.evaluate_osv {
                return Ok(None);
            }
            if lease.rematch_observation_id.is_some() {
                let matched =
                    scan::match_osv(store, lease.target_id, provider, Some(&lease)).await?;
                scan_id = Some(
                    matched
                        .scan_id
                        .context("selected inventory has no OSV-eligible packages")?,
                );
            }
            evaluation::evaluate(
                store,
                lease.target_id,
                provider,
                Some((&lease, &config.notification_routes)),
                &config.business_risk,
                scan_id,
            )
            .await
            .map(|receipt| Some(receipt.evaluation_id))
        }
        .await;
        let retained = store
            .finish_evaluation(&lease, crate::runtime::unix_seconds()?, result.is_ok())
            .await?;
        let (status, evaluation_id, error) = match (retained, result) {
            (true, Ok(receipt)) => ("succeeded", receipt, None),
            (true, Err(error)) => ("retry_scheduled", None, Some(format!("{error:#}"))),
            (false, result) => ("lease_lost", result.ok().flatten(), None),
        };
        attempts.push(Attempt {
            target: lease.target_id,
            refreshed_snapshot_id,
            grype_evaluation_id,
            grype_scan_id,
            status,
            scan_id,
            evaluation_id,
            error,
        });
    }
    Ok(RunSummary {
        attempts,
        rematch_upload_enabled: permissions.allow_provider_upload,
    })
}

async fn refresh(
    store: AdvisoryStore<'_>,
    lease: &EvaluationLease,
    config: &Config,
    permissions: &WorkerPermissions<'_>,
) -> Result<crate::store::Snapshot> {
    use crate::{discovery, provider_setup::LocalProvider};
    let expected = store.selection_generation(lease.target_id).await?;
    let registered = store.target_source(lease.target_id).await?;
    let (raw, origin) = if crate::discovery_sources::is_remote_source(&registered) {
        ensure!(
            permissions.refresh_source == Some(registered.as_str()),
            "worker lacks authorization for this remote source"
        );
        crate::discovery_sources::repository_inventory(
            &registered,
            permissions
                .trusted_local_providers
                .then_some(&config.providers),
        )
        .await?
    } else {
        let (kind, path) = discovery::resolve_registered_source(&registered)?;
        let (exe, digest) = config
            .providers
            .executable(LocalProvider::Syft, None, None)?;
        let raw = discovery::discover_configured_local(kind, &path, exe, digest, &config.providers)
            .await?;
        (raw, InventoryOrigin::Syft)
    };
    let count = match origin {
        InventoryOrigin::Syft => crate::inventory::parse_cyclonedx(&raw)?,
        InventoryOrigin::Import => crate::inventory::parse_inventory(&raw)?,
    }
    .components
    .len();
    if matches!(origin, InventoryOrigin::Syft)
        && let Some(snapshot) = store.current_snapshot(lease.target_id).await?
        && snapshot.provenance.origin == "syft"
        && snapshot.provenance.context == "unknown"
    {
        let prior = store.inventory_for_snapshot(snapshot.id).await?;
        if raw != prior && equivalent_syft_capture(&prior, &raw)? {
            return store
                .publish_refresh(lease, expected, &prior, count, InventoryOrigin::Syft)
                .await;
        }
    }
    store
        .publish_refresh(lease, expected, &raw, count, origin)
        .await
}

fn equivalent_syft_capture(first: &[u8], second: &[u8]) -> Result<bool> {
    fn contents(raw: &[u8]) -> Result<serde_json::Value> {
        let mut value: serde_json::Value = serde_json::from_slice(raw)?;
        if let Some(bom) = value.as_object_mut() {
            bom.remove("serialNumber");
            if let Some(metadata) = bom.get_mut("metadata").and_then(|v| v.as_object_mut()) {
                metadata.remove("timestamp");
            }
        }
        Ok(value)
    }
    Ok(contents(first)? == contents(second)?)
}

async fn scan_grype(
    store: AdvisoryStore<'_>,
    lease: &EvaluationLease,
    config: &Config,
) -> Result<(i64, i64)> {
    use crate::{grype, grype_remediation, provider_setup::LocalProvider};
    let target = lease.target_id;
    let (exe, digest) = config
        .providers
        .executable(LocalProvider::Grype, None, None)?;
    let cache = config.providers.grype_cache(None)?;
    let generation = store
        .selection_generation(target)
        .await?
        .context("Grype requires a selected inventory")?;
    let previous = store
        .latest_scan(target, Some(grype::NAME))
        .await?
        .filter(|scan| scan.current_inventory && scan.current_provenance);
    let mut reusable = None;
    if let Some(previous) = &previous {
        // Ignore the findings until the cache key matches. Legacy reports may lack either field.
        #[derive(serde::Deserialize)]
        struct CacheKey {
            #[serde(default)]
            selection_generation: serde_json::Value,
            #[serde(default)]
            provider_sha256: serde_json::Value,
        }
        let key: CacheKey = serde_json::from_slice(&previous.report)?;
        if key.selection_generation.as_i64() == Some(generation)
            && key.provider_sha256.as_str() == Some(digest)
        {
            let saved = grype_remediation::read_report(&previous.report)?;
            if grype_remediation::require_current_catalog(
                &saved,
                std::time::SystemTime::now().into(),
            )
            .is_ok()
                && grype::catalog_matches(exe, digest, cache, &saved.database).await?
            {
                reusable = Some(previous.id);
            }
        }
    }
    let scan_id = if let Some(id) = reusable {
        ensure!(
            store.selection_generation(target).await? == Some(generation),
            "inventory changed during catalog verification"
        );
        let evaluation = store.evaluation_generation(id).await?;
        if evaluation != 0 {
            return Ok((id, evaluation));
        }
        id
    } else {
        let (snapshot, raw) = scan::require_inventory(store, target).await?;
        let mut report = scan::grype_report(raw, &snapshot, exe, digest, cache).await?;
        report["selection_generation"] = generation.into();
        store
            .publish_grype(
                &snapshot,
                previous.map(|scan| scan.id),
                &serde_json::to_vec(&report)?,
                lease,
                generation,
            )
            .await?
    };
    let mut lease = lease.clone();
    lease.grype_selection_generation = Some(generation);
    let receipt = grype_remediation::evaluate_scan(store, target, Some((&lease, scan_id))).await?;
    Ok((
        scan_id,
        receipt["evaluation_id"]
            .as_i64()
            .context("missing Grype evaluation receipt")?,
    ))
}

#[cfg(test)]
mod tests;
