use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};

use crate::inventory::{Inventory, parse_inventory};
use crate::providers::AdvisoryProvider;
use crate::store::{Snapshot, advisory::AdvisoryStore, schedule::EvaluationLease};

#[derive(Serialize)]
struct Coverage {
    package_queries: usize,
    skipped: Vec<SkippedComponent>,
}

#[derive(Serialize)]
struct SkippedComponent {
    name: String,
    version: Option<String>,
    reason: String,
}

fn provider_inputs(
    inventory: Inventory,
    provider: &impl AdvisoryProvider,
) -> (BTreeSet<String>, Coverage) {
    let mut inputs = BTreeSet::new();
    let mut skipped = Vec::new();
    let package_subject = inventory.subject.into_iter().filter(|subject| {
        subject.version.is_some() || subject.reported_purl.is_some() || subject.cpe.is_some()
    });
    for component in inventory.components.into_iter().chain(package_subject) {
        if let Some(purl) = component.purl
            && provider.supports(&purl)
        {
            inputs.insert(purl);
        } else {
            skipped.push(SkippedComponent {
                name: component.name,
                version: component.version,
                reason: component.coverage_warning.unwrap_or_else(|| {
                    "requires a consistent versioned Package URL in an eligible ecosystem".into()
                }),
            });
        }
    }

    let coverage = Coverage {
        package_queries: inputs.len(),
        skipped,
    };
    (inputs, coverage)
}

pub fn osv_eligibility(inventory: Inventory) -> Value {
    let (_, coverage) = provider_inputs(inventory, &crate::providers::Osv);
    let eligible = coverage.package_queries;
    json!({
        "status": if eligible == 0 {
            "no_eligible_components"
        } else if coverage.skipped.is_empty() {
            "all_recorded_selectors_eligible"
        } else {
            "partial"
        },
        "distinct_eligible_selectors": eligible,
        "skipped": coverage.skipped,
    })
}

pub async fn require_snapshot<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    target: i64,
) -> Result<Snapshot> {
    store
        .into()
        .current_snapshot(target)
        .await?
        .with_context(|| missing_inventory(target))
}

fn missing_inventory(target: i64) -> String {
    format!("target {target} has no inventory; import a CycloneDX or SPDX 2.3 JSON file")
}

pub(crate) async fn require_inventory(
    store: AdvisoryStore<'_>,
    target: i64,
) -> Result<(Snapshot, Vec<u8>)> {
    store
        .current_inventory(target)
        .await?
        .with_context(|| missing_inventory(target))
}

pub async fn grype_report(
    inventory: Vec<u8>,
    snapshot: &Snapshot,
    executable: &std::path::Path,
    digest: &str,
    cache: &std::path::Path,
) -> Result<Value> {
    let output = crate::grype::scan_cyclonedx(&inventory, executable, digest, cache).await?;
    Ok(json!({
        "target": snapshot.target_id, "snapshot_id": snapshot.id,
        "inventory_provenance": snapshot.provenance, "status": "provider_report",
        "provider_report": output, "provider_sha256": digest,
    }))
}

pub struct MatchOutcome {
    pub scan_id: Option<i64>,
    pub report: Value,
}

pub async fn match_osv<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    target: i64,
    provider: &impl AdvisoryProvider,
    lease: Option<&EvaluationLease>,
) -> Result<MatchOutcome> {
    let store = store.into();
    let (snapshot, raw) = require_inventory(store, target).await?;
    if let Some(lease) = lease {
        ensure!(
            lease.target_id == target
                && lease.rematch_observation_id == Some(snapshot.provenance.id),
            "the inventory selection changed; authorize the new selection with schedule set --rematch"
        );
    }

    let inventory = parse_inventory(&raw)?;
    drop(raw);
    let (inputs, coverage) = provider_inputs(inventory, provider);
    if inputs.is_empty() {
        return Ok(MatchOutcome {
            scan_id: None,
            report: json!({
                "target": target,
                "snapshot_id": snapshot.id,
                "inventory_provenance": snapshot.provenance,
                "status": "no_eligible_components",
                "coverage": coverage,
            }),
        });
    }

    let previous = store.latest_osv_scan_id(snapshot.provenance.id).await?;
    if let Some(lease) = lease {
        let now = crate::runtime::unix_seconds()?;
        let schedule = store.evaluation_schedule(target).await?;
        ensure!(
            schedule.is_some_and(|schedule| schedule.enabled
                && schedule.generation == lease.generation
                && schedule.lease_expires_at == Some(lease.expires_at)
                && lease.expires_at > now
                && schedule.rematch_observation_id == Some(snapshot.provenance.id)),
            "the OSV upload authorization was paused, replaced or expired"
        );
        ensure!(
            store
                .current_snapshot(target)
                .await?
                .is_some_and(|selected| selected.provenance.id == snapshot.provenance.id),
            "the selected observation changed before OSV upload"
        );
    }
    let output = provider.scan(&inputs).await?;
    ensure!(
        output.provider == provider.name()
            && output.queried_packages == inputs.len()
            && output
                .findings
                .iter()
                .all(|finding| inputs.contains(&finding.purl)),
        "provider response does not match the queried inventory"
    );
    let report = json!({
        "target": target,
        "snapshot_id": snapshot.id,
        "inventory_provenance": &snapshot.provenance,
        "status": if coverage.skipped.is_empty() { "queried" } else { "partial" },
        "coverage": coverage,
        "queried_purls": inputs,
        "provider_report": output,
    });
    let scan_id = store
        .record_osv_scan(&snapshot, previous, &serde_json::to_vec(&report)?, lease)
        .await?;
    Ok(MatchOutcome {
        scan_id: Some(scan_id),
        report,
    })
}
