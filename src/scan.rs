use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::inventory::{Inventory, parse_inventory};
use crate::providers::AdvisoryProvider;
use crate::store::{Snapshot, advisory::AdvisoryStore, schedule::EvaluationLease};

#[derive(Serialize)]
struct Coverage {
    package_queries: usize,
    skipped: Vec<SkippedComponent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    excluded_selectors: Option<usize>,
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
        excluded_selectors: None,
    };
    (inputs, coverage)
}

pub fn osv_eligibility(inventory: Inventory) -> Value {
    let (_, coverage) = provider_inputs(inventory, &crate::osv::Osv);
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

pub(crate) async fn require_snapshot(store: AdvisoryStore<'_>, target: i64) -> Result<Snapshot> {
    store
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
    let output = crate::grype::scan_sbom(inventory, executable, digest, cache).await?;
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovedSelectors {
    observation: i64,
    selectors: BTreeSet<String>,
}

impl ApprovedSelectors {
    pub(crate) fn read(path: &Path) -> Result<Self> {
        serde_json::from_slice(&crate::input::read_limited(path, crate::MAX_SBOM_BYTES)?)
            .context("read approved OSV selectors")
    }
}

pub(crate) async fn match_osv(
    store: AdvisoryStore<'_>,
    target: i64,
    provider: &impl AdvisoryProvider,
    lease: Option<&EvaluationLease>,
) -> Result<MatchOutcome> {
    match_osv_selected(store, target, provider, lease, None).await
}

pub(crate) async fn match_osv_selected(
    store: AdvisoryStore<'_>,
    target: i64,
    provider: &impl AdvisoryProvider,
    lease: Option<&EvaluationLease>,
    approved: Option<ApprovedSelectors>,
) -> Result<MatchOutcome> {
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
    let (mut inputs, mut coverage) = provider_inputs(inventory, provider);
    if let Some(approved) = approved {
        ensure!(
            approved.observation == snapshot.provenance.id,
            "the selected observation differs from the reviewed OSV selectors"
        );
        ensure!(
            !approved.selectors.is_empty() && approved.selectors.is_subset(&inputs),
            "approved OSV selectors must be a nonempty subset of this observation's eligible package selectors"
        );
        coverage.excluded_selectors = Some(inputs.len() - approved.selectors.len());
        coverage.package_queries = approved.selectors.len();
        inputs = approved.selectors;
    }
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
        "status": if coverage.skipped.is_empty() && coverage.excluded_selectors.unwrap_or(0) == 0 {
            "queried"
        } else {
            "partial"
        },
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{Advisory, Finding, ScanReport};
    use crate::store::{InventoryContext, InventoryOrigin, Store};

    const PUBLIC: &str = "pkg:npm/public-fixture@1.0.0";

    struct ReviewedProvider;

    impl AdvisoryProvider for ReviewedProvider {
        fn name(&self) -> &'static str {
            "OSV"
        }

        fn supports(&self, purl: &str) -> bool {
            purl.starts_with("pkg:npm/")
        }

        async fn scan(&self, selectors: &BTreeSet<String>) -> Result<ScanReport> {
            assert_eq!(selectors, &BTreeSet::from([PUBLIC.to_owned()]));
            Ok(ScanReport {
                provider: self.name(),
                observed_at_unix_seconds: 1,
                queried_packages: 1,
                findings: vec![Finding {
                    purl: PUBLIC.to_owned(),
                    id: "TEST-ADVISORY".into(),
                    modified: "2026-01-01T00:00:00Z".into(),
                }],
            })
        }

        async fn enrich(&self, findings: &[Finding]) -> Result<Vec<Advisory>> {
            assert_eq!(findings.len(), 1);
            Ok(vec![Advisory {
                id: findings[0].id.clone(),
                summary: None,
                aliases: vec!["CVE-2026-10000".into()],
                modified: findings[0].modified.clone(),
                published: None,
                withdrawn: None,
                severity: vec![],
                package_severity: Default::default(),
                published_fixes: Default::default(),
            }])
        }
    }

    #[tokio::test]
    async fn reviewed_osv_assessment_keeps_other_selectors_and_sources_out() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let backing = Store::open(&directory.path().join("coverage.db")).await?;
        let target = backing.add_target("fixture", "fixture", None).await?.id;
        let store = AdvisoryStore::from(&backing);
        let snapshot = store
            .import_inventory(
                target,
                br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
                    {"type":"library","name":"public-fixture","version":"1.0.0","purl":"pkg:npm/public-fixture@1.0.0"},
                    {"type":"library","name":"private-fixture","version":"1.0.0","purl":"pkg:npm/private-fixture@1.0.0"}]}"#,
                1,
                InventoryOrigin::Import,
                InventoryContext::Unknown,
            )
            .await?;
        let provider = ReviewedProvider;
        for approved in [
            ApprovedSelectors {
                observation: snapshot.provenance.id + 1,
                selectors: BTreeSet::from([PUBLIC.to_owned()]),
            },
            ApprovedSelectors {
                observation: snapshot.provenance.id,
                selectors: BTreeSet::from(["pkg:npm/other-fixture@1.0.0".into()]),
            },
        ] {
            assert!(
                match_osv_selected(store, target, &provider, None, Some(approved))
                    .await
                    .is_err()
            );
        }
        assert!(
            store
                .latest_osv_scan_id(snapshot.provenance.id)
                .await?
                .is_none()
        );
        let outcome = match_osv_selected(
            store,
            target,
            &provider,
            None,
            Some(ApprovedSelectors {
                observation: snapshot.provenance.id,
                selectors: BTreeSet::from([PUBLIC.to_owned()]),
            }),
        )
        .await?;
        assert_eq!(outcome.report["status"], "partial");
        assert_eq!(outcome.report["coverage"]["excluded_selectors"], 1);
        assert_eq!(outcome.report["queried_purls"], json!([PUBLIC]));
        let assessment = crate::evaluation::evaluate_with_sources(
            store,
            target,
            &provider,
            None,
            &[],
            outcome.scan_id,
            false,
        )
        .await?
        .report
        .unwrap();
        assert_eq!(assessment["match_coverage"]["excluded_selectors"], 1);
        assert_eq!(assessment["sources"]["cisa_kev"]["state"], "not_requested");
        assert_eq!(
            assessment["sources"]["first_epss"]["state"],
            "not_requested"
        );
        Ok(())
    }
}
