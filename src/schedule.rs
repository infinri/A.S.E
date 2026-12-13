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

#[derive(Subcommand)]
pub enum ScheduleCommand {
    /// Enable recurring evaluation of a target's saved OSV matches.
    Set {
        #[arg(long)]
        target: i64,
        #[arg(long, value_parser = clap::value_parser!(u32).range(300..=604_800))]
        every_seconds: u32,
        /// Scan the selected inventory with the configured offline Grype provider.
        #[arg(long)]
        scan_grype: bool,
        /// Recapture the registered local source with verified Syft before scanning.
        #[arg(long, conflicts_with = "rematch")]
        refresh_inventory: bool,
        /// Authorize recurring acquisition of the registered remote SBOM.
        #[arg(long, requires = "refresh_inventory")]
        allow_source_lookup: bool,
        /// Match the selected inventory again before each evaluation.
        #[arg(long, requires = "allow_provider_upload")]
        rematch: bool,
        /// Authorize recurring OSV uploads for this selected inventory.
        #[arg(long, requires = "rematch")]
        allow_provider_upload: bool,
        /// Authorize scheduling lookups of public advisory and CVE identifiers.
        #[arg(long)]
        allow_advisory_lookup: bool,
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

pub async fn configure<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    command: ScheduleCommand,
) -> Result<serde_json::Value> {
    let store = store.into();
    match command {
        ScheduleCommand::Set {
            target,
            every_seconds,
            rematch,
            allow_source_lookup,
            refresh_inventory,
            scan_grype,
            allow_advisory_lookup,
            allow_provider_upload,
        } => {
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
            ensure!(
                scan_grype || refresh_inventory || allow_advisory_lookup,
                "select an authorized schedule action"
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
            Ok(serde_json::to_value(
                store
                    .set_schedule(
                        target,
                        every_seconds,
                        crate::runtime::unix_seconds()?,
                        rematch_observation_id,
                        actions,
                    )
                    .await?,
            )?)
        }
        ScheduleCommand::Pause { target } => Ok(serde_json::json!({
            "target": target,
            "paused": store.pause_evaluation_schedule(target).await?,
        })),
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
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::providers::{Advisory, Finding, ScanReport};
    use crate::store::{
        InventoryContext, InventoryOrigin, Snapshot, Store, mysql::MysqlInventory,
        postgres::PostgresInventory,
    };

    struct ScriptedMatcher(Cell<u8>);

    impl AdvisoryProvider for ScriptedMatcher {
        fn name(&self) -> &'static str {
            "OSV"
        }

        fn supports(&self, purl: &str) -> bool {
            purl.starts_with("pkg:npm/") || purl.starts_with("pkg:golang/")
        }

        async fn scan(&self, purls: &std::collections::BTreeSet<String>) -> Result<ScanReport> {
            let previous = self.0.replace(self.0.get() + 1);
            let findings = if previous == 0 {
                Vec::new()
            } else {
                purls
                    .iter()
                    .map(|purl| Finding {
                        purl: purl.clone(),
                        id: "TEST-NEW".into(),
                        modified: "2026-01-01T00:00:00Z".into(),
                    })
                    .collect()
            };
            Ok(ScanReport {
                provider: self.name(),
                observed_at_unix_seconds: 0,
                queried_packages: purls.len(),
                findings,
            })
        }

        async fn enrich(&self, findings: &[Finding]) -> Result<Vec<Advisory>> {
            Ok(findings
                .first()
                .into_iter()
                .map(|finding| Advisory {
                    id: finding.id.clone(),
                    aliases: vec!["GO-2025-1000".to_owned()],
                    modified: finding.modified.clone(),
                    withdrawn: None,
                    severity: vec![],
                    published_fixes: Default::default(),
                })
                .collect())
        }
    }

    const INVENTORY: &[u8] = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"demo","version":"1.0.0","purl":"pkg:npm/demo@1.0.0"}]}"#;
    #[test]
    fn repeated_syft_capture_only_ignores_document_serial_and_timestamp() -> Result<()> {
        let first: serde_json::Value = serde_json::from_slice(INVENTORY)?;
        let mut second = first.clone();
        let mut first = first;
        first["serialNumber"] = "first".into();
        second["serialNumber"] = "second".into();
        first["metadata"] = serde_json::json!({"timestamp": "then", "tools": []});
        second["metadata"] = serde_json::json!({"timestamp": "now", "tools": []});
        let original = serde_json::to_vec(&first)?;
        assert!(equivalent_syft_capture(
            &original,
            &serde_json::to_vec(&second)?
        )?);
        second["components"][0]["version"] = "2".into();
        assert!(!equivalent_syft_capture(
            &original,
            &serde_json::to_vec(&second)?
        )?);
        second = first.clone();
        second["metadata"]["tools"] = serde_json::json!(["updated-syft"]);
        assert!(!equivalent_syft_capture(
            &original,
            &serde_json::to_vec(&second)?
        )?);
        Ok(())
    }

    async fn exercise_local_publication(store: AdvisoryStore<'_>, target: i64) -> Result<()> {
        let actions = ScheduledActions {
            evaluate_osv: false,
            scan_grype: true,
            refresh_inventory: true,
        };
        let permissions = WorkerPermissions {
            allow_advisory_lookup: false,
            allow_provider_upload: false,
            trusted_local_providers: true,
            refresh_source: None,
        };
        let start = crate::runtime::unix_seconds()?;
        store
            .set_schedule(target, 300, start, None, actions)
            .await?;
        assert!(
            store
                .claim_schedule(
                    start,
                    WorkerPermissions {
                        trusted_local_providers: false,
                        ..permissions
                    }
                )
                .await?
                .is_none()
        );
        let lease = store.claim_schedule(start, permissions).await?.unwrap();
        assert_eq!(lease.target_id, target);
        let snapshot = store
            .publish_refresh(&lease, None, INVENTORY, 1, InventoryOrigin::Syft)
            .await?;
        let generation = store.selection_generation(target).await?.unwrap();
        let first = store
            .publish_grype(&snapshot, None, b"{}", &lease, generation)
            .await?;
        assert!(
            store
                .publish_grype(&snapshot, None, b"{}", &lease, generation)
                .await
                .is_err()
        );
        let same = store
            .publish_refresh(
                &lease,
                Some(generation),
                INVENTORY,
                1,
                InventoryOrigin::Syft,
            )
            .await?;
        assert_eq!(snapshot.provenance.id, same.provenance.id);
        assert_eq!(store.selection_generation(target).await?, Some(generation));
        store
            .publish_refresh(
                &lease,
                Some(generation),
                b"changed",
                1,
                InventoryOrigin::Syft,
            )
            .await?;
        assert!(
            store
                .publish_refresh(
                    &lease,
                    Some(generation),
                    INVENTORY,
                    1,
                    InventoryOrigin::Syft
                )
                .await
                .is_err()
        );
        let later = store.selection_generation(target).await?;
        let reselected = store
            .publish_refresh(&lease, later, INVENTORY, 1, InventoryOrigin::Syft)
            .await?;
        assert_eq!(reselected.provenance.id, snapshot.provenance.id);
        assert!(
            store
                .publish_grype(&reselected, Some(first), b"{}", &lease, generation)
                .await
                .is_err()
        );
        let current = store.selection_generation(target).await?;
        // Reselecting the same observation must not make a stale evaluation valid.
        let scan = store
            .latest_scan(target, Some(crate::grype::NAME))
            .await?
            .unwrap();
        assert_eq!(scan.id, first);
        let evidence = || crate::store::lifecycle::EvaluationEvidence {
            grype_rollbacks: &[],
            matches: &[],
            queried_purls: None,
            routing: None,
        };
        let mut evaluating = lease.clone();
        evaluating.grype_selection_generation = Some(generation);
        assert!(
            store
                .record_evaluation(target, &scan, 0, b"{}", evidence(), Some(&evaluating))
                .await
                .is_err()
        );
        assert_eq!(store.evaluation_generation(first).await?, 0);
        evaluating.grype_selection_generation = current;
        store
            .record_evaluation(target, &scan, 0, b"{}", evidence(), Some(&evaluating))
            .await?;
        assert!(store.pause_evaluation_schedule(target).await?);
        assert!(
            store
                .publish_refresh(&lease, current, b"paused", 1, InventoryOrigin::Syft)
                .await
                .is_err()
        );
        assert!(
            store
                .publish_grype(&reselected, Some(first), b"{}", &lease, current.unwrap())
                .await
                .is_err()
        );
        assert_eq!(
            store.current_snapshot(target).await?.unwrap().id,
            snapshot.id
        );
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_scheduled_local_publication_contract() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("ase.db")).await?;
        let target = store.add_target("local", "source", None).await?.id;
        exercise_local_publication((&store).into(), target).await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS PostgreSQL database"]
    async fn postgres_scheduled_local_publication_contract() -> Result<()> {
        let ca = std::env::var_os("ASE_TEST_POSTGRES_CA_FILE").map(std::path::PathBuf::from);
        let store = PostgresInventory::open("ASE_TEST_POSTGRES_URL", ca.as_deref()).await?;
        let target = store.add_target("local", "source", None).await?.id;
        exercise_local_publication((&store).into(), target).await
    }

    async fn mysql_local_contract(url_env: &str, ca_env: &str) -> Result<()> {
        let ca = std::env::var_os(ca_env).map(std::path::PathBuf::from);
        let store = MysqlInventory::open(url_env, ca.as_deref()).await?;
        let target = store.add_target("local", "source", None).await?.id;
        exercise_local_publication((&store).into(), target).await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MySQL database"]
    async fn mysql_scheduled_local_publication_contract() -> Result<()> {
        mysql_local_contract("ASE_TEST_MYSQL_URL", "ASE_TEST_MYSQL_CA_FILE").await
    }
    #[tokio::test]
    #[ignore = "requires a dedicated TLS MariaDB database"]
    async fn mariadb_scheduled_local_publication_contract() -> Result<()> {
        mysql_local_contract("ASE_TEST_MARIADB_URL", "ASE_TEST_MARIADB_CA_FILE").await
    }

    #[tokio::test]
    async fn approved_deployment_policy_routes_only_the_current_review() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let db = Store::open(&directory.path().join("ase.db")).await?;
        exercise_approved_policy(crate::runtime::Database::Sqlite(db)).await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated empty server database profile"]
    async fn live_approved_deployment_policy() -> Result<()> {
        let profile =
            std::env::var_os("ASE_RISK_TEST_PROFILE").context("set ASE_RISK_TEST_PROFILE")?;
        let config = Config::load(Some(std::path::Path::new(&profile)))?;
        exercise_approved_policy(crate::runtime::Database::open(&config, None).await?).await
    }

    async fn exercise_approved_policy(db: crate::runtime::Database) -> Result<()> {
        let store = db.advisory();
        let target = store
            .register_target(
                "demo",
                "demo",
                Some("ops"),
                crate::store::Registration::Target,
            )
            .await?
            .id;
        let snapshot = store
            .import_inventory(
                target,
                INVENTORY,
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        let observation = snapshot.provenance.id;
        let provider = ScriptedMatcher(Cell::new(1));
        let permissions = WorkerPermissions {
            allow_provider_upload: true,
            allow_advisory_lookup: true,
            trusted_local_providers: false,
            refresh_source: None,
        };
        let profile = format!(
            r#"
[notifications.ops]
provider = "webhook"
endpoint_env = "ASE_TEST_UNUSED_WEBHOOK"
allowed_host = "example.invalid"
[notification_routes.ops]
p0 = ["ops"]
[[business_risk]]
target = {target}
observation = {observation}
advisory = "TEST-NEW"
approved_by = "operator"
evidence_reference = "review/42"
expires_at = "2100-01-01T00:00:00Z"
policy = '{{"version":"payments-1","rules":[{{"name":"exposed","priority":"p0","when":{{"internet_exposed":true}}}}]}}'
[business_risk.context]
internet_exposed = true
"#
        );
        let run = |profile: String| {
            let provider = &provider;
            let permissions = &permissions;
            async move {
                let config =
                    Config::parse(profile.as_bytes(), std::path::Path::new("profile.toml"))?;
                store
                    .schedule_evaluation(
                        target,
                        300,
                        crate::runtime::unix_seconds()?,
                        Some(observation),
                    )
                    .await?;
                let summary = run_due(store, 1, permissions, provider, &config).await?;
                ensure!(summary.clean(), "{summary:?}");
                let eval = summary.attempts[0].evaluation_id.unwrap();
                let status = store.notification_deliveries(eval).await?;
                let lifecycle = evaluation::lifecycle(store, target, 0, 1, true).await?;
                let advisory = lifecycle["evaluation"]["report"]["advisories"][0].clone();
                Ok::<_, anyhow::Error>((status, advisory))
            }
        };
        let (status, out) = run(profile.replace("TEST-NEW", "TEST-OTHER")).await?;
        assert!(status.is_empty());
        assert!(out["business_policy"].is_null());
        let (status, out) = run(profile.replace("2100-01-01", "2000-01-01")).await?;
        assert!(status.is_empty());
        assert_eq!(out["business_policy"]["status"], "unapplied");
        assert_eq!(out["assessment"]["priority"], "undetermined");
        let (status, out) = run(profile.clone()).await?;
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].urgent_priority, Some(2));
        assert_eq!(out["assessment"]["priority"], "p0");
        assert_eq!(
            out["business_policy"]["decision"]["baseline"]["priority"],
            "undetermined"
        );
        assert_eq!(
            out["business_policy"]["decision"]["policy_version"],
            "payments-1"
        );
        assert_eq!(out["business_policy"]["review"]["observation"], observation);
        assert!(
            run(profile.replace("payments-1", "payments-2"))
                .await?
                .0
                .is_empty()
        );
        let history = store.risk_history(target, 0).await?;
        assert_eq!(
            history["evaluations"][2]["reviews"][0]["business_policy"]["decision"]["policy_version"],
            "payments-1"
        );
        assert_eq!(
            history["evaluations"][3]["reviews"][0]["business_policy"]["decision"]["policy_version"],
            "payments-2"
        );
        assert_eq!(
            store.risk_history(target + 1, 0).await?["evaluations"],
            serde_json::json!([])
        );
        let directory = tempfile::tempdir()?;
        let evidence_file = directory.path().join("review.json");
        let purl = "pkg:golang/example.org/lib@v1.0.0";
        let sibling = "pkg:golang/example.org/lib@v2.0.0";
        let raw = serde_json::json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "components":[{"type":"library","name":"lib","purl":purl},{"type":"library","name":"lib","purl":sibling}]});
        let new_snapshot = store
            .import_inventory(
                target,
                &serde_json::to_vec(&raw)?,
                2,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        let go_report = r#"{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scan_mode":"source","scan_level":"symbol"}}
{"finding":{"osv":"GO-2025-1000","trace":[{"module":"example.org/lib","version":"v1.0.0","package":"example.org/lib","function":"Parse"}]}}"#;
        let bundle = serde_json::json!({"go_advisory":"GO-2025-1000","govulncheck":go_report});
        let bytes = serde_json::to_vec(&bundle)?;
        std::fs::write(&evidence_file, &bytes)?;
        use sha2::{Digest, Sha256};
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let observation = new_snapshot.provenance.id;
        let package_profile = format!(
            r#"
[notifications.ops]
provider="webhook"
endpoint_env="ASE_TEST_UNUSED_WEBHOOK"
allowed_host="example.invalid"
[notification_routes.ops]
p0=["ops"]
[[business_risk]]
target={target}
observation={observation}
advisory="TEST-NEW"
package_purl="{purl}"
approved_by="reviewer"
evidence_reference="build/12"
expires_at="2100-01-01T00:00:00Z"
policy='{{"version":"symbol-1","rules":[{{"name":"called symbol","priority":"p0","when":{{"reachable":true}}}}]}}'
context={{}}
evidence={{file={},sha256="{digest}"}}
"#,
            toml::Value::String(evidence_file.to_string_lossy().into_owned())
        );
        let run_package = |profile: String| {
            let provider = &provider;
            let permissions = &permissions;
            async move {
                let config =
                    Config::parse(profile.as_bytes(), std::path::Path::new("profile.toml"))?;
                store
                    .schedule_evaluation(
                        target,
                        300,
                        crate::runtime::unix_seconds()?,
                        Some(observation),
                    )
                    .await?;
                let summary = run_due(store, 1, permissions, provider, &config).await?;
                ensure!(summary.clean(), "{summary:?}");
                let id = summary.attempts[0].evaluation_id.unwrap();
                let life = evaluation::lifecycle(store, target, 0, 100, true).await?;
                Ok::<_, anyhow::Error>((life, store.notification_deliveries(id).await?))
            }
        };
        let (life, status) = run_package(package_profile.replace(&digest, &"0".repeat(64))).await?;
        assert!(status.is_empty());
        assert_eq!(
            life["evaluation"]["report"]["advisories"][0]["package_policies"][purl]["business_policy"]
                ["status"],
            "unapplied"
        );
        let occurrence = life["occurrences"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["purl"] == purl)
            .unwrap()["id"]
            .as_i64()
            .unwrap();
        use crate::store::exceptions::{ExceptionCommand, execute};
        let granted = execute(
            store,
            ExceptionCommand::Grant {
                target,
                occurrence,
                for_seconds: 3600,
                actor: "reviewer".into(),
                reason: "watermark scope fixture".into(),
            },
        )
        .await?;
        let (life, status) = run_package(package_profile.clone()).await?;
        assert!(
            status.is_empty(),
            "package-specific promotion reached sibling occurrence"
        );
        let entry = &life["evaluation"]["report"]["advisories"][0];
        assert_eq!(entry["assessment"]["priority"], "undetermined");
        assert_eq!(
            entry["package_policies"][purl]["assessment"]["priority"],
            "p0"
        );
        assert!(entry["package_policies"][sibling].is_null());
        execute(
            store,
            ExceptionCommand::Revoke {
                target,
                exception: granted["id"].as_i64().unwrap(),
                actor: "reviewer".into(),
                reason: "review complete".into(),
            },
        )
        .await?;
        let (_, status) = run_package(package_profile.clone()).await?;
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].urgent_priority, Some(2));
        let portfolio_profile = package_profile.replace(r#""reachable":true"#,
            r#""min_affected_projects":2,"compensating_control_verified":false,"remediation_available":true"#)
            .replace("context={}", "context={compensating_control_verified=false,remediation_available=true}");
        let decision = |life: &serde_json::Value| {
            life["evaluation"]["report"]["advisories"][0]["package_policies"][purl]["business_policy"]["decision"].clone()
        };
        let (single, _) = run_package(portfolio_profile.clone()).await?;
        let result = decision(&single);
        assert_eq!(result["evidence"]["portfolio"]["minimum"], 1);
        assert_eq!(result["rules"][0]["status"], "unknown");
        assert!(result["rules"][0]["conditions"]["affected_projects"].is_null());
        let peer = store
            .register_target(
                "related",
                "fixture:related",
                None,
                crate::store::Registration::Target,
            )
            .await?
            .id;
        store
            .import_inventory(
                peer,
                INVENTORY,
                1,
                InventoryOrigin::Import,
                InventoryContext::Deployed,
            )
            .await?;
        scan::match_osv(store, peer, &provider, None).await?;
        evaluation::evaluate(store, peer, &provider, None, &[], None).await?;
        let (two, _) = run_package(portfolio_profile.clone()).await?;
        let result = decision(&two);
        assert_eq!(result["evidence"]["portfolio"]["minimum"], 2);
        assert_eq!(result["rules"][0]["status"], "matched");
        assert_eq!(
            result["rules"][0]["conditions"]["compensating_control_verified"],
            true
        );
        assert_eq!(
            result["rules"][0]["conditions"]["remediation_available"],
            true
        );
        assert!(
            two["evaluation"]["report"]["advisories"][0]["package_policies"][sibling].is_null()
        );
        let (missing, _) =
            run_package(portfolio_profile.replace(",remediation_available=true", "")).await?;
        assert_eq!(decision(&missing)["rules"][0]["status"], "unknown");
        let (unbound, _) =
            run_package(portfolio_profile.replace(&format!("package_purl=\"{purl}\""), "")).await?;
        assert_eq!(
            unbound["evaluation"]["report"]["advisories"][0]["business_policy"]["status"],
            "unapplied"
        );
        scan::match_osv(store, peer, &provider, None).await?;
        let (outdated, _) = run_package(portfolio_profile).await?;
        let result = decision(&outdated);
        assert_eq!(result["evidence"]["portfolio"]["minimum"], 1);
        assert_eq!(result["rules"][0]["status"], "unknown");
        Ok(())
    }

    #[tokio::test]
    async fn foreground_worker_continues_past_one_full_batch() -> Result<()> {
        use clap::Parser;
        use tokio::time::{Duration, sleep, timeout};

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("worker.db");
        let store = Store::open(&path).await?;
        let config = Config::default();
        let report = br#"{"status":"queried","coverage":{"package_queries":1,"skipped":[]},"provider_report":{"findings":[]}}"#;
        // Four jobs for --once, then a full batch and one remaining job.
        for n in 1..=9 {
            let target = store.add_target("app", &format!("demo:{n}"), None).await?;
            let snapshot = store
                .import_inventory(
                    target.id,
                    INVENTORY,
                    1,
                    InventoryOrigin::Import,
                    InventoryContext::Declared,
                )
                .await?;
            store.record_scan(&snapshot, "OSV", report).await?;
            store.schedule_evaluation(target.id, 300, 1, None).await?;
        }
        let start = |extra: &[&str]| -> Result<_> {
            let args = [
                "ase",
                "start",
                "--allow-advisory-lookup",
                "--poll-seconds",
                "3600",
            ];
            let crate::Command::Start(options) =
                crate::Cli::try_parse_from(args.iter().chain(extra))?.command
            else {
                unreachable!()
            };
            Ok(crate::onboarding::work(&config, Some(&path), None, options))
        };
        start(&["--once"])?.await?;
        assert!(
            store
                .evaluation_schedule(4)
                .await?
                .unwrap()
                .last_succeeded_at
                .is_some()
        );
        assert!(
            store
                .evaluation_schedule(5)
                .await?
                .unwrap()
                .last_started_at
                .is_none()
        );

        let completed = async {
            while store
                .evaluation_schedule(9)
                .await?
                .unwrap()
                .last_succeeded_at
                .is_none()
            {
                sleep(Duration::from_millis(10)).await;
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            result = start(&[])? => anyhow::bail!("worker exited early: {result:?}"),
            result = timeout(Duration::from_secs(10), completed) => result??,
        }
        Ok(())
    }

    #[tokio::test]
    async fn rematching_discovers_new_advisories_and_fences_unapproved_context() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("ase.db")).await?;
        let target = store.add_target("example", "demo", None).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                INVENTORY,
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        exercise_rematch((&store).into(), snapshot).await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS PostgreSQL test database"]
    async fn postgres_scheduled_rematch_contract() -> Result<()> {
        let ca = std::env::var_os("ASE_TEST_POSTGRES_CA_FILE").map(std::path::PathBuf::from);
        let store = PostgresInventory::open("ASE_TEST_POSTGRES_URL", ca.as_deref()).await?;
        let target = store.add_target("example", "demo", None).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                INVENTORY,
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        exercise_rematch((&store).into(), snapshot).await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MySQL test database"]
    async fn mysql_scheduled_rematch_contract() -> Result<()> {
        mysql_rematch("ASE_TEST_MYSQL_URL", "ASE_TEST_MYSQL_CA_FILE").await
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MariaDB test database"]
    async fn mariadb_scheduled_rematch_contract() -> Result<()> {
        mysql_rematch("ASE_TEST_MARIADB_URL", "ASE_TEST_MARIADB_CA_FILE").await
    }

    async fn mysql_rematch(url_env: &str, ca_env: &str) -> Result<()> {
        let ca = std::env::var_os(ca_env).map(std::path::PathBuf::from);
        let store = MysqlInventory::open(url_env, ca.as_deref()).await?;
        let target = store.add_target("example", "demo", None).await?.id;
        let snapshot = store
            .import_inventory(
                target,
                INVENTORY,
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        exercise_rematch((&store).into(), snapshot).await
    }

    async fn exercise_rematch(store: AdvisoryStore<'_>, snapshot: Snapshot) -> Result<()> {
        let target = snapshot.target_id;
        let start = crate::runtime::unix_seconds()?;
        store
            .schedule_evaluation(target, 300, start, Some(snapshot.provenance.id))
            .await?;
        let (a, b) = tokio::join!(
            store.claim_due_evaluation(start, true),
            store.claim_due_evaluation(start, true),
        );
        let lease = match (a?, b?) {
            (Some(lease), None) | (None, Some(lease)) => lease,
            actual => anyhow::bail!("expected one schedule lease, got {actual:?}"),
        };
        assert_eq!(lease.target_id, target);
        let reclaimed = store
            .claim_due_evaluation(lease.expires_at, true)
            .await?
            .unwrap();
        assert_ne!(lease.generation, reclaimed.generation);
        assert!(
            !store
                .finish_evaluation(&lease, lease.expires_at, true)
                .await?
        );
        assert!(store.pause_evaluation_schedule(target).await?);
        assert!(
            store
                .record_osv_scan(&snapshot, None, b"{}", Some(&reclaimed))
                .await
                .is_err()
        );
        let paused_provider = ScriptedMatcher(Cell::new(0));
        assert!(
            scan::match_osv(store, target, &paused_provider, Some(&reclaimed))
                .await
                .is_err()
        );
        assert_eq!(paused_provider.0.get(), 0);
        let authorize = || async {
            store
                .schedule_evaluation(
                    target,
                    300,
                    crate::runtime::unix_seconds()?,
                    Some(snapshot.provenance.id),
                )
                .await
        };
        authorize().await?;
        let provider = ScriptedMatcher(Cell::new(0));
        let config = Config::default();
        let permissions = |allow_provider_upload| WorkerPermissions {
            allow_provider_upload,
            allow_advisory_lookup: true,
            trusted_local_providers: false,
            refresh_source: None,
        };

        assert!(
            run_due(store, 1, &permissions(false), &provider, &config)
                .await?
                .attempts
                .is_empty()
        );
        assert_eq!(provider.0.get(), 0);
        let first = run_due(store, 1, &permissions(true), &provider, &config).await?;
        assert!(first.clean(), "{first:?}");
        let first = first.attempts[0].scan_id.unwrap();
        let before = evaluation::lifecycle(store, target, 0, 10, true).await?;
        assert_eq!(before["occurrences"], serde_json::json!([]));

        authorize().await?;
        let updated = run_due(store, 1, &permissions(true), &provider, &config).await?;
        assert!(updated.clean(), "{updated:?}");
        let next = updated.attempts[0].scan_id.unwrap();
        assert!(next > first);
        let after = evaluation::lifecycle(store, target, 0, 10, true).await?;
        assert_eq!(after["evaluation"]["scan_id"], next);
        assert_eq!(after["occurrences"][0]["advisory_id"], "TEST-NEW");
        assert_eq!(after["occurrences"][0]["state"], "observed");

        authorize().await?;
        match store {
            AdvisoryStore::Sqlite(database) => {
                database
                    .import_inventory(
                        target,
                        INVENTORY,
                        1,
                        InventoryOrigin::Import,
                        InventoryContext::Deployed,
                    )
                    .await?
            }
            AdvisoryStore::Postgres(database) => {
                database
                    .import_inventory(
                        target,
                        INVENTORY,
                        1,
                        InventoryOrigin::Import,
                        InventoryContext::Deployed,
                    )
                    .await?
            }
            AdvisoryStore::Mysql(database) => {
                database
                    .import_inventory(
                        target,
                        INVENTORY,
                        1,
                        InventoryOrigin::Import,
                        InventoryContext::Deployed,
                    )
                    .await?
            }
        };
        let blocked = run_due(store, 1, &permissions(true), &provider, &config).await?;
        assert_eq!(blocked.attempts[0].status, "retry_scheduled");
        assert_eq!(provider.0.get(), 2);
        assert!(blocked.attempts[0].scan_id.is_none());
        assert_eq!(
            store
                .evaluation_schedule(target)
                .await?
                .unwrap()
                .consecutive_failures,
            1
        );
        assert!(store.pause_evaluation_schedule(target).await?);
        Ok(())
    }
}
