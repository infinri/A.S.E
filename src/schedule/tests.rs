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
                summary: None,
                aliases: vec!["GO-2025-1000".to_owned()],
                modified: finding.modified.clone(),
                published: None,
                withdrawn: None,
                severity: vec![],
                package_severity: Default::default(),
                published_fixes: Default::default(),
            })
            .collect())
    }
}

const INVENTORY: &[u8] = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"demo","version":"1.0.0","purl":"pkg:npm/demo@1.0.0"}]}"#;

#[tokio::test]
async fn grype_unavailability_does_not_block_the_osv_evaluation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let backing = Store::open(&directory.path().join("audit.db")).await?;
    let target = backing
        .add_target("app", "test:unavailable-grype", None)
        .await?
        .id;
    let store = AdvisoryStore::from(&backing);
    store
        .import_inventory(
            target,
            INVENTORY,
            1,
            InventoryOrigin::Import,
            InventoryContext::Declared,
        )
        .await?;
    let provider = ScriptedMatcher(Cell::new(1));
    let matched = scan::match_osv(store, target, &provider, None).await?;
    store
        .set_schedule(
            target,
            300,
            crate::runtime::unix_seconds()?,
            None,
            ScheduledActions {
                evaluate_osv: true,
                scan_grype: true,
                refresh_inventory: false,
            },
        )
        .await?;
    let permissions = WorkerPermissions {
        allow_advisory_lookup: true,
        allow_provider_upload: false,
        trusted_local_providers: true,
        refresh_source: None,
    };
    let config = Config::parse(b"", std::path::Path::new("test.toml"))?;
    let result = run_due(store, 1, &permissions, &provider, &config).await?;
    let attempt = &result.attempts[0];
    assert_eq!(attempt.status, "retry_scheduled");
    assert!(
        attempt
            .error
            .as_deref()
            .unwrap()
            .contains("Grype scan failed")
    );
    let evaluation = attempt.evaluation_id.expect("OSV evaluation must publish");
    assert_eq!(
        store
            .evaluation_generation(matched.scan_id.unwrap())
            .await?,
        evaluation
    );
    assert!(attempt.grype_evaluation_id.is_none());
    assert_eq!(provider.0.get(), 2, "OSV reuses the saved match");
    Ok(())
}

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
    let report = serde_json::to_vec(&serde_json::json!({
        "status": "provider_report",
        "provider_report": {
            "provider": "grype", "provider_version": "fixture",
            "database": {"schema_version": "6", "built": "2026-01-01T00:00:00Z"},
            "coverage": {"inventory_components": 1, "provider_matches": 1, "provider_ignored_matches": 0},
            "findings": [{
                "vulnerability": {"id": "CVE-2026-99999", "namespace": "fixture",
                    "severity": "High", "fix": {"state": "unknown"}},
                "artifact": {"name": "example", "version": "1.0.0", "type": "npm",
                    "purl": "pkg:npm/example@1.0.0"},
                "match_types": ["exact-direct-match"]
            }]
        }
    }))?;
    let first = store
        .publish_grype(&snapshot, None, &report, &lease, generation)
        .await?;
    assert_eq!(store.current_grype_evaluation(first, generation).await?, 0);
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
    let routes = toml::from_str::<crate::config::NotificationRoutes>(
        "[platform]\np1 = ['priority']\ngrype_summary = ['security', 'security']",
    )?;
    let evidence = || crate::store::lifecycle::EvaluationEvidence {
        grype_rollbacks: &[],
        matches: &[],
        queried_purls: None,
        routing: Some(crate::store::lifecycle::RoutingEvidence {
            routes: &routes,
            priorities: None,
        }),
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
    assert!(
        store
            .current_grype_evaluation(first, generation)
            .await
            .is_err()
    );
    evaluating.grype_selection_generation = current;
    let evaluation = store
        .record_evaluation(target, &scan, 0, b"{}", evidence(), Some(&evaluating))
        .await?;
    let deliveries = store.notification_deliveries(evaluation).await?;
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].destination, "security");
    assert_eq!(deliveries[0].urgent_priority, None);
    let exact = store.grype_evidence(target, evaluation).await?.unwrap();
    assert_eq!(exact.scan_id, first);
    assert_eq!(exact.observation_id, snapshot.provenance.id);
    assert!(exact.evaluated_at >= start);
    assert!(
        store
            .grype_evidence(target + 1, evaluation)
            .await?
            .is_none()
    );
    assert!(
        store
            .prior_osv_assessment(exact.observation_id, evaluation)
            .await?
            .is_none()
    );
    let current_generation = current.unwrap();
    store.record_scan(&reselected, "OSV", b"{}").await?;
    assert_eq!(
        store
            .current_grype_evaluation(first, current_generation)
            .await?,
        evaluation
    );
    let replacement = store
        .publish_grype(&reselected, Some(first), b"{}", &lease, current_generation)
        .await?;
    assert!(
        store
            .current_grype_evaluation(first, current_generation)
            .await
            .is_err()
    );
    assert_eq!(
        store
            .current_grype_evaluation(replacement, current_generation)
            .await?,
        0
    );
    assert_eq!(store.evaluation_generation(first).await?, evaluation);
    assert!(store.pause_evaluation_schedule(target).await?);
    assert!(
        store
            .publish_refresh(&lease, current, b"paused", 1, InventoryOrigin::Syft)
            .await
            .is_err()
    );
    assert!(
        store
            .publish_grype(
                &reselected,
                Some(replacement),
                b"{}",
                &lease,
                current_generation
            )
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
    let target = store
        .add_target("local", "source", Some("platform"))
        .await?
        .id;
    exercise_local_publication((&store).into(), target).await
}

#[tokio::test]
#[ignore = "requires a dedicated TLS PostgreSQL database"]
async fn postgres_scheduled_local_publication_contract() -> Result<()> {
    let ca = std::env::var_os("ASE_TEST_POSTGRES_CA_FILE").map(std::path::PathBuf::from);
    let store = PostgresInventory::open("ASE_TEST_POSTGRES_URL", ca.as_deref()).await?;
    let target = store
        .add_target("local", "source", Some("platform"))
        .await?
        .id;
    exercise_local_publication((&store).into(), target).await
}

async fn mysql_local_contract(url_env: &str, ca_env: &str) -> Result<()> {
    let ca = std::env::var_os(ca_env).map(std::path::PathBuf::from);
    let store = MysqlInventory::open(url_env, ca.as_deref()).await?;
    let target = store
        .add_target("local", "source", Some("platform"))
        .await?
        .id;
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
    let profile = std::env::var_os("ASE_RISK_TEST_PROFILE").context("set ASE_RISK_TEST_PROFILE")?;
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
            let config = Config::parse(profile.as_bytes(), std::path::Path::new("profile.toml"))?;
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
    let digest = crate::input::sha256_hex(&bytes);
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
            let config = Config::parse(profile.as_bytes(), std::path::Path::new("profile.toml"))?;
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
    assert!(two["evaluation"]["report"]["advisories"][0]["package_policies"][sibling].is_null());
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
        let args = args
            .into_iter()
            .chain(extra.iter().copied())
            .map(std::ffi::OsStr::new)
            .chain([std::ffi::OsStr::new("--database"), path.as_os_str()]);
        Ok(crate::cli::run(crate::cli::Cli::try_parse_from(args)?))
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
            .finish_evaluation(&lease, lease.expires_at, true, 0)
            .await?
    );
    let failed_at = lease.expires_at + 1;
    assert!(
        store
            .finish_evaluation(&reclaimed, failed_at, false, 90)
            .await?
    );
    let retry = store.evaluation_schedule(target).await?.unwrap();
    assert_eq!(retry.next_due_at, failed_at + 90);
    assert_eq!(retry.consecutive_failures, 1);
    assert!(retry.lease_expires_at.is_none());
    assert!(
        store
            .claim_due_evaluation(failed_at + 89, true)
            .await?
            .is_none()
    );
    let reclaimed = store
        .claim_due_evaluation(retry.next_due_at, true)
        .await?
        .unwrap();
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
    let completed = store.evaluation_schedule(target).await?.unwrap();
    assert!(completed.lease_expires_at.is_none());
    assert_eq!(completed.last_finished_at, completed.last_succeeded_at);
    assert_eq!(
        completed.next_due_at,
        completed.last_succeeded_at.unwrap() + 300
    );
    assert!(
        run_due(store, 1, &permissions(true), &provider, &config)
            .await?
            .attempts
            .is_empty()
    );
    assert_eq!(provider.0.get(), 1);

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
