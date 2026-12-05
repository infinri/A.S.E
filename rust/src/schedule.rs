use std::time::UNIX_EPOCH;

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use serde::Serialize;

use crate::config::NotificationRoutes;
use crate::evaluation;
use crate::providers::AdvisoryProvider;
use crate::scan;
use crate::store::advisory::AdvisoryStore;

#[derive(Subcommand)]
pub enum ScheduleCommand {
    /// Enable recurring evaluation of a target's saved OSV matches.
    Set {
        #[arg(long)]
        target: i64,
        #[arg(long, value_parser = clap::value_parser!(u32).range(300..=604_800))]
        every_seconds: u32,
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
            ..
        } => {
            let snapshot = scan::require_snapshot(store, target).await?;
            let rematch_observation_id = rematch.then_some(snapshot.provenance.id);
            if !rematch {
                ensure!(
                    store
                        .latest_osv_scan_id(snapshot.provenance.id)
                        .await?
                        .is_some(),
                    "run an OSV scan for the current selection before scheduling evaluation"
                );
            }
            Ok(serde_json::to_value(
                store
                    .schedule_evaluation(target, every_seconds, now()?, rematch_observation_id)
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
    evaluation_id: Option<i64>,
    error: Option<String>,
}

pub async fn run_due<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    limit: u8,
    allow_rematch: bool,
    provider: &impl AdvisoryProvider,
    routes: &NotificationRoutes,
) -> Result<RunSummary> {
    let store = store.into();
    let mut attempts = Vec::new();
    for _ in 0..limit {
        let Some(lease) = store.claim_due_evaluation(now()?, allow_rematch).await? else {
            break;
        };
        let mut scan_id = None;
        let result = async {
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
                Some((&lease, routes)),
                scan_id,
            )
            .await
        }
        .await;
        let retained = store
            .finish_evaluation(&lease, now()?, result.is_ok())
            .await?;
        let (status, evaluation_id, error) = match (retained, result) {
            (true, Ok(receipt)) => ("succeeded", Some(receipt.evaluation_id), None),
            (true, Err(error)) => ("retry_scheduled", None, Some(format!("{error:#}"))),
            (false, result) => (
                "lease_lost",
                result.ok().map(|receipt| receipt.evaluation_id),
                None,
            ),
        };
        attempts.push(Attempt {
            target: lease.target_id,
            status,
            scan_id,
            evaluation_id,
            error,
        });
    }
    Ok(RunSummary {
        attempts,
        rematch_upload_enabled: allow_rematch,
    })
}

fn now() -> Result<i64> {
    Ok(i64::try_from(UNIX_EPOCH.elapsed()?.as_secs())?)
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
            purl.starts_with("pkg:npm/")
        }

        async fn scan(&self, purls: &[String]) -> Result<ScanReport> {
            let previous = self.0.replace(self.0.get() + 1);
            let findings = if previous == 0 {
                Vec::new()
            } else {
                vec![Finding {
                    purl: purls[0].clone(),
                    id: "TEST-NEW".into(),
                    modified: "2026-01-01T00:00:00Z".into(),
                }]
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
                .iter()
                .map(|finding| Advisory {
                    id: finding.id.clone(),
                    aliases: vec![],
                    modified: finding.modified.clone(),
                    withdrawn: None,
                    severity: vec![],
                })
                .collect())
        }
    }

    const INVENTORY: &[u8] = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"demo","version":"1.0.0","purl":"pkg:npm/demo@1.0.0"}]}"#;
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
        let start = now()?;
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
        let authorize = || async {
            store
                .schedule_evaluation(target, 300, now()?, Some(snapshot.provenance.id))
                .await
        };
        authorize().await?;
        let provider = ScriptedMatcher(Cell::new(0));
        let routes = NotificationRoutes::new();

        assert!(
            run_due(store, 1, false, &provider, &routes)
                .await?
                .attempts
                .is_empty()
        );
        assert_eq!(provider.0.get(), 0);
        let first = run_due(store, 1, true, &provider, &routes).await?;
        assert!(first.clean(), "{first:?}");
        let first = first.attempts[0].scan_id.unwrap();
        let before = evaluation::lifecycle(store, target, 0, 10, true).await?;
        assert_eq!(before["occurrences"], serde_json::json!([]));

        authorize().await?;
        let updated = run_due(store, 1, true, &provider, &routes).await?;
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
        let blocked = run_due(store, 1, true, &provider, &routes).await?;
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
