use std::time::UNIX_EPOCH;

use anyhow::{Result, ensure};
use clap::Subcommand;
use serde::Serialize;

use crate::evaluation;
use crate::providers::{AdvisoryProvider, Osv};
use crate::store::Store;

#[derive(Subcommand)]
pub enum ScheduleCommand {
    /// Enable recurring evaluation of a target's saved OSV matches.
    Set {
        #[arg(long)]
        target: i64,
        #[arg(long, value_parser = clap::value_parser!(u32).range(300..=604_800))]
        every_seconds: u32,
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

pub async fn configure(store: &Store, command: ScheduleCommand) -> Result<serde_json::Value> {
    match command {
        ScheduleCommand::Set {
            target,
            every_seconds,
            ..
        } => {
            ensure!(
                store
                    .latest_scan(target, Some(Osv.name()))
                    .await?
                    .is_some_and(|scan| scan.current_inventory && scan.current_provenance),
                "run an OSV scan for the current selection before scheduling evaluation"
            );
            Ok(serde_json::to_value(
                store
                    .schedule_evaluation(target, every_seconds, now()?)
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

#[derive(Serialize)]
pub struct RunSummary {
    pub attempts: Vec<Attempt>,
}

impl RunSummary {
    pub fn clean(&self) -> bool {
        self.attempts
            .iter()
            .all(|attempt| attempt.status == "succeeded")
    }
}

#[derive(Serialize)]
pub struct Attempt {
    target: i64,
    status: &'static str,
    evaluation_id: Option<i64>,
    error: Option<String>,
}

pub async fn run_due(store: &Store, limit: u8) -> Result<RunSummary> {
    let mut attempts = Vec::new();
    for _ in 0..limit {
        let Some(lease) = store.claim_due_evaluation(now()?).await? else {
            break;
        };
        let result = evaluation::evaluate(store, lease.target_id, &Osv, Some(&lease)).await;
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
            evaluation_id,
            error,
        });
    }
    Ok(RunSummary { attempts })
}

fn now() -> Result<i64> {
    Ok(i64::try_from(UNIX_EPOCH.elapsed()?.as_secs())?)
}
