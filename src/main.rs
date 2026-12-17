#![forbid(unsafe_code)]

mod api;
mod artifact;
mod behavior;
mod binary_identification;
mod ci;
mod cli;
mod config;
mod correlation;
mod deployed_reachability;
mod discovery;
mod discovery_sources;
mod doctor;
mod enrollment;
mod evaluation;
mod evidence;
mod finding_evidence;
mod function_reachability;
mod graph;
mod grype;
mod grype_remediation;
mod grype_triage;
mod input;
mod intelligence;
mod inventory;
mod inventory_policy;
mod java_reachability;
mod notify;
mod onboarding;
mod operator_gateway;
mod osv;
mod package_observations;
mod priority;
mod profile;
mod project_access;
mod provider_install;
mod provider_setup;
mod providers;
mod reachability;
mod reachability_osv;
mod reachability_semgrep;
mod remediation;
mod remediation_plan;
mod renovate;
mod risk_policy;
mod runtime;
mod scan;
mod schedule;
mod spdx;
mod ssvc;
mod store;
mod ticket;
mod ticket_sync;
mod vex;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::Cli;
pub(crate) use crate::cli::print_json;
use crate::config::Config;
use crate::inventory::parse_inventory;
use crate::osv::Osv;
use crate::store::{
    InventoryContext, InventoryOrigin, Store, advisory::AdvisoryStore, mysql::MysqlInventory,
    postgres::PostgresInventory,
};

const MAX_SBOM_BYTES: usize = 16 * 1024 * 1024;

fn main() -> ExitCode {
    execute(Cli::parse())
}

#[tokio::main(flavor = "current_thread")]
async fn execute(cli: Cli) -> ExitCode {
    match cli::run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ase: {error:#}");
            ExitCode::FAILURE
        }
    }
}
