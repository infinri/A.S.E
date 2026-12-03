#![forbid(unsafe_code)]

mod config;
mod discovery;
mod input;
mod inventory;
mod osv;
mod priority;
mod store;

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use serde::Serialize;

use crate::config::Config;
use crate::inventory::{Inventory, parse_cyclonedx};
use crate::store::Store;

const MAX_SBOM_BYTES: usize = 16 * 1024 * 1024;

#[derive(Parser)]
#[command(
    version,
    about = "Register software inventories and check known advisories"
)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[arg(long, global = true, conflicts_with = "config")]
    database: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize and validate the configured database.
    Init,
    /// Register a local path, repository, artifact or declared technology.
    Add {
        /// Source identifier recorded with this target.
        source: String,
        /// Short display name. Defaults to the source identifier.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        owner: Option<String>,
    },
    /// List registered targets as JSON.
    Targets,
    /// Validate and store a CycloneDX JSON inventory for a target.
    Import {
        file: PathBuf,
        #[arg(long)]
        target: i64,
    },
    /// Discover packages in a trusted local directory with an operator-verified Syft binary.
    Discover {
        directory: PathBuf,
        #[arg(long)]
        target: i64,
        #[arg(long)]
        syft: PathBuf,
        /// Expected SHA-256 of the extracted Syft executable.
        #[arg(long)]
        syft_sha256: String,
        /// Confirm that the directory can be read by a provider with the current user's permissions.
        #[arg(long)]
        trusted_directory: bool,
    },
    /// Show the latest inventory for a target.
    Inventory {
        #[arg(long)]
        target: i64,
        /// Return the exact input instead of the normalized view.
        #[arg(long)]
        raw: bool,
    },
    /// Show the latest stored OSV report and its inventory provenance.
    Findings {
        #[arg(long)]
        target: i64,
    },
    /// Explain the urgent-priority policy using explicitly supplied evidence.
    Prioritize {
        #[arg(long, conflicts_with = "vector")]
        cvss: Option<f64>,
        #[arg(long)]
        vector: Option<String>,
        #[arg(long)]
        epss: Option<f64>,
        #[arg(long)]
        kev: Option<bool>,
        #[arg(long)]
        ransomware: Option<bool>,
        #[arg(long)]
        installed: Option<bool>,
    },
    /// Match supported packages in an inventory against the public OSV service.
    Scan {
        #[arg(long)]
        target: i64,
        /// Authorize sending package names and versions to api.osv.dev for this run.
        #[arg(long)]
        allow_provider_upload: bool,
    },
}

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

fn osv_inputs(inventory: Inventory) -> (BTreeSet<String>, Coverage) {
    let mut inputs = BTreeSet::new();
    let mut skipped = Vec::new();
    for component in inventory.components {
        let package = component
            .purl
            .as_deref()
            .and_then(|value| value.parse::<packageurl::PackageUrl<'_>>().ok());

        if let Some(package) = package
            && package.version() == component.version.as_deref()
            && osv::supports_purl(&package.to_string())
        {
            inputs.insert(package.to_string());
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

async fn current_inventory(store: &Store, target: i64) -> Result<Vec<u8>> {
    store
        .latest_inventory(target)
        .await?
        .with_context(|| format!("target {target} has no inventory; import a CycloneDX JSON file"))
}

async fn save_inventory(store: &Store, target: i64, raw: &[u8]) -> Result<()> {
    let inventory = parse_cyclonedx(raw)?;
    let snapshot = store
        .import_inventory(target, raw, inventory.components.len())
        .await?;
    print_json(&snapshot)
}

fn print_json(value: &impl Serialize) -> Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, value)?;
    writeln!(stdout)?;
    Ok(())
}

async fn run(cli: Cli) -> Result<()> {
    let command = match cli.command {
        Command::Prioritize {
            cvss,
            vector,
            epss,
            kev,
            ransomware,
            installed,
        } => {
            return print_json(&priority::assess(priority::Signals {
                cvss,
                vector,
                epss,
                in_kev: kev,
                ransomware,
                installed,
            })?);
        }
        Command::Scan {
            allow_provider_upload: false,
            ..
        } => {
            bail!(
                "OSV receives package names and versions; authorize this run with --allow-provider-upload"
            );
        }
        Command::Discover {
            trusted_directory: false,
            ..
        } => {
            bail!(
                "Syft runs with local user permissions; authorize discovery with --trusted-directory"
            );
        }
        command => command,
    };

    let config = Config::load(cli.config.as_deref())?;
    let path = cli.database.as_deref().unwrap_or(config.database_path());
    let store = Store::open(path).await?;
    match command {
        Command::Prioritize { .. } => unreachable!("handled before opening storage"),
        Command::Init => print_json(&serde_json::json!({ "database": path, "driver": "sqlite" })),
        Command::Add {
            source,
            name,
            owner,
        } => {
            let name = name.as_deref().unwrap_or(&source);
            ensure!(!name.trim().is_empty(), "target name is required");
            ensure!(!source.trim().is_empty(), "target source is required");
            if let Some(owner) = &owner {
                ensure!(!owner.trim().is_empty(), "target owner cannot be blank");
            }
            print_json(&store.add_target(name, &source, owner.as_deref()).await?)
        }
        Command::Targets => print_json(&store.list_targets().await?),
        Command::Import { file, target } => {
            let raw = input::read_limited(&file, MAX_SBOM_BYTES)?;
            save_inventory(&store, target, &raw).await
        }
        Command::Discover {
            directory,
            target,
            syft,
            syft_sha256,
            ..
        } => {
            store.current_snapshot(target).await?;
            let raw = discovery::discover_directory(&directory, &syft, &syft_sha256).await?;
            save_inventory(&store, target, &raw).await
        }
        Command::Inventory { target, raw } => {
            let input = current_inventory(&store, target).await?;
            if raw {
                io::stdout().lock().write_all(&input)?;
                Ok(())
            } else {
                print_json(&parse_cyclonedx(&input)?)
            }
        }
        Command::Findings { target } => {
            let Some(scan) = store.latest_scan(target).await? else {
                return print_json(&serde_json::json!({
                    "target": target,
                    "status": "no_stored_scan",
                }));
            };
            let report: serde_json::Value =
                serde_json::from_slice(&scan.report).context("invalid stored scan report")?;
            print_json(&serde_json::json!({
                "target": target,
                "scan_id": scan.id,
                "snapshot_id": scan.snapshot_id,
                "current_inventory": scan.current_inventory,
                "provider": scan.provider,
                "completed_at": scan.completed_at,
                "report": report,
            }))
        }
        Command::Scan { target, .. } => {
            let snapshot = store.current_snapshot(target).await?.with_context(|| {
                format!("target {target} has no inventory; import a CycloneDX JSON file")
            })?;
            let inventory = parse_cyclonedx(&store.inventory_for_snapshot(snapshot.id).await?)?;
            let (inputs, coverage) = osv_inputs(inventory);
            if inputs.is_empty() {
                return print_json(&serde_json::json!({
                    "target": target,
                    "status": "no_eligible_components",
                    "coverage": coverage,
                }));
            }
            let inputs = inputs.into_iter().collect::<Vec<_>>();
            let report = osv::scan(&inputs).await?;
            let provider = report.provider;
            let report = serde_json::json!({
                "target": target,
                "snapshot_id": snapshot.id,
                "status": if coverage.skipped.is_empty() { "queried" } else { "partial" },
                "coverage": coverage,
                "provider_report": report,
            });
            let scan_id = store
                .record_scan(snapshot.id, provider, &serde_json::to_vec(&report)?)
                .await?;
            print_json(&serde_json::json!({
                "scan_id": scan_id,
                "report": report,
            }))
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ase: {error:#}");
            ExitCode::FAILURE
        }
    }
}
