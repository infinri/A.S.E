#![forbid(unsafe_code)]

mod config;
mod correlation;
mod discovery;
mod doctor;
mod evaluation;
mod grype;
mod grype_remediation;
mod input;
mod intelligence;
mod inventory;
mod notify;
mod osv;
mod priority;
mod provider_install;
mod provider_setup;
mod providers;
mod remediation;
mod scan;
mod schedule;
mod spdx;
mod store;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;

use crate::config::{Config, PostgresConfig, ServerDatabaseConfig};
use crate::discovery::SourceKind;
use crate::inventory::{Inventory, parse_inventory};
use crate::provider_setup::LocalProvider;
use crate::providers::{AdvisoryProvider, Osv};
use crate::scan::require_snapshot;
use crate::schedule::ScheduleCommand;
use crate::store::advisory::AdvisoryStore;
use crate::store::{
    InventoryContext, InventoryOrigin, Snapshot, Store, postgres::PostgresInventory,
};
use store::mysql::MysqlInventory;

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

#[derive(Clone, Copy, ValueEnum)]
enum ScanProvider {
    Osv,
    Grype,
}

impl ScanProvider {
    fn name(self) -> &'static str {
        match self {
            Self::Osv => Osv.name(),
            Self::Grype => grype::NAME,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Check the database migration ledger and configured local provider pins.
    Doctor,
    /// Inspect configuration and executable pins for local providers.
    Provider {
        #[command(subcommand)]
        command: provider_setup::ProviderCommand,
    },
    /// Queue, inspect, and deliver notifications for saved advisory evaluations.
    Notify {
        #[command(subcommand)]
        command: notify::NotifyCommand,
    },
    /// Manage time-bound advisory exceptions.
    Exception {
        #[command(subcommand)]
        command: store::exceptions::ExceptionCommand,
    },
    /// Initialize and validate the configured database.
    Init,
    /// Register a local path, repository, artifact or declared technology.
    Add {
        /// Existing local directory or a source identifier.
        source: String,
        /// Require and register this kind of local source.
        #[arg(long, value_enum)]
        source_kind: Option<SourceKind>,
        /// Short display name. Defaults to the source identifier.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        owner: Option<String>,
    },
    /// List registered targets as JSON.
    Targets,
    /// Validate and store a CycloneDX or SPDX 2.3 JSON inventory for a target.
    Import {
        file: PathBuf,
        #[arg(long)]
        target: i64,
        /// The operator's assertion about what this SBOM describes.
        #[arg(long, value_enum, default_value = "unknown")]
        context: InventoryContext,
    },
    /// Discover packages in a trusted local directory or OCI image archive.
    Discover {
        /// Override the target's registered local source.
        path: Option<PathBuf>,
        /// Kind of explicit path. Defaults to directory.
        #[arg(long, value_enum, requires = "path")]
        source_kind: Option<SourceKind>,
        #[arg(long)]
        target: i64,
        /// Override the configured Syft executable.
        #[arg(long, requires = "syft_sha256")]
        syft: Option<PathBuf>,
        /// Expected SHA-256 of the extracted Syft executable.
        #[arg(long, requires = "syft")]
        syft_sha256: Option<String>,
        /// Approve running the verified provider with local user permissions and this trusted source.
        #[arg(long, visible_alias = "trusted-directory")]
        trusted_source: bool,
    },
    /// Show the latest inventory for a target.
    Inventory {
        #[arg(long)]
        target: i64,
        /// Return the exact input instead of the normalized view.
        #[arg(long)]
        raw: bool,
    },
    /// Inspect local discovery availability and saved inventory eligibility for OSV.
    Coverage {
        #[arg(long)]
        target: i64,
    },
    /// Show the latest stored provider report and its inventory provenance.
    Findings {
        #[arg(long)]
        target: i64,
        #[arg(long, value_enum)]
        provider: Option<ScanProvider>,
    },
    /// Compare saved OSV and Grype matches for the same current inventory.
    Correlate {
        #[arg(long)]
        target: i64,
    },
    /// Enrich stored matches and persist a new advisory evaluation.
    Evaluate {
        #[arg(long)]
        target: i64,
        #[arg(long, value_enum, default_value = "osv")]
        provider: ScanProvider,
        /// Authorize lookup of public advisory and CVE IDs at OSV, CISA and FIRST.
        #[arg(long)]
        allow_advisory_lookup: bool,
    },
    /// Show the current persisted evaluation and a page of advisory occurrences.
    Lifecycle {
        #[arg(long)]
        target: i64,
        #[arg(long, default_value_t = 0)]
        after: i64,
        #[arg(long, default_value_t = 100)]
        limit: u16,
        /// Include the full saved advisory and source evidence.
        #[arg(long)]
        report: bool,
    },
    /// Verify a deployed fix against published advisory evidence.
    Remediate {
        #[arg(long)]
        target: i64,
        #[arg(long, value_enum, default_value = "osv")]
        provider: ScanProvider,
        #[arg(long)]
        occurrence: i64,
        #[arg(long)]
        allow_advisory_lookup: bool,
        /// Require a current Grype report and reject conflicting matches before recording an OSV fix.
        #[arg(long)]
        require_grype_check: bool,
    },
    /// Show recorded resolution and reopening evidence.
    RemediationHistory {
        #[arg(long)]
        target: i64,
        #[arg(long)]
        occurrence: i64,
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(i64).range(0..))]
        after: i64,
    },
    /// Configure persisted advisory evaluations for a target.
    Schedule {
        #[command(subcommand)]
        command: ScheduleCommand,
    },
    /// Run due evaluations once. A service timer can invoke this command periodically.
    RunDue {
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=16))]
        max_jobs: u8,
        /// Authorize package and version uploads for already opted-in rematch schedules.
        #[arg(long)]
        allow_provider_upload: bool,
        /// Authorize network lookups of public advisory and CVE identifiers.
        #[arg(long)]
        allow_advisory_lookup: bool,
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
    /// Match a stored inventory using a selected advisory provider.
    Scan {
        #[arg(long)]
        target: i64,
        #[arg(long, value_enum, default_value = "osv")]
        provider: ScanProvider,
        /// Authorize sending package names and versions to OSV.
        #[arg(long)]
        allow_provider_upload: bool,
        /// Absolute path to a verified Grype executable.
        #[arg(long, requires = "grype_sha256")]
        grype: Option<PathBuf>,
        /// Expected SHA-256 of the extracted Grype executable.
        #[arg(long, requires = "grype")]
        grype_sha256: Option<String>,
        /// Absolute path to a trusted, preseeded Grype schema 6 cache.
        #[arg(long)]
        grype_db_cache: Option<PathBuf>,
        /// Approve running Grype against the selected local inventory and cache.
        #[arg(long)]
        trusted_provider_data: bool,
    },
}

async fn save_inventory(
    store: InventoryDatabase<'_>,
    target: i64,
    raw: &[u8],
    origin: InventoryOrigin,
    context: InventoryContext,
) -> Result<()> {
    let inventory = parse_inventory(raw)?;
    let snapshot = store
        .import_inventory(target, raw, inventory.components.len(), origin, context)
        .await?;
    print_json(&snapshot)
}

async fn persist_scan(
    store: AdvisoryStore<'_>,
    snapshot: &Snapshot,
    provider: &str,
    report: serde_json::Value,
) -> Result<()> {
    let scan_id = store
        .record_scan(snapshot, provider, &serde_json::to_vec(&report)?)
        .await?;
    print_json(&serde_json::json!({ "scan_id": scan_id, "report": report }))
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
            provider: ScanProvider::Osv,
            allow_provider_upload: false,
            ..
        } => {
            bail!(
                "OSV receives package names and versions; authorize this run with --allow-provider-upload"
            );
        }
        Command::Scan {
            provider: ScanProvider::Grype,
            trusted_provider_data: false,
            ..
        } => {
            bail!(
                "Grype reads the selected inventory and trusted local cache; authorize with --trusted-provider-data"
            );
        }
        Command::Scan {
            provider: ScanProvider::Osv,
            grype,
            grype_sha256,
            grype_db_cache,
            trusted_provider_data,
            ..
        } if grype.is_some()
            || grype_sha256.is_some()
            || grype_db_cache.is_some()
            || trusted_provider_data =>
        {
            bail!("Grype options require --provider grype");
        }
        Command::Discover {
            trusted_source: false,
            ..
        } => {
            bail!(
                "Syft runs with local user permissions; authorize discovery with --trusted-source"
            );
        }
        Command::Remediate {
            provider: ScanProvider::Grype,
            require_grype_check: true,
            ..
        } => bail!("--require-grype-check applies to OSV remediation"),
        Command::Evaluate {
            provider: ScanProvider::Osv,
            allow_advisory_lookup: false,
            ..
        }
        | Command::Remediate {
            provider: ScanProvider::Osv,
            allow_advisory_lookup: false,
            ..
        } => {
            bail!("authorize public advisory lookups with --allow-advisory-lookup");
        }
        Command::Schedule {
            command:
                ScheduleCommand::Set {
                    allow_advisory_lookup: false,
                    ..
                },
        }
        | Command::RunDue {
            allow_advisory_lookup: false,
            ..
        } => {
            bail!("authorize public advisory lookups with --allow-advisory-lookup");
        }
        Command::Notify {
            command:
                notify::NotifyCommand::Deliver {
                    allow_notification_delivery: false,
                    ..
                },
        } => {
            bail!("authorize sending notifications with --allow-notification-delivery");
        }
        command => command,
    };

    let config = Config::load(cli.config.as_deref())?;
    if matches!(command, Command::Doctor) {
        let report = doctor::inspect(&config, cli.database.as_deref()).await;
        print_json(&report)?;
        ensure!(report.checks_passed, "doctor found a failed check");
        return Ok(());
    }
    if let Command::Discover {
        path,
        source_kind,
        target,
        syft,
        syft_sha256,
        ..
    } = command
    {
        let sqlite;
        let postgres;
        let mysql;
        let store = if let Some((_, db)) = config.mysql() {
            mysql = MysqlInventory::open(&db.url_env, db.tls_ca.as_deref()).await?;
            InventoryDatabase::Mysql(&mysql)
        } else if let Some(db) = config.postgres() {
            postgres = PostgresInventory::open(&db.url_env, db.tls_ca.as_deref()).await?;
            InventoryDatabase::Postgres(&postgres)
        } else {
            let path = cli.database.as_deref().unwrap_or(config.database_path());
            sqlite = Store::open(path).await?;
            InventoryDatabase::Sqlite(&sqlite)
        };
        let (syft, syft_sha256) = config.providers.executable(
            LocalProvider::Syft,
            syft.as_deref(),
            syft_sha256.as_deref(),
        )?;
        let registered_source = store.target_source(target).await?;
        let (source_kind, path) = match path {
            Some(path) => (source_kind.unwrap_or_default(), path),
            None => discovery::resolve_registered_source(&registered_source)?,
        };
        let raw = match source_kind {
            SourceKind::Directory => {
                discovery::discover_directory(&path, syft, syft_sha256).await?
            }
            SourceKind::OciArchive => {
                discovery::discover_oci_archive(&path, syft, syft_sha256).await?
            }
        };
        return save_inventory(
            store,
            target,
            &raw,
            InventoryOrigin::Syft,
            InventoryContext::Unknown,
        )
        .await;
    }
    if let Command::Provider { command } = command {
        return print_json(&config.providers.execute(command).await?);
    }
    if let Some((driver, mysql)) = config.mysql() {
        return match command {
            Command::Notify { .. }
            | Command::Remediate { .. }
            | Command::RemediationHistory { .. }
            | Command::Schedule { .. }
            | Command::RunDue { .. }
            | Command::Exception { .. }
            | Command::Findings { .. }
            | Command::Correlate { .. }
            | Command::Scan { .. }
            | Command::Evaluate { .. }
            | Command::Lifecycle { .. } => {
                let store = MysqlInventory::open(&mysql.url_env, mysql.tls_ca.as_deref()).await?;
                run_advisory(command, (&store).into(), &config).await
            }
            _ => run_mysql_inventory(command, driver, mysql).await,
        };
    }
    let path = cli.database.as_deref().unwrap_or(config.database_path());
    if let Some(postgres) = config.postgres() {
        return match command {
            Command::Notify { .. }
            | Command::Remediate { .. }
            | Command::RemediationHistory { .. }
            | Command::Schedule { .. }
            | Command::RunDue { .. }
            | Command::Exception { .. }
            | Command::Findings { .. }
            | Command::Correlate { .. }
            | Command::Scan { .. }
            | Command::Evaluate { .. }
            | Command::Lifecycle { .. } => {
                let store =
                    PostgresInventory::open(&postgres.url_env, postgres.tls_ca.as_deref()).await?;
                run_advisory(command, (&store).into(), &config).await
            }
            _ => run_postgres_inventory(command, postgres).await,
        };
    }
    let store = Store::open(path).await?;
    match command {
        Command::Prioritize { .. } | Command::Provider { .. } => {
            unreachable!("handled before opening storage")
        }
        Command::Init => print_json(&serde_json::json!({ "database": path, "driver": "sqlite" })),
        Command::Add { .. }
        | Command::Targets
        | Command::Import { .. }
        | Command::Inventory { .. }
        | Command::Coverage { .. } => {
            run_inventory(command, "sqlite", InventoryDatabase::Sqlite(&store)).await
        }
        command => run_advisory(command, (&store).into(), &config).await,
    }
}

async fn run_advisory(command: Command, store: AdvisoryStore<'_>, config: &Config) -> Result<()> {
    match command {
        Command::Notify { command } => match command {
            notify::NotifyCommand::Enqueue {
                evaluation,
                destination,
            } => print_json(
                &notify::enqueue(store, &config.notifications, evaluation, destination).await?,
            ),
            notify::NotifyCommand::Status { evaluation } => {
                print_json(&store.notification_deliveries(evaluation).await?)
            }
            notify::NotifyCommand::Deliver {
                destination,
                max_jobs,
                ..
            } => {
                let result =
                    notify::deliver(store, &config.notifications, destination, max_jobs).await?;
                print_json(&result)?;
                ensure!(
                    result.clean(),
                    "one or more notification destinations did not complete"
                );
                Ok(())
            }
        },
        Command::Remediate {
            target,
            occurrence,
            provider,
            require_grype_check,
            ..
        } => print_json(
            &remediation::verify(
                store,
                target,
                occurrence,
                provider.name(),
                require_grype_check,
            )
            .await?,
        ),
        Command::RemediationHistory {
            target,
            occurrence,
            after,
        } => print_json(&store.remediation_history(target, occurrence, after).await?),
        Command::Schedule { command } => print_json(&schedule::configure(store, command).await?),
        Command::RunDue {
            max_jobs,
            allow_provider_upload,
            ..
        } => {
            let result = schedule::run_due(
                store,
                max_jobs,
                allow_provider_upload,
                &Osv,
                &config.notification_routes,
            )
            .await?;
            print_json(&result)?;
            ensure!(
                result.clean(),
                "one or more scheduled evaluations did not complete"
            );
            Ok(())
        }
        Command::Exception { command } => {
            print_json(&store::exceptions::execute(store, command).await?)
        }
        Command::Correlate { target } => print_json(&correlation::correlate(store, target).await?),
        Command::Findings { target, provider } => {
            let Some(scan) = store
                .latest_scan(target, provider.map(ScanProvider::name))
                .await?
            else {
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
                "current_provenance": scan.current_provenance,
                "inventory_provenance": scan.provenance,
                "provider": scan.provider,
                "completed_at": scan.completed_at,
                "report": report,
            }))
        }
        Command::Evaluate {
            target,
            provider: ScanProvider::Grype,
            ..
        } => print_json(&grype_remediation::evaluate(store, target).await?),
        Command::Evaluate { target, .. } => {
            print_json(&evaluation::evaluate(store, target, &Osv, None, None).await?)
        }
        Command::Lifecycle {
            target,
            after,
            limit,
            report,
        } => print_json(&evaluation::lifecycle(store, target, after, limit, report).await?),
        Command::Scan {
            target,
            provider: ScanProvider::Grype,
            grype,
            grype_sha256,
            grype_db_cache,
            ..
        } => {
            let (grype, grype_sha256) = config.providers.executable(
                LocalProvider::Grype,
                grype.as_deref(),
                grype_sha256.as_deref(),
            )?;
            let cache = config.providers.grype_cache(grype_db_cache.as_deref())?;
            let snapshot = require_snapshot(store, target).await?;
            let inventory = store.inventory_for_snapshot(snapshot.id).await?;
            let output = grype::scan_cyclonedx(&inventory, grype, grype_sha256, cache).await?;
            let report = serde_json::json!({
                "target": target,
                "snapshot_id": snapshot.id,
                "inventory_provenance": snapshot.provenance,
                "status": "provider_report",
                "provider_report": output,
            });
            persist_scan(store, &snapshot, grype::NAME, report).await
        }
        Command::Scan {
            target,
            provider: ScanProvider::Osv,
            ..
        } => {
            let outcome = scan::match_osv(store, target, &Osv, None).await?;
            match outcome.scan_id {
                Some(id) => {
                    print_json(&serde_json::json!({"scan_id": id, "report": outcome.report}))
                }
                None => print_json(&outcome.report),
            }
        }
        _ => unreachable!("non-advisory commands are handled by their database dispatcher"),
    }
}

fn target_name<'a>(source: &'a str, name: Option<&'a str>, owner: Option<&str>) -> Result<&'a str> {
    let name = name.unwrap_or(source);
    ensure!(!name.trim().is_empty(), "target name is required");
    ensure!(!source.trim().is_empty(), "target source is required");
    if let Some(owner) = owner {
        ensure!(!owner.trim().is_empty(), "target owner cannot be blank");
    }
    Ok(name)
}

fn print_inventory(snapshot: Snapshot, input: &[u8], raw: bool) -> Result<()> {
    if raw {
        io::stdout().lock().write_all(input)?;
        return Ok(());
    }

    #[derive(Serialize)]
    struct InventoryView {
        #[serde(flatten)]
        inventory: Inventory,
        snapshot: Snapshot,
    }
    print_json(&InventoryView {
        inventory: parse_inventory(input)?,
        snapshot,
    })
}

async fn run_postgres_inventory(command: Command, config: &PostgresConfig) -> Result<()> {
    ensure!(
        matches!(
            command,
            Command::Init
                | Command::Add { .. }
                | Command::Targets
                | Command::Import { .. }
                | Command::Inventory { .. }
                | Command::Coverage { .. }
        ),
        "this command requires SQLite; PostgreSQL supports inventory, scans, advisory evidence and exceptions"
    );
    let store = PostgresInventory::open(&config.url_env, config.tls_ca.as_deref()).await?;
    run_inventory(command, "postgresql", InventoryDatabase::Postgres(&store)).await
}

async fn run_mysql_inventory(
    command: Command,
    driver: &str,
    config: &ServerDatabaseConfig,
) -> Result<()> {
    ensure!(
        matches!(
            command,
            Command::Init
                | Command::Add { .. }
                | Command::Targets
                | Command::Import { .. }
                | Command::Inventory { .. }
                | Command::Coverage { .. }
        ),
        "this command requires SQLite; the current {driver} profile supports inventory registration, import and inspection"
    );
    let store = MysqlInventory::open(&config.url_env, config.tls_ca.as_deref()).await?;
    run_inventory(command, driver, InventoryDatabase::Mysql(&store)).await
}

enum InventoryDatabase<'a> {
    Sqlite(&'a Store),
    Postgres(&'a PostgresInventory),
    Mysql(&'a MysqlInventory),
}

impl InventoryDatabase<'_> {
    async fn add_target(
        &self,
        name: &str,
        source: &str,
        owner: Option<&str>,
    ) -> Result<store::Target> {
        match self {
            Self::Sqlite(store) => store.add_target(name, source, owner).await,
            Self::Postgres(store) => store.add_target(name, source, owner).await,
            Self::Mysql(store) => store.add_target(name, source, owner).await,
        }
    }

    async fn list_targets(&self) -> Result<Vec<store::Target>> {
        match self {
            Self::Sqlite(store) => store.list_targets().await,
            Self::Postgres(store) => store.list_targets().await,
            Self::Mysql(store) => store.list_targets().await,
        }
    }

    async fn target_source(&self, target: i64) -> Result<String> {
        match self {
            Self::Sqlite(store) => store.target_source(target).await,
            Self::Postgres(store) => store.target_source(target).await,
            Self::Mysql(store) => store.target_source(target).await,
        }
    }

    async fn import_inventory(
        &self,
        target: i64,
        raw: &[u8],
        count: usize,
        origin: InventoryOrigin,
        context: InventoryContext,
    ) -> Result<Snapshot> {
        match self {
            Self::Sqlite(store) => {
                store
                    .import_inventory(target, raw, count, origin, context)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .import_inventory(target, raw, count, origin, context)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .import_inventory(target, raw, count, origin, context)
                    .await
            }
        }
    }

    async fn current_snapshot(&self, target: i64) -> Result<Option<Snapshot>> {
        match self {
            Self::Sqlite(store) => store.current_snapshot(target).await,
            Self::Postgres(store) => store.current_snapshot(target).await,
            Self::Mysql(store) => store.current_snapshot(target).await,
        }
    }

    async fn inventory_for_snapshot(&self, snapshot: i64) -> Result<Vec<u8>> {
        match self {
            Self::Sqlite(store) => store.inventory_for_snapshot(snapshot).await,
            Self::Postgres(store) => store.inventory_for_snapshot(snapshot).await,
            Self::Mysql(store) => store.inventory_for_snapshot(snapshot).await,
        }
    }
}

async fn run_inventory(command: Command, driver: &str, store: InventoryDatabase<'_>) -> Result<()> {
    match command {
        Command::Init => {
            print_json(&serde_json::json!({ "driver": driver, "profile": "inventory" }))
        }
        Command::Add {
            source,
            source_kind,
            name,
            owner,
        } => {
            let name = target_name(&source, name.as_deref(), owner.as_deref())?;
            let recorded_source = discovery::registration_source(&source, source_kind)?;
            print_json(
                &store
                    .add_target(name, &recorded_source, owner.as_deref())
                    .await?,
            )
        }
        Command::Targets => print_json(&store.list_targets().await?),
        Command::Import {
            file,
            target,
            context,
        } => {
            let raw = input::read_limited(&file, MAX_SBOM_BYTES)?;
            save_inventory(store, target, &raw, InventoryOrigin::Import, context).await
        }
        Command::Inventory { target, raw } => {
            let snapshot = store.current_snapshot(target).await?.with_context(|| {
                format!(
                    "target {target} has no inventory; import a CycloneDX or SPDX 2.3 JSON file"
                )
            })?;
            let input = store.inventory_for_snapshot(snapshot.id).await?;
            print_inventory(snapshot, &input, raw)
        }
        Command::Coverage { target } => {
            let source = store.target_source(target).await?;
            let source_kind = discovery::registered_source(&source).map(|(kind, _)| kind.name());
            let snapshot = store.current_snapshot(target).await?;
            let osv = match &snapshot {
                Some(snapshot) => {
                    let raw = store.inventory_for_snapshot(snapshot.id).await?;
                    scan::osv_eligibility(parse_inventory(&raw)?)
                }
                None => serde_json::json!({"status": "no_inventory"}),
            };
            print_json(&serde_json::json!({
                "target": target,
                "registered_local_source_kind": source_kind,
                "inventory": snapshot,
                "osv_eligibility": osv,
            }))
        }
        _ => unreachable!("unsupported server command was rejected before opening storage"),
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
