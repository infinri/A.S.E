#![forbid(unsafe_code)]

mod api;
mod artifact;
mod behavior;
mod binary_identification;
mod ci;
mod config;
mod correlation;
mod discovery;
mod discovery_sources;
mod doctor;
mod enrollment;
mod evaluation;
mod function_reachability;
mod graph;
mod grype;
mod grype_remediation;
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
mod risk_policy;
mod runtime;
mod scan;
mod schedule;
mod spdx;
mod ssvc;
mod store;
mod ticket;
mod vex;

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
    about = "A.S.E. V2: Register software inventories and check known advisories"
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

#[derive(clap::Args)]
struct DiscoverArgs {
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
    /// Fetch the registered source inventory, optionally allowing passive generation with verified Syft.
    #[arg(long, conflicts_with_all = ["path", "syft"])]
    allow_source_lookup: bool,
    /// Approve running the verified provider with local user permissions and this trusted source.
    #[arg(long, visible_alias = "trusted-directory")]
    trusted_source: bool,
}

#[derive(clap::Args)]
struct PrioritizeArgs {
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
    #[command(flatten)]
    simulation: risk_policy::Options,
}

#[derive(clap::Args)]
struct SourcesArgs {
    source: String,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=10000))]
    page: u32,
    /// Continue an OCI registry tag listing after this tag.
    #[arg(long)]
    after_tag: Option<String>,
    /// Resolve an OCI image tag to an immutable registration source.
    #[arg(long, conflicts_with_all = ["after_tag", "page"])]
    resolve_digest: bool,
    /// Send the organization or repository name to its metadata service.
    #[arg(long)]
    allow_source_lookup: bool,
}

#[derive(clap::Args)]
struct ScanArgs {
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
}

#[derive(Subcommand)]
enum Command {
    /// Compare dependency findings between immutable Git commits using offline providers.
    Ci(ci::Options),
    /// Preview or apply a verified remediation label to a bound GitHub issue.
    SyncTicket(ticket::Options),
    /// List exact urgent occurrences for a configured ticket routing destination.
    TicketCandidates(ticket::Candidates),
    /// Verify a signed SLSA v1 build attestation for a local artifact.
    VerifyProvenance(artifact::ProvenanceOptions),
    /// Verify artifact bytes against a Sigstore-authenticated publisher checksum manifest.
    VerifyArtifact(artifact::Options),
    /// Inspect Go reachability evidence in a saved govulncheck JSON stream.
    Reachability(reachability::Options),
    /// Record or inspect deployed Java bytecode reachability.
    JavaReachability {
        #[command(subcommand)]
        command: java_reachability::Command,
    },
    /// Verify signed function analysis against the selected deployed inventory.
    FunctionReachability {
        #[command(subcommand)]
        command: function_reachability::Command,
    },
    /// Inspect Semgrep reachability evidence in a saved Supply Chain JSON report.
    SemgrepReachability(reachability_semgrep::Options),
    /// Inspect experimental Rust symbol signals in saved OSV-Scanner JSON.
    RustReachability(reachability_osv::Options),
    /// Simulate the CISA Coordinator decision from a saved public CVE record.
    Ssvc(ssvc::Options),
    /// Inspect CycloneDX VEX claims for an advisory against the selected inventory.
    Vex(vex::Options),
    /// Read a page of the organization API mutation journal.
    Audit {
        #[arg(long, default_value_t = 0)]
        after: i64,
    },
    /// Inspect static package behavior evidence from a saved GuardDog scan.
    PackageBehavior(behavior::Options),
    /// Summarize dynamic package observations from a saved OpenSSF Package Analysis report.
    PackageObservations(package_observations::Options),
    /// Manage organization-wide package behavior evidence and reviews.
    PackageBehaviorReview {
        #[command(subcommand)]
        command: store::package_behavior::Command,
    },
    /// Read historical OSV priorities and approved business policy decisions for a target.
    RiskHistory {
        #[arg(long)]
        target: i64,
        #[arg(long, default_value_t = 0)]
        after: i64,
    },
    /// Export cross-target exposure and remediation deadlines for an exact advisory.
    Exposure(store::exposure::Query),
    /// Export a self-hosted Renovate configuration for one reviewed finding.
    RenovateConfig {
        #[arg(long)]
        target: i64,
        #[command(flatten)]
        selection: remediation_plan::Selection,
        /// Permit PR orchestration for this exact reviewed scan. Default is a full dry run.
        #[arg(long)]
        approve_scan: Option<i64>,
        /// Request this repository reviewer (repeatable, GitHub teams use team:slug).
        #[arg(long)]
        reviewer: Vec<String>,
    },
    /// Plan a dependency update from the selected Grype finding.
    RemediationPlan {
        #[arg(long)]
        target: i64,
        #[command(flatten)]
        selection: remediation_plan::Selection,
    },
    /// Evaluate local license rules and dated lifecycle evidence for the selected inventory.
    InventoryPolicy {
        /// Fail when selected policy evidence denies a component or remains unknown.
        #[arg(long, value_enum)]
        gate: Option<inventory_policy::Gate>,
        #[arg(long)]
        target: i64,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        as_of: chrono::NaiveDate,
    },
    /// Import a reviewed endoflife.date product cycle for an exact package version.
    LifecycleEvidence(inventory_policy::LifecycleInput),
    /// Copy a consistent inventory and monitoring snapshot into an empty configured database.
    MigrateDatabase {
        /// Database profile for the destination. Keep destination workers stopped during cutover.
        #[arg(long)]
        to_config: PathBuf,
        /// Compare existing business records and emit their verified hashes.
        #[arg(long)]
        verify_only: bool,
    },
    /// Run the foreground monitoring worker for the configured schedules.
    Start(onboarding::Start),
    /// Serve the operator dashboard and API on IPv4 loopback.
    Serve {
        #[arg(long, default_value_t = 8787)]
        port: u16,
    },
    /// Check the database migration ledger and configured local provider pins.
    Doctor,
    /// Inspect or update provider permissions and owner routing in the active profile.
    Profile {
        #[command(subcommand)]
        command: profile::ProfileCommand,
    },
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
    Init {
        #[command(flatten)]
        setup: onboarding::Setup,
    },
    /// Register a local path, repository, artifact or declared technology.
    Add {
        /// Existing local path or a source identifier.
        source: String,
        /// Approve hourly local inventory refresh and offline Grype scans of this trusted path.
        #[arg(long, conflicts_with = "version")]
        monitor_local: bool,
        /// Register this product and version as declared infrastructure inventory.
        #[arg(long, conflicts_with = "source_kind")]
        version: Option<String>,
        /// Require and register this kind of local source.
        #[arg(long, value_enum)]
        source_kind: Option<SourceKind>,
        /// Short display name. Defaults to the source identifier.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        owner: Option<String>,
    },
    /// Register missing repositories and images from a local catalog page in one transaction.
    AddBatch {
        file: PathBuf,
        /// Owner for newly registered targets.
        #[arg(long)]
        owner: Option<String>,
    },
    /// Register visible repositories from every page of a hosted organization catalog.
    SyncRepositories {
        organization: String,
        /// Assign this owner to newly registered targets.
        #[arg(long)]
        owner: String,
        /// Include GitLab projects under nested groups.
        #[arg(long)]
        include_subgroups: bool,
        /// Authorize read-only catalog requests for this organization.
        #[arg(long, required = true)]
        allow_source_lookup: bool,
    },
    /// List a page of organization repositories or container image tags.
    Sources(SourcesArgs),
    /// Reassign a target to the owner used for notification routing.
    AssignOwner {
        #[arg(long)]
        target: i64,
        #[arg(long)]
        owner: String,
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
    /// Discover packages in a trusted local directory, file or OCI image archive.
    Discover(DiscoverArgs),
    /// Show the latest inventory for a target.
    Inventory {
        #[arg(long)]
        target: i64,
        /// Return the exact input instead of the normalized view.
        #[arg(long)]
        raw: bool,
    },
    /// Inspect declared package dependencies and reverse dependents in the selected inventory.
    Graph {
        #[arg(long)]
        target: i64,
        #[command(flatten)]
        query: graph::Query,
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
        /// Authorize verified Syft and Grype on registered sources and trusted provider caches.
        #[arg(long)]
        trusted_local_providers: bool,
        /// Allow a scheduled lookup for exactly this registered remote source.
        #[arg(long)]
        refresh_source: Option<String>,
    },
    /// Explain the urgent-priority policy using explicitly supplied evidence.
    Prioritize(PrioritizeArgs),
    /// Match a stored inventory using a selected advisory provider.
    Scan(ScanArgs),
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
    let mut command = match cli.command {
        Command::VerifyProvenance(options) => return artifact::provenance(options).await,
        Command::VerifyArtifact(options) => return artifact::run(options).await,
        Command::PackageBehavior(options) => return behavior::run(options),
        Command::PackageObservations(options) => return package_observations::run(options),
        Command::Reachability(options) => return reachability::run(options),
        Command::RustReachability(options) => return reachability_osv::run(options),
        Command::SemgrepReachability(options) => return reachability_semgrep::run(options),
        Command::LifecycleEvidence(input) => {
            return print_json(&inventory_policy::lifecycle_evidence(input)?);
        }
        Command::Ssvc(options) => return ssvc::run(options),
        Command::Sources(SourcesArgs {
            source,
            page,
            after_tag,
            resolve_digest,
            allow_source_lookup,
        }) => {
            ensure!(
                allow_source_lookup,
                "authorize source metadata requests with --allow-source-lookup"
            );
            if resolve_digest {
                return print_json(&discovery_sources::resolve_image(&source).await?);
            }
            return print_json(
                &discovery_sources::catalog(&source, page, after_tag.as_deref(), false).await?,
            );
        }
        Command::Prioritize(PrioritizeArgs {
            cvss,
            vector,
            epss,
            kev,
            ransomware,
            installed,
            simulation,
        }) => {
            let baseline = priority::assess(priority::Signals {
                cvss,
                vector,
                epss,
                in_kev: kev,
                ransomware,
                installed,
            })?;
            return risk_policy::run(simulation, baseline);
        }
        Command::Scan(ScanArgs {
            provider: ScanProvider::Osv,
            allow_provider_upload: false,
            ..
        }) => {
            bail!(
                "OSV receives package names and versions; authorize this run with --allow-provider-upload"
            );
        }
        Command::Scan(ScanArgs {
            provider: ScanProvider::Grype,
            trusted_provider_data: false,
            ..
        }) => {
            bail!(
                "Grype reads the selected inventory and trusted local cache; authorize with --trusted-provider-data"
            );
        }
        Command::Scan(ScanArgs {
            provider: ScanProvider::Osv,
            grype,
            grype_sha256,
            grype_db_cache,
            trusted_provider_data,
            ..
        }) if grype.is_some()
            || grype_sha256.is_some()
            || grype_db_cache.is_some()
            || trusted_provider_data =>
        {
            bail!("Grype options require --provider grype");
        }
        Command::Discover(DiscoverArgs {
            trusted_source: false,
            allow_source_lookup: false,
            ..
        }) => {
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
                    scan_grype: false,
                    refresh_inventory: false,
                    ..
                },
        }
        | Command::RunDue {
            allow_advisory_lookup: false,
            trusted_local_providers: false,
            refresh_source: None,
            ..
        } => {
            bail!(
                "authorize public advisory lookups with --allow-advisory-lookup or explicitly select local provider work"
            );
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

    let implicit_profile = if cli.config.is_none()
        && cli.database.is_none()
        && std::env::var_os("ASE_CONFIG").is_none()
        && !std::path::Path::new("ase.db").try_exists()?
    {
        onboarding::default_profile()
    } else {
        None
    };
    if let (Some(path), Command::Init { setup }) = (&implicit_profile, &mut command) {
        onboarding::offer_setup(setup, path)?;
    }
    if let Command::Init { setup } = &command
        && setup.setup.is_some()
    {
        ensure!(
            cli.config.is_none() && cli.database.is_none(),
            "use --setup for the new profile without --config or --database"
        );
        return print_json(&onboarding::initialize(setup).await?);
    }
    let profile = cli.config.or_else(|| {
        cli.database
            .is_none()
            .then(|| std::env::var_os("ASE_CONFIG").map(PathBuf::from))
            .flatten()
    });
    let profile = profile
        .or_else(|| implicit_profile.filter(|path| path.is_file()))
        .map(std::path::absolute)
        .transpose()?;
    let config = Config::load(profile.as_deref())?;
    if let Command::TicketCandidates(options) = command {
        let db = runtime::Database::open(&config, cli.database.as_deref()).await?;
        return print_json(&ticket::candidates(&db, options).await?);
    }
    if let Command::SyncTicket(options) = command {
        let db = runtime::Database::open(&config, cli.database.as_deref()).await?;
        return print_json(&ticket::sync(&db, options).await?);
    }
    if let Command::SyncRepositories {
        organization,
        owner,
        include_subgroups,
        ..
    } = command
    {
        ensure!(!owner.trim().is_empty(), "target owner cannot be blank");
        let db = runtime::Database::open(&config, cli.database.as_deref()).await?;
        let pages =
            enrollment::refresh_organization(&db, &organization, Some(&owner), include_subgroups)
                .await?;
        return print_json(
            &serde_json::json!({"organization":organization, "include_subgroups":include_subgroups,
            "visibility":"repositories visible to catalog credentials", "owner_for_new_targets":owner, "pages":pages}),
        );
    }
    if let Command::RenovateConfig {
        target,
        selection,
        approve_scan,
        reviewer,
    } = command
    {
        let db = runtime::Database::open(&config, cli.database.as_deref()).await?;
        return print_json(
            &remediation_plan::renovate_config(&db, target, &selection, approve_scan, &reviewer)
                .await?,
        );
    }
    if let Command::Ci(options) = command {
        return ci::run(options, &config.providers).await;
    }
    if let Command::Graph { target, query } = command {
        let (snapshot, inventory) =
            store::read_inventory(&config, cli.database.as_deref(), target).await?;
        return print_json(
            &serde_json::json!({"snapshot": snapshot, "graph": graph::analyze(&inventory, &query)?}),
        );
    }
    if let Command::Vex(options) = command {
        let (snapshot, inventory) =
            store::read_inventory(&config, cli.database.as_deref(), options.target).await?;
        let raw = input::read_limited(&options.document, MAX_SBOM_BYTES)?;
        let mut report = vex::evaluate(&inventory, &raw, &options.advisory)?;
        if let (Some(key), Some(path)) = (&options.trusted_key, &options.signature) {
            let signature = input::read_limited(path, 64)?;
            let fingerprint = vex::authenticate(&raw, key, &signature)?;
            report["authority"] = serde_json::json!("operator_pinned_ed25519");
            report["public_key_sha256"] = serde_json::json!(fingerprint);
        }
        return print_json(&serde_json::json!({"snapshot":snapshot, "evidence":report}));
    }
    if let Command::Add {
        source,
        version: None,
        source_kind: None,
        monitor_local,
        ..
    } = &mut command
        && !*monitor_local
        && config.worker.trusted_local_providers
    {
        *monitor_local = onboarding::offer_monitor(source)?;
    }
    if let Command::InventoryPolicy {
        gate,
        target,
        policy,
        as_of,
    } = command
    {
        let (snapshot, inventory) =
            store::read_inventory(&config, cli.database.as_deref(), target).await?;
        let bytes = input::read_limited(&policy, 1024 * 1024)?;
        let report = inventory_policy::evaluate(&snapshot, &inventory, &bytes, as_of, gate)?;
        print_json(&report)?;
        ensure!(
            gate.is_none() || report["gate"]["passed"] == true,
            "inventory policy gate blocked"
        );
        return Ok(());
    }
    if let Command::MigrateDatabase {
        to_config,
        verify_only,
    } = command
    {
        if config.mysql().is_none() && config.postgres().is_none() {
            ensure!(
                cli.database
                    .as_deref()
                    .unwrap_or(config.database_path())
                    .is_file(),
                "source SQLite database must already exist"
            );
        }
        let destination = Config::load(Some(&to_config))?;
        if verify_only && destination.mysql().is_none() && destination.postgres().is_none() {
            ensure!(
                destination.database_path().is_file(),
                "verification requires an existing destination SQLite database"
            );
        }
        let source = runtime::Database::open(&config, cli.database.as_deref()).await?;
        let destination = runtime::Database::open(&destination, None).await?;
        return print_json(&store::portable::transfer(&source, &destination, verify_only).await?);
    }
    if let Command::Profile { command } = command {
        let path = profile
            .as_deref()
            .context("select a configuration profile")?;
        return print_json(&profile::execute(path, command)?);
    }
    if let Command::Start(start) = command {
        return onboarding::work(&config, cli.database.as_deref(), profile.as_deref(), start).await;
    }
    if let Command::Serve { port } = command {
        return api::serve(config, cli.database, profile, port).await;
    }
    if matches!(command, Command::Doctor) {
        let report = doctor::inspect(&config, cli.database.as_deref()).await;
        print_json(&report)?;
        ensure!(report.checks_passed, "doctor found a failed check");
        return Ok(());
    }
    if matches!(
        command,
        Command::Add {
            monitor_local: true,
            ..
        }
    ) {
        for provider in [LocalProvider::Syft, LocalProvider::Grype] {
            config
                .providers
                .execute(provider_setup::ProviderCommand::Verify { provider })
                .await?;
        }
    }
    if let Command::Discover(DiscoverArgs {
        path,
        source_kind,
        target,
        syft,
        syft_sha256,
        allow_source_lookup,
        trusted_source,
    }) = command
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
        let registered_source = store.target_source(target).await?;
        if allow_source_lookup {
            let (raw, origin) = discovery_sources::repository_inventory(
                &registered_source,
                trusted_source.then_some(&config.providers),
            )
            .await?;
            let context = origin.refresh_context();
            return save_inventory(store, target, &raw, origin, context).await;
        }
        let (syft, syft_sha256) = config.providers.executable(
            LocalProvider::Syft,
            syft.as_deref(),
            syft_sha256.as_deref(),
        )?;
        let (source_kind, path) = match path {
            Some(path) => (source_kind.unwrap_or_default(), path),
            None => discovery::resolve_registered_source(&registered_source)?,
        };
        let raw = discovery::discover_configured_local(
            source_kind,
            &path,
            syft,
            syft_sha256,
            &config.providers,
        )
        .await?;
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
            | Command::Audit { .. }
            | Command::RiskHistory { .. }
            | Command::JavaReachability { .. }
            | Command::FunctionReachability { .. }
            | Command::Exposure(_)
            | Command::PackageBehaviorReview { .. }
            | Command::RemediationPlan { .. }
            | Command::Correlate { .. }
            | Command::Scan(_)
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
            | Command::Audit { .. }
            | Command::RiskHistory { .. }
            | Command::JavaReachability { .. }
            | Command::FunctionReachability { .. }
            | Command::Exposure(_)
            | Command::PackageBehaviorReview { .. }
            | Command::RemediationPlan { .. }
            | Command::Correlate { .. }
            | Command::Scan(_)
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
        Command::Prioritize(_) | Command::Provider { .. } => {
            unreachable!("handled before opening storage")
        }
        Command::Init { .. } => {
            print_json(&serde_json::json!({ "database": path, "driver": "sqlite" }))
        }
        Command::Add { .. }
        | Command::AddBatch { .. }
        | Command::AssignOwner { .. }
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
                let result = notify::deliver(store, config, destination, max_jobs).await?;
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
            allow_advisory_lookup,
            trusted_local_providers,
            refresh_source,
        } => {
            let permissions = store::schedule::WorkerPermissions {
                allow_provider_upload,
                allow_advisory_lookup,
                trusted_local_providers,
                refresh_source: refresh_source.as_deref(),
            };
            let result = schedule::run_due(store, max_jobs, &permissions, &Osv, config).await?;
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
        Command::Audit { after } => print_json(&store.audit_events(after).await?),
        Command::FunctionReachability { command } => {
            print_json(&function_reachability::execute(store, command).await?)
        }
        Command::JavaReachability { command } => {
            print_json(&java_reachability::execute(store, command).await?)
        }
        Command::RiskHistory { target, after } => {
            print_json(&store.risk_history(target, after).await?)
        }
        Command::PackageBehaviorReview { command } => {
            print_json(&store::package_behavior::execute(store, config, command).await?)
        }
        Command::Exposure(query) => print_json(
            &store::exposure::report(store, &query, config.remediation_sla.as_ref()).await?,
        ),
        Command::RemediationPlan { target, selection } => {
            print_json(&remediation_plan::build(store, target, &selection).await?)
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
        Command::Evaluate { target, .. } => print_json(
            &evaluation::evaluate(store, target, &Osv, None, &config.business_risk, None).await?,
        ),
        Command::Lifecycle {
            target,
            after,
            limit,
            report,
        } => print_json(&evaluation::lifecycle(store, target, after, limit, report).await?),
        Command::Scan(ScanArgs {
            target,
            provider: ScanProvider::Grype,
            grype,
            grype_sha256,
            grype_db_cache,
            ..
        }) => {
            let (grype, grype_sha256) = config.providers.executable(
                LocalProvider::Grype,
                grype.as_deref(),
                grype_sha256.as_deref(),
            )?;
            let cache = config.providers.grype_cache(grype_db_cache.as_deref())?;
            let snapshot = require_snapshot(store, target).await?;
            let report = scan::grype_report(store, &snapshot, grype, grype_sha256, cache).await?;
            persist_scan(store, &snapshot, grype::NAME, report).await
        }
        Command::Scan(ScanArgs {
            target,
            provider: ScanProvider::Osv,
            ..
        }) => {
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
            Command::Init { .. }
                | Command::Add { .. }
                | Command::AddBatch { .. }
                | Command::AssignOwner { .. }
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
            Command::Init { .. }
                | Command::Add { .. }
                | Command::AddBatch { .. }
                | Command::AssignOwner { .. }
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
    async fn register_target(
        &self,
        name: &str,
        source: &str,
        owner: Option<&str>,
        registration: store::Registration<'_>,
    ) -> Result<store::Target> {
        match self {
            Self::Sqlite(store) => {
                store
                    .register_target(name, source, owner, registration)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .register_target(name, source, owner, registration)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .register_target(name, source, owner, registration)
                    .await
            }
        }
    }

    async fn assign_owner(&self, target: i64, owner: &str) -> Result<bool> {
        ensure!(!owner.trim().is_empty(), "target owner cannot be blank");
        match self {
            Self::Sqlite(store) => store.assign_owner(target, owner).await,
            Self::Postgres(store) => store.assign_owner(target, owner).await,
            Self::Mysql(store) => store.assign_owner(target, owner).await,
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

async fn register_inventory_target(
    store: InventoryDatabase<'_>,
    source: &str,
    name: Option<&str>,
    owner: Option<&str>,
    version: Option<&str>,
    source_kind: Option<SourceKind>,
    monitor_local: bool,
) -> Result<store::Target> {
    let name = target_name(source, name, owner)?;
    let declaration;
    let (recorded, registration) = if let Some(version) = version {
        declaration = discovery_sources::declaration(source, version)?;
        (
            format!("technology:{source}"),
            store::Registration::Declaration(&declaration),
        )
    } else if monitor_local {
        let recorded =
            discovery::registration_source(source, Some(source_kind.unwrap_or_default()))?;
        (
            recorded,
            store::Registration::LocalMonitor(schedule::now()?),
        )
    } else {
        let recorded = if source_kind.is_none()
            && let Some(remote) = discovery_sources::registered_remote(source)?
        {
            remote
        } else {
            discovery::registration_source(source, source_kind)?
        };
        (recorded, store::Registration::Target)
    };
    store
        .register_target(name, &recorded, owner, registration)
        .await
}

async fn run_inventory(command: Command, driver: &str, store: InventoryDatabase<'_>) -> Result<()> {
    match command {
        Command::Init { .. } => {
            print_json(&serde_json::json!({ "driver": driver, "profile": "inventory" }))
        }
        Command::Add {
            source,
            version,
            source_kind,
            monitor_local,
            name,
            owner,
        } => print_json(
            &register_inventory_target(
                store,
                &source,
                name.as_deref(),
                owner.as_deref(),
                version.as_deref(),
                source_kind,
                monitor_local,
            )
            .await?,
        ),
        Command::AddBatch { file, owner } => {
            print_json(&store::bulk::register(store, &file, owner.as_deref()).await?)
        }
        Command::AssignOwner { target, owner } => {
            ensure!(
                store.assign_owner(target, &owner).await?,
                "target does not exist"
            );
            print_json(&serde_json::json!({"target":target, "owner":owner}))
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

fn main() -> ExitCode {
    execute(Cli::parse())
}

#[tokio::main(flavor = "current_thread")]
async fn execute(cli: Cli) -> ExitCode {
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ase: {error:#}");
            ExitCode::FAILURE
        }
    }
}
