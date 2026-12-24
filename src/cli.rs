use std::{
    io::{self, Write},
    path::PathBuf,
};

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;

use crate::{
    artifact, behavior, ci,
    discovery::SourceKind,
    enrollment, evidence, function_reachability, graph, grype, inventory_policy, java_reachability,
    notify, onboarding,
    osv::Osv,
    package_observations, profile, provider_setup,
    providers::AdvisoryProvider,
    reachability, reachability_osv, reachability_semgrep, remediation_plan, renovate, risk_policy,
    schedule::ScheduleCommand,
    ssvc,
    store::{self, InventoryContext},
    ticket, ticket_sync, vex,
};

mod browser_auth;
mod dispatch;
pub(crate) use dispatch::run;

#[derive(Parser)]
#[command(
    version,
    about = "A.S.E. V2: Register software inventories and check known advisories"
)]
pub(crate) struct Cli {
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
    /// JSON file containing the selected observation ID and its reviewed package URLs.
    #[arg(long, requires = "allow_provider_upload")]
    approved_selectors: Option<PathBuf>,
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

// Separate argument builders keep Clap from reserving every option on one stack frame.
#[derive(clap::Args)]
struct RenovateConfigArgs {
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
}

#[derive(clap::Args)]
struct InventoryPolicyArgs {
    /// Fail when selected policy evidence denies a component or remains unknown.
    #[arg(long, value_enum)]
    gate: Option<inventory_policy::Gate>,
    #[arg(long)]
    target: i64,
    #[arg(long)]
    policy: PathBuf,
    #[arg(long)]
    as_of: chrono::NaiveDate,
}

#[derive(clap::Args)]
struct AddArgs {
    #[command(flatten)]
    registration: enrollment::Registration,
    /// Approve hourly local inventory refresh and offline Grype scans of this trusted path.
    #[arg(long, conflicts_with = "version")]
    monitor_local: bool,
    /// Require and register this kind of local source.
    #[arg(long, value_enum, conflicts_with = "version")]
    source_kind: Option<SourceKind>,
}

#[derive(clap::Args)]
struct SyncRepositoriesArgs {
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
}

#[derive(clap::Args)]
struct EvaluateArgs {
    #[arg(long)]
    target: i64,
    #[arg(long, value_enum, default_value = "osv")]
    provider: ScanProvider,
    /// Authorize lookup of public advisory and CVE IDs at OSV, CISA and FIRST.
    #[arg(long)]
    allow_advisory_lookup: bool,
    /// Retrieve OSV advisory details without requesting CISA KEV or FIRST EPSS.
    #[arg(long, requires = "allow_advisory_lookup")]
    osv_only: bool,
    /// Require this saved OSV match before looking up advisory metadata.
    #[arg(long, requires = "osv_only", value_parser = clap::value_parser!(i64).range(1..))]
    scan: Option<i64>,
}

#[derive(clap::Args)]
struct LifecycleArgs {
    #[arg(long)]
    target: i64,
    #[arg(long, default_value_t = 0)]
    after: i64,
    #[arg(long, default_value_t = 100)]
    limit: u16,
    /// Include the full saved advisory and source evidence.
    #[arg(long)]
    report: bool,
}

#[derive(clap::Args)]
struct RemediateArgs {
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
}

#[derive(clap::Args)]
struct RunDueArgs {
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
}

#[derive(Subcommand)]
enum Command {
    /// Compare dependency findings between immutable Git commits using offline providers.
    Ci(ci::Options),
    /// Preview or apply a verified remediation label to a bound GitHub issue.
    SyncTicket(ticket::Options),
    /// Reconcile an authorized GitHub, Jira or Linear route (preview by default).
    SyncTickets(ticket_sync::Options),
    /// Collect scoped evidence or verify a saved archive offline.
    #[command(subcommand)]
    ExportEvidence(evidence::Command),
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
    /// Run a reviewed plan in an isolated Renovate process. Defaults to dry run.
    RunRenovate(renovate::Options),
    /// Export a self-hosted Renovate configuration for one reviewed finding.
    RenovateConfig(RenovateConfigArgs),
    /// Plan a dependency update from the selected Grype finding.
    RemediationPlan {
        #[arg(long)]
        target: i64,
        #[command(flatten)]
        selection: remediation_plan::Selection,
    },
    /// Evaluate local license rules and dated lifecycle evidence for the selected inventory.
    InventoryPolicy(InventoryPolicyArgs),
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
    /// Serve the dashboard and protected API on IPv4 loopback.
    Serve {
        #[arg(long, default_value_t = 8787)]
        port: u16,
    },
    /// Set up or recover native dashboard accounts from the local host.
    #[command(subcommand)]
    Auth(browser_auth::Command),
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
    Add(AddArgs),
    /// Register missing repositories and images from a local catalog page in one transaction.
    AddBatch {
        file: PathBuf,
        /// Owner for newly registered targets.
        #[arg(long)]
        owner: Option<String>,
    },
    /// Register visible repositories from every page of a hosted organization catalog.
    SyncRepositories(SyncRepositoriesArgs),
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
    /// Permanently delete a project and its stored evidence. Stop workers and other writers first.
    PurgeProject {
        #[arg(long)]
        target: i64,
        /// Re-enter the exact project ID to confirm permanent deletion.
        #[arg(long)]
        confirm: i64,
    },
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
    Evaluate(EvaluateArgs),
    /// Show the current persisted evaluation and a page of advisory occurrences.
    Lifecycle(LifecycleArgs),
    /// Verify a deployed fix against published advisory evidence.
    Remediate(RemediateArgs),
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
    RunDue(RunDueArgs),
    /// Explain the urgent-priority policy using explicitly supplied evidence.
    Prioritize(PrioritizeArgs),
    /// Match a stored inventory using a selected advisory provider.
    Scan(ScanArgs),
}

pub(crate) fn print_json(value: &impl Serialize) -> Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, value)?;
    writeln!(stdout)?;
    Ok(())
}
