use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use super::{
    AddArgs, Cli, Command, DiscoverArgs, EvaluateArgs, InventoryPolicyArgs, LifecycleArgs,
    PrioritizeArgs, RemediateArgs, RenovateConfigArgs, RunDueArgs, ScanArgs, ScanProvider,
    SourcesArgs, SyncRepositoriesArgs, browser_auth, print_json,
};
use crate::{
    MAX_SBOM_BYTES, api, artifact, behavior, ci,
    config::Config,
    correlation, discovery, discovery_sources, doctor, enrollment, evaluation, evidence,
    function_reachability, graph, grype, grype_remediation, input,
    inventory::{Inventory, parse_inventory},
    inventory_policy, java_reachability, notify, onboarding,
    osv::Osv,
    package_observations, priority, profile,
    provider_setup::LocalProvider,
    reachability, reachability_osv, reachability_semgrep, remediation, remediation_plan, renovate,
    risk_policy, runtime, scan,
    schedule::{self, ScheduleCommand},
    ssvc,
    store::{self, InventoryContext, InventoryOrigin, Snapshot, advisory::AdvisoryStore},
    ticket, ticket_sync, vex,
};

async fn read_inventory(
    config: &Config,
    path: Option<&Path>,
    target: i64,
) -> Result<(Snapshot, Inventory)> {
    let db = runtime::Database::open_without_migrations(config, path).await?;
    let (snapshot, raw) = scan::require_inventory(db.advisory(), target).await?;
    Ok((snapshot, parse_inventory(&raw)?))
}

async fn save_inventory(
    store: AdvisoryStore<'_>,
    target: i64,
    raw: &[u8],
    origin: InventoryOrigin,
    context: InventoryContext,
) -> Result<()> {
    let count = parse_inventory(raw)?.components.len();
    let snapshot = store
        .import_inventory(target, raw, count, origin, context)
        .await?;
    print_json(&snapshot)
}

// Check permission before profile discovery or opening any database.
fn check_consent(command: &Command) -> Result<()> {
    const SCHEDULE_CONSENT: &str = "authorize public advisory lookups with --allow-advisory-lookup or explicitly select local provider work";
    match command {
        Command::PurgeProject { target, confirm } => {
            ensure!(
                *target > 0 && target == confirm,
                "--confirm must match the positive project ID in --target"
            );
            Ok(())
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
            approved_selectors: Some(_),
            ..
        }) => bail!("--approved-selectors applies to OSV matching"),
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
            || *trusted_provider_data =>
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
        Command::Remediate(RemediateArgs {
            provider: ScanProvider::Grype,
            require_grype_check: true,
            ..
        }) => bail!("--require-grype-check applies to OSV remediation"),
        Command::Evaluate(EvaluateArgs {
            provider: ScanProvider::Grype,
            osv_only: true,
            ..
        }) => bail!("--osv-only applies to OSV assessment"),
        Command::Evaluate(EvaluateArgs {
            provider: ScanProvider::Osv,
            allow_advisory_lookup: false,
            ..
        })
        | Command::Remediate(RemediateArgs {
            provider: ScanProvider::Osv,
            allow_advisory_lookup: false,
            ..
        }) => {
            bail!("authorize public advisory lookups with --allow-advisory-lookup");
        }
        Command::Schedule {
            command: ScheduleCommand::Set { settings, .. },
        } if !settings.has_action() => {
            bail!(SCHEDULE_CONSENT);
        }
        Command::RunDue(RunDueArgs {
            allow_advisory_lookup: false,
            trusted_local_providers: false,
            refresh_source: None,
            ..
        }) => {
            bail!(SCHEDULE_CONSENT);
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
        _ => Ok(()),
    }
}

pub(crate) async fn run(cli: Cli) -> Result<()> {
    let Cli {
        config,
        database,
        command,
    } = cli;
    match command {
        Command::ExportEvidence(options) => evidence::run(options).await,
        Command::VerifyProvenance(options) => artifact::provenance(options).await,
        Command::VerifyArtifact(options) => artifact::run(options).await,
        Command::PackageBehavior(options) => behavior::run(options),
        Command::PackageObservations(options) => package_observations::run(options),
        Command::Reachability(options) => reachability::run(options),
        Command::RustReachability(options) => reachability_osv::run(options),
        Command::SemgrepReachability(options) => reachability_semgrep::run(options),
        Command::LifecycleEvidence(input) => {
            print_json(&inventory_policy::lifecycle_evidence(input)?)
        }
        Command::Ssvc(options) => ssvc::run(options),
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
            print_json(&discovery_sources::catalog(&source, page, after_tag.as_deref()).await?)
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
            risk_policy::run(simulation, baseline)
        }
        command => run_configured(config, database, command).await,
    }
}

async fn run_configured(
    config_path: Option<PathBuf>,
    database: Option<PathBuf>,
    mut command: Command,
) -> Result<()> {
    check_consent(&command)?;
    if let Command::SyncRepositories(SyncRepositoriesArgs { owner, .. }) = &command {
        ensure!(!owner.trim().is_empty(), "target owner cannot be blank");
    }
    if matches!(command, Command::SyncTickets(_)) {
        ensure!(config_path.is_some(), "sync-tickets requires --config");
    }
    if matches!(command, Command::RunRenovate(_)) {
        ensure!(config_path.is_some(), "run-renovate requires --config");
    }
    let env_profile = std::env::var_os("ASE_CONFIG").map(PathBuf::from);
    let implicit_profile = if config_path.is_none()
        && database.is_none()
        && env_profile.is_none()
        && !input::entry_exists(std::path::Path::new("ase.db"))?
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
            config_path.is_none() && database.is_none(),
            "use --setup for the new profile without --config or --database"
        );
        return print_json(&onboarding::initialize(setup).await?);
    }
    let profile = match implicit_profile {
        Some(path) if input::entry_exists(&path)? => Some(path),
        _ if database.is_some() => None,
        _ => config_path.or(env_profile),
    };
    let profile = profile.map(std::path::absolute).transpose()?;
    if let Command::Profile { command } = command {
        let path = profile
            .as_deref()
            .context("select a configuration profile")?;
        return print_json(&profile::execute(path, command)?);
    }
    let config = Config::load(profile.as_deref())?;
    run_with_config(config, database, profile, command).await
}

async fn run_with_config(
    config: Config,
    database: Option<PathBuf>,
    profile: Option<PathBuf>,
    mut command: Command,
) -> Result<()> {
    if let Command::Add(AddArgs {
        registration,
        source_kind: None,
        monitor_local,
        ..
    }) = &mut command
        && registration.version.is_none()
        && !*monitor_local
        && config.worker.trusted_local_providers
    {
        *monitor_local = onboarding::offer_monitor(&registration.source)?;
    }
    match command {
        Command::Ci(options) => ci::run(options, &config.providers).await,
        Command::Graph { target, query } => {
            let (snapshot, inventory) =
                read_inventory(&config, database.as_deref(), target).await?;
            print_json(
                &serde_json::json!({"snapshot": snapshot, "graph": graph::analyze(&inventory, &query)?}),
            )
        }
        Command::Vex(options) => {
            let (snapshot, inventory) =
                read_inventory(&config, database.as_deref(), options.target).await?;
            let raw = input::read_limited(&options.document, MAX_SBOM_BYTES)?;
            let mut report = vex::evaluate(&inventory, &raw, &options.advisory)?;
            if let (Some(key), Some(path)) = (&options.trusted_key, &options.signature) {
                let signature = input::read_limited(path, 64)?;
                let fingerprint = vex::authenticate(&raw, key, &signature)?;
                report["authority"] = serde_json::json!("operator_pinned_ed25519");
                report["public_key_sha256"] = serde_json::json!(fingerprint);
            }
            print_json(&serde_json::json!({"snapshot":snapshot, "evidence":report}))
        }
        Command::InventoryPolicy(InventoryPolicyArgs {
            gate,
            target,
            policy,
            as_of,
        }) => {
            let (snapshot, inventory) =
                read_inventory(&config, database.as_deref(), target).await?;
            let bytes = input::read_limited(&policy, 1024 * 1024)?;
            let report = inventory_policy::evaluate(&snapshot, &inventory, &bytes, as_of, gate)?;
            print_json(&report)?;
            ensure!(
                gate.is_none() || report["gate"]["passed"] == true,
                "inventory policy gate blocked"
            );
            Ok(())
        }
        Command::MigrateDatabase {
            to_config,
            verify_only,
        } => {
            if config.is_sqlite() {
                ensure!(
                    database
                        .as_deref()
                        .unwrap_or(config.database_path())
                        .is_file(),
                    "source SQLite database must already exist"
                );
            }
            let destination = Config::load(Some(&to_config))?;
            if verify_only && destination.is_sqlite() {
                ensure!(
                    destination.database_path().is_file(),
                    "verification requires an existing destination SQLite database"
                );
            }
            let source = runtime::Database::open(&config, database.as_deref()).await?;
            let destination = runtime::Database::open(&destination, None).await?;
            print_json(&store::portable::transfer(&source, &destination, verify_only).await?)
        }
        Command::Start(start) => {
            onboarding::work(&config, database.as_deref(), profile.as_deref(), start).await
        }
        Command::Serve { port } => api::serve(config, database, profile, port).await,
        Command::Auth(command) => browser_auth::run(command, &config, database.as_deref()).await,
        Command::Doctor => {
            let report = doctor::inspect(&config, database.as_deref()).await;
            print_json(&report)?;
            ensure!(report.checks_passed, "doctor found a failed check");
            Ok(())
        }
        Command::Provider { command } => print_json(&config.providers.execute(command).await?),
        Command::PurgeProject { target, .. } => {
            if config.is_sqlite() {
                ensure!(
                    database
                        .as_deref()
                        .unwrap_or(config.database_path())
                        .is_file(),
                    "the SQLite database must already exist"
                );
            }
            let db = runtime::Database::open(&config, database.as_deref()).await?;
            ensure!(
                db.advisory().purge_project(target, "cli:operator").await?,
                "project {target} was not found"
            );
            print_json(&serde_json::json!({"target": target, "purged": true}))
        }
        command => {
            if matches!(
                command,
                Command::Add(AddArgs {
                    monitor_local: true,
                    ..
                })
            ) {
                for provider in [LocalProvider::Syft, LocalProvider::Grype] {
                    config.providers.verify_configured(provider).await?;
                }
            }
            let db = runtime::Database::open(&config, database.as_deref()).await?;
            run_with_database(&db, &config, database.as_deref(), command).await
        }
    }
}

async fn run_with_database(
    db: &runtime::Database,
    config: &Config,
    database: Option<&Path>,
    command: Command,
) -> Result<()> {
    let store = db.advisory();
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
    match command {
        Command::TicketCandidates(options) => print_json(&ticket::candidates(db, options).await?),
        Command::SyncTicket(options) => print_json(&ticket::sync(db, options).await?),
        Command::SyncTickets(options) => ticket_sync::run(db, options).await,
        Command::SyncRepositories(SyncRepositoriesArgs {
            organization,
            owner,
            include_subgroups,
            ..
        }) => {
            let pages = enrollment::refresh_organization(
                db,
                &organization,
                Some(&owner),
                include_subgroups,
            )
            .await?;
            print_json(
                &serde_json::json!({"organization":organization, "include_subgroups":include_subgroups,
                "visibility":"repositories visible to catalog credentials", "owner_for_new_targets":owner,"pages":pages}),
            )
        }
        Command::RenovateConfig(RenovateConfigArgs {
            target,
            selection,
            approve_scan,
            reviewer,
        }) => print_json(
            &remediation_plan::renovate_config(
                db,
                target,
                &selection,
                approve_scan,
                &reviewer,
                None,
            )
            .await?,
        ),
        Command::RunRenovate(options) => renovate::run(db, options).await,
        Command::Init { .. } => {
            if matches!(db, runtime::Database::Sqlite(_)) {
                let path = database.unwrap_or(config.database_path());
                print_json(&serde_json::json!({ "database": path, "driver": "sqlite" }))
            } else {
                let driver = config.mysql().map_or("postgresql", |(driver, _)| driver);
                print_json(&serde_json::json!({ "driver": driver, "profile": "inventory" }))
            }
        }
        Command::Add(args) => print_json(
            &args
                .registration
                .register(store, args.source_kind, args.monitor_local)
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
            let (snapshot, input) = scan::require_inventory(store, target).await?;
            print_inventory(snapshot, &input, raw)
        }
        Command::Coverage { target } => {
            let source = store.target_source(target).await?;
            let source_kind = discovery::registered_source(&source).map(|(kind, _)| kind.name());
            let (snapshot, osv) = match store.current_inventory(target).await? {
                Some((snapshot, raw)) => (
                    Some(snapshot),
                    scan::osv_eligibility(parse_inventory(&raw)?),
                ),
                None => (None, serde_json::json!({"status": "no_inventory"})),
            };
            print_json(&serde_json::json!({
                "target": target,
                "registered_local_source_kind": source_kind,
                "inventory": snapshot,
                "osv_eligibility": osv,
            }))
        }
        command => run_advisory(command, store, config).await,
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
                let result = notify::deliver(store, config, &destination, max_jobs).await?;
                print_json(&result)?;
                ensure!(
                    result.clean(),
                    "one or more notification destinations did not complete"
                );
                Ok(())
            }
        },
        Command::Remediate(RemediateArgs {
            target,
            occurrence,
            provider,
            require_grype_check,
            ..
        }) => print_json(
            &remediation::verify(
                store,
                target,
                occurrence,
                provider.name(),
                require_grype_check,
                &config.notification_routes,
            )
            .await?,
        ),
        Command::RemediationHistory {
            target,
            occurrence,
            after,
        } => print_json(&store.remediation_history(target, occurrence, after).await?),
        Command::Schedule { command } => print_json(&schedule::configure(store, command).await?),
        Command::RunDue(RunDueArgs {
            max_jobs,
            allow_provider_upload,
            allow_advisory_lookup,
            trusted_local_providers,
            refresh_source,
        }) => {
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
        Command::Evaluate(EvaluateArgs {
            target,
            provider: ScanProvider::Grype,
            ..
        }) => print_json(&grype_remediation::evaluate_scan(store, target, None).await?),
        Command::Evaluate(EvaluateArgs {
            target,
            osv_only,
            scan,
            ..
        }) => print_json(
            &evaluation::evaluate_with_sources(
                store,
                target,
                &Osv,
                None,
                &config.business_risk,
                scan,
                !osv_only,
            )
            .await?,
        ),
        Command::Lifecycle(LifecycleArgs {
            target,
            after,
            limit,
            report,
        }) => print_json(&evaluation::lifecycle(store, target, after, limit, report).await?),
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
            let (snapshot, raw) = scan::require_inventory(store, target).await?;
            let report = scan::grype_report(raw, &snapshot, grype, grype_sha256, cache).await?;
            let scan_id = store
                .record_scan(&snapshot, grype::NAME, &serde_json::to_vec(&report)?)
                .await?;
            print_json(&serde_json::json!({ "scan_id": scan_id, "report": report }))
        }
        Command::Scan(ScanArgs {
            target,
            provider: ScanProvider::Osv,
            approved_selectors,
            ..
        }) => {
            let approved = approved_selectors
                .as_deref()
                .map(scan::ApprovedSelectors::read)
                .transpose()?;
            let outcome = scan::match_osv_selected(store, target, &Osv, None, approved).await?;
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
