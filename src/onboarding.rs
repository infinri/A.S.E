use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use serde_json::{Value, json};
use tempfile::NamedTempFile;

use crate::{
    Config, config::Driver, doctor, grype, provider_install, provider_setup::LocalProvider,
    runtime::Database,
};

#[derive(Args)]
pub struct Setup {
    /// Write a new monitoring profile and initialize its database.
    #[arg(long, value_name = "FILE")]
    pub setup: Option<PathBuf>,
    /// Prompt for the database and official provider downloads.
    #[arg(long, requires="setup", conflicts_with_all=["driver","allow_download","syft_archive"])]
    guided: bool,
    #[arg(long, requires = "setup", value_enum)]
    driver: Option<Driver>,
    /// Authorize the foreground worker to run locally opted-in Syft and Grype schedules.
    #[arg(long, requires = "setup")]
    enable_local_worker: bool,
    /// CA certificate for the verified TLS database connection.
    #[arg(long, requires = "setup")]
    tls_ca: Option<PathBuf>,
    /// Install pinned Syft and Grype releases and initialize the official Grype catalog.
    #[arg(long, requires = "setup", conflicts_with = "syft_archive")]
    allow_download: bool,
    /// Offline Syft release archive for the current platform.
    #[arg(long, requires_all=["setup","grype_archive","grype_cache"])]
    syft_archive: Option<PathBuf>,
    #[arg(long, requires = "syft_archive")]
    grype_archive: Option<PathBuf>,
    /// Existing schema 6 Grype cache. Supplying it skips catalog download.
    #[arg(long, requires = "setup")]
    grype_cache: Option<PathBuf>,
    /// Configure a generic HTTPS webhook from ASE_NOTIFICATION_URL.
    #[arg(long, requires_all=["setup","notification_owner"])]
    notification_host: Option<String>,
    #[arg(long, requires = "notification_host")]
    notification_owner: Option<String>,
}

fn prompt(text: &str) -> Result<String> {
    eprint!("{text} ");
    io::stderr().flush()?;
    let mut input = String::new();
    ensure!(io::stdin().read_line(&mut input)? > 0, "setup input ended");
    Ok(input.trim().to_owned())
}

pub fn default_profile() -> Option<PathBuf> {
    std::env::home_dir()
        .filter(|p| p.is_absolute())
        .map(|p| p.join(".ase").join("monitor.toml"))
}

fn confirm(question: &str) -> Result<bool> {
    Ok(matches!(
        prompt(question)?.to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

pub fn offer_setup(options: &mut Setup, profile: &Path) -> Result<()> {
    if io::stdin().is_terminal()
        && options.setup.is_none()
        && !crate::input::entry_exists(profile)?
        && confirm(&format!(
            "Set up a monitoring profile at {}? [y/N]",
            profile.display()
        ))?
    {
        let dir = profile.parent().context("profile requires a parent")?;
        if !dir.try_exists()? {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().mode(0o700).create(dir)?;
            }
            #[cfg(not(unix))]
            std::fs::create_dir(dir)?;
        }
        options.setup = Some(profile.to_owned());
        options.guided = true;
    }
    Ok(())
}

pub fn offer_monitor(source: &str) -> Result<bool> {
    if io::stdin().is_terminal() && Path::new(source).is_dir() {
        return confirm(
            "Trust this directory for hourly local inventory and offline Grype scans? [y/N]",
        );
    }
    Ok(false)
}

pub async fn initialize(options: &Setup) -> Result<Value> {
    let path = std::path::absolute(options.setup.as_ref().context("missing setup path")?)?;
    ensure!(
        !crate::input::entry_exists(&path)?,
        "the setup profile already exists"
    );
    let base = path
        .parent()
        .context("profile requires a parent directory")?;
    let (driver, download) = if options.guided {
        ensure!(io::stdin().is_terminal(), "--guided requires a terminal");
        let choice = prompt("Database [sqlite/postgresql/mysql/mariadb] (sqlite):")?;
        let driver = if choice.is_empty() {
            Driver::Sqlite
        } else {
            Driver::from_str(&choice, true).map_err(anyhow::Error::msg)?
        };
        (
            driver,
            confirm("Download verified providers and the Grype catalog? [y/N]")?,
        )
    } else {
        (options.driver.unwrap_or_default(), options.allow_download)
    };
    let name = driver.to_possible_value().unwrap().get_name().to_owned();
    let mut profile = toml::Table::new();
    let mut database = toml::Table::new();
    database.insert("driver".into(), name.clone().into());
    if matches!(driver, Driver::Sqlite) {
        ensure!(options.tls_ca.is_none(), "SQLite uses a local file");
        database.insert("path".into(), "ase.db".into());
    } else {
        let mut settings = toml::Table::new();
        settings.insert("url_env".into(), "ASE_DATABASE_URL".into());
        if let Some(ca) = &options.tls_ca {
            settings.insert(
                "tls_ca".into(),
                ca.canonicalize()?
                    .to_str()
                    .context("CA path must be UTF-8")?
                    .into(),
            );
        }
        let section = if matches!(driver, Driver::Postgresql) {
            "postgresql"
        } else {
            "mysql"
        };
        database.insert(section.into(), settings.into());
    }
    profile.insert("database".into(), database.into());
    if options.enable_local_worker
        || (options.guided
            && download
            && confirm("Enable the worker for explicitly trusted local targets? [y/N]")?)
    {
        profile.insert(
            "worker".into(),
            toml::Value::try_from(json!({"trusted_local_providers": true}))?,
        );
    }
    if let (Some(host), Some(owner)) = (&options.notification_host, &options.notification_owner) {
        ensure!(
            host.contains('.')
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')),
            "enter a webhook hostname"
        );
        profile.insert("notifications".into(),toml::Value::try_from(json!({"security":{"provider":"webhook","endpoint_env":"ASE_NOTIFICATION_URL","allowed_host":host}}))?);
        profile.insert(
            "notification_routes".into(),
            toml::Value::try_from(json!({owner:{"p1":["security"]}}))?,
        );
    }
    let install = download || options.syft_archive.is_some();
    ensure!(
        options.grype_cache.is_none() || install,
        "--grype-cache requires provider installation"
    );
    if install {
        let dir = base.join("ase-providers");
        let cache = if let Some(existing) = &options.grype_cache {
            Some(grype::resolve_cache(existing)?)
        } else {
            None
        };
        let mut providers = toml::Table::new();
        for (provider, archive) in [
            (LocalProvider::Syft, &options.syft_archive),
            (LocalProvider::Grype, &options.grype_archive),
        ] {
            let receipt =
                provider_install::install(provider, dir.clone(), archive.clone(), download).await?;
            let mut settings = receipt["provider_config"].clone();
            if matches!(provider, LocalProvider::Grype) {
                let cache = match &cache {
                    Some(path) => path.clone(),
                    None => {
                        let cache = base.join("ase-grype-cache");
                        initialize_cache(&settings, &cache).await?;
                        grype::resolve_cache(&cache)?
                    }
                };
                settings["db_cache"] = json!(cache);
            }
            providers.insert(provider.name().into(), toml::Value::try_from(settings)?);
        }
        profile.insert("providers".into(), providers.into());
    }
    let mut file = NamedTempFile::new_in(base)?;
    file.write_all(toml::to_string_pretty(&profile)?.as_bytes())?;
    file.as_file().sync_all()?;
    let config = Config::load(Some(file.path()))?;
    let _db = Database::open(&config, None).await?;
    let health = doctor::inspect(&config, None).await;
    file.persist_noclobber(&path)
        .context("publishing new setup profile")?;
    Ok(json!({"profile":path, "driver":name, "health":health}))
}

async fn initialize_cache(settings: &Value, cache: &Path) -> Result<()> {
    grype::initialize_catalog(
        Path::new(
            settings["executable"]
                .as_str()
                .context("missing Grype executable")?,
        ),
        settings["sha256"].as_str().context("missing Grype pin")?,
        cache,
    )
    .await
}

#[derive(Args)]
pub struct Start {
    /// Process one bounded batch and exit.
    #[arg(long)]
    once: bool,
    /// Seconds between idle polls and the minimum interval between catalog checks.
    #[arg(long, default_value_t=30, value_parser=clap::value_parser!(u64).range(5..=3600))]
    poll_seconds: u64,
    /// Allow the worker to run verified local providers on opted-in schedules.
    #[arg(long)]
    trusted_local_providers: bool,
    /// Allow online renewal of the pinned Grype catalog using this profile.
    #[arg(long)]
    refresh_grype_catalog: bool,
    /// Allow recurring SBOM lookups for exactly this registered remote source.
    #[arg(long)]
    refresh_source: Option<String>,
    #[arg(long)]
    allow_advisory_lookup: bool,
    #[arg(long, requires = "allow_advisory_lookup")]
    allow_provider_upload: bool,
    /// Register immediate project directories appearing under this root.
    #[arg(long, conflicts_with = "watch_organization")]
    watch_root: Option<PathBuf>,
    /// Register projects appearing in this authorized hosted organization catalog.
    #[arg(long)]
    watch_organization: Option<String>,
    /// Deliver queued notifications only to these explicitly selected destinations.
    #[arg(long, value_name = "NAME")]
    deliver_to: Vec<String>,
}

pub async fn work(
    initial: &Config,
    path: Option<&Path>,
    profile: Option<&Path>,
    start: Start,
) -> Result<()> {
    ensure!(
        start.trusted_local_providers
            || initial.worker.trusted_local_providers
            || start.allow_advisory_lookup
            || start.refresh_source.is_some()
            || !start.deliver_to.is_empty()
            || start.watch_root.is_some()
            || start.watch_organization.is_some(),
        "enable local providers, advisory lookups, or an explicit notification destination for this worker"
    );
    let grype_profile = if start.refresh_grype_catalog {
        ensure!(
            start.trusted_local_providers || initial.worker.trusted_local_providers,
            "Grype catalog renewal requires trusted local providers"
        );
        Some(profile.context("Grype catalog renewal requires a writable profile")?)
    } else {
        None
    };
    let mut catalog_task: Option<tokio::task::JoinHandle<Result<chrono::DateTime<chrono::Utc>>>> =
        None;
    let mut next_catalog_check = tokio::time::Instant::now();
    let mut catalog_clean = true;
    if start.once
        && let Some(profile) = grype_profile
    {
        catalog_clean = report_catalog_check(grype::renew_catalog(profile).await);
    }
    let db = Database::open(initial, path).await?;
    let root = start
        .watch_root
        .as_ref()
        .map(std::fs::canonicalize)
        .transpose()?;
    const BATCH: u8 = 4;
    let interval = Duration::from_secs(start.poll_seconds);
    let mut next_poll = tokio::time::Instant::now();
    let mut more_jobs = false;
    let mut more_deliveries = false;
    loop {
        // A busy queue must not accelerate catalog lookups or starve other work.
        let poll = tokio::time::Instant::now() >= next_poll;
        if poll {
            next_poll = tokio::time::Instant::now() + interval;
        }
        if poll
            && !start.once
            && let Some(profile) = grype_profile
        {
            if catalog_task
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
            {
                let result = catalog_task
                    .take()
                    .unwrap()
                    .await
                    .context("Grype catalog task stopped");
                let succeeded = report_catalog_check(result.and_then(|result| result));
                next_catalog_check = tokio::time::Instant::now()
                    + if succeeded {
                        Duration::from_secs(6 * 3600)
                    } else {
                        Duration::from_secs(15 * 60)
                    };
            }
            if catalog_task.is_none() && tokio::time::Instant::now() >= next_catalog_check {
                let profile = profile.to_path_buf();
                catalog_task = Some(tokio::spawn(
                    async move { grype::renew_catalog(&profile).await },
                ));
            }
        }
        let loaded = profile.map(|path| Config::load(Some(path))).transpose()?;
        let config = loaded.as_ref().unwrap_or(initial);
        config.check_database(initial)?;
        let permissions = crate::store::schedule::WorkerPermissions {
            refresh_source: start.refresh_source.as_deref(),
            trusted_local_providers: start.trusted_local_providers
                || config.worker.trusted_local_providers,
            allow_advisory_lookup: start.allow_advisory_lookup,
            allow_provider_upload: start.allow_provider_upload,
        };
        ensure!(
            start
                .deliver_to
                .iter()
                .all(|name| config.notifications.contains_key(name)),
            "unknown notification destination"
        );
        let mut clean = catalog_clean;
        if poll && (root.is_some() || start.watch_organization.is_some()) {
            let result = crate::enrollment::refresh(
                &db,
                root.as_deref(),
                start.watch_organization.as_deref(),
            )
            .await;
            match result {
                Ok(receipts) => crate::print_json(&receipts)?,
                Err(error) => {
                    if root.is_some() {
                        eprintln!("Source enrollment failed: {error:#}");
                    } else {
                        eprintln!("Source enrollment failed: {error}");
                    }
                    clean = false;
                }
            }
        }
        let run_jobs = (poll || more_jobs)
            && (permissions.trusted_local_providers
                || permissions.allow_advisory_lookup
                || permissions.refresh_source.is_some());
        more_jobs = false;
        let mut check_delivery = poll || more_deliveries;
        if run_jobs {
            let jobs =
                crate::schedule::run_due(db.advisory(), BATCH, &permissions, &crate::Osv, config)
                    .await?;
            let succeeded = jobs.clean();
            clean &= succeeded;
            more_jobs = jobs.attempts.len() == usize::from(BATCH);
            // Evaluations can publish notifications during this pass.
            check_delivery |= !jobs.attempts.is_empty();
            crate::print_json(&jobs)?;
        }
        if check_delivery && !start.deliver_to.is_empty() {
            let delivery =
                crate::notify::deliver(db.advisory(), config, &start.deliver_to, BATCH).await?;
            let succeeded = delivery.clean();
            clean &= succeeded;
            more_deliveries = succeeded && delivery.attempt_count() == usize::from(BATCH);
            crate::print_json(&delivery)?;
        }
        if start.once {
            ensure!(clean, "one or more worker jobs need attention");
            return Ok(());
        }
        if !more_jobs && !more_deliveries {
            tokio::time::sleep(interval).await;
        }
    }
}

fn report_catalog_check(result: Result<chrono::DateTime<chrono::Utc>>) -> bool {
    match result {
        Ok(built) => {
            eprintln!("Grype catalog verified (built {})", built.to_rfc3339());
            true
        }
        Err(error) => {
            eprintln!("Grype catalog renewal failed: {error:#}");
            false
        }
    }
}
