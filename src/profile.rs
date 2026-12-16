use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};
use toml_edit::{DocumentMut, Item, TableLike};

use crate::config::{Config, MAX_CONFIG_BYTES, OwnerRoute};
use crate::input::sha256_hex;
use crate::provider_setup::{LocalProvider, verify_local};

#[derive(Debug)]
pub struct Conflict(pub &'static str);

impl std::fmt::Display for Conflict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for Conflict {}

#[derive(Subcommand)]
pub(crate) enum ProfileCommand {
    Show,
    #[command(flatten)]
    Edit(ProfileEdit),
}

#[derive(Subcommand)]
pub(crate) enum ProfileEdit {
    #[command(flatten)]
    Manage(Change),
    /// Bind a local executable after verifying the operator-supplied SHA-256 pin.
    Bind {
        provider: LocalProvider,
        #[arg(long)]
        executable: PathBuf,
        #[arg(long)]
        sha256: String,
        #[arg(long)]
        db_cache: Option<PathBuf>,
    },
}

#[derive(Deserialize, Subcommand)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    /// Change automatic local-provider permission for workers using this profile.
    Worker {
        #[arg(action = clap::ArgAction::Set)]
        trusted: bool,
    },
    /// Replace routing for an owner. Omit destinations to remove the route.
    Route {
        owner: String,
        #[arg(long)]
        p0: Vec<String>,
        #[arg(long)]
        p1: Vec<String>,
        #[arg(long)]
        #[serde(default)]
        grype_summary: Option<Vec<String>>,
    },
}

fn table<'a>(document: &'a mut DocumentMut, key: &str) -> Result<&'a mut dyn TableLike> {
    document
        .as_table_mut()
        .entry(key)
        .or_insert_with(|| Item::Table(toml_edit::Table::new()))
        .as_table_like_mut()
        .context("invalid profile section")
}

pub(crate) fn describe(config: &Config, revision: &str) -> Value {
    json!({
        "revision": revision,
        "trusted": config.worker.trusted_local_providers,
        "providers": {
            "syft": config.providers.configured_executable(LocalProvider::Syft).is_some(),
            "grype": config.providers.configured_executable(LocalProvider::Grype).is_some(),
            "cve-binary-tool": config.providers.binary_signature_launcher().is_some()
        },
        "routes": config.notification_routes,
        "destinations": config.notifications.keys().collect::<Vec<_>>(),
        "slack_destinations": config.notifications.iter().filter_map(|(name, destination)| {
            matches!(destination, crate::notify::Destination::Slack(_)).then_some(name)
        }).collect::<Vec<_>>()
    })
}

fn apply(document: &mut DocumentMut, config: &Config, change: Change) -> Result<()> {
    match change {
        Change::Worker { trusted } => {
            if trusted {
                let mut configured = false;
                for provider in [LocalProvider::Syft, LocalProvider::Grype] {
                    if let Some((path, digest)) = config.providers.configured_executable(provider) {
                        let cache = match provider {
                            LocalProvider::Syft => None,
                            LocalProvider::Grype => Some(config.providers.grype_cache(None)?),
                        };
                        verify_local(provider, path, digest, cache)?;
                        configured = true;
                    }
                }
                if let Some((path, digest)) = config.providers.binary_signature_launcher() {
                    crate::discovery::verify_provider(
                        path,
                        digest,
                        crate::binary_identification::PROVIDER,
                    )?;
                }
                ensure!(configured, "bind a pinned provider before enabling its use");
            }
            table(document, "worker")?.insert("trusted_local_providers", toml_edit::value(trusted));
        }
        Change::Route {
            owner,
            p0,
            p1,
            grype_summary,
        } => {
            ensure!(!owner.trim().is_empty(), "route requires an owner");
            let grype_summary = grype_summary.unwrap_or_else(|| {
                config
                    .notification_routes
                    .get(&owner)
                    .map(|route| route.grype_summary.clone())
                    .unwrap_or_default()
            });
            let routes = table(document, "notification_routes")?;
            if p0.is_empty() && p1.is_empty() && grype_summary.is_empty() {
                routes.remove(&owner);
            } else {
                routes.insert(
                    &owner,
                    toml_edit::ser::to_document(&OwnerRoute {
                        p0,
                        p1,
                        grype_summary,
                    })?
                    .into_item(),
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn update(
    path: &Path,
    expected: Option<&str>,
    active: Option<&Config>,
    edit: ProfileEdit,
) -> Result<Value> {
    let path = std::path::absolute(path)?;
    ensure!(
        path.symlink_metadata()?.file_type().is_file(),
        "profile updates require a regular file"
    );
    OpenOptions::new()
        .write(true)
        .open(&path)
        .context("profile is read-only")?;
    let mut lockname = path.as_os_str().to_owned();
    lockname.push(".settings.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lockname)?;
    match lock.try_lock() {
        Ok(()) => (),
        Err(std::fs::TryLockError::WouldBlock) => {
            anyhow::bail!(Conflict("profile is busy; refresh and retry"))
        }
        Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
    }
    let bytes = crate::input::read_limited(&path, MAX_CONFIG_BYTES)?;
    let config = Config::parse(&bytes, &path)?;
    if let Some(active) = active {
        config.check_database(active)?;
    }
    if let Some(expected) = expected {
        ensure!(
            expected == sha256_hex(&bytes),
            Conflict("profile changed; refresh and retry")
        );
    }
    let mut document = std::str::from_utf8(&bytes)?
        .parse::<DocumentMut>()
        .map_err(|_| anyhow::anyhow!("invalid profile"))?;
    match edit {
        ProfileEdit::Manage(change) => apply(&mut document, &config, change)?,
        ProfileEdit::Bind {
            provider,
            executable,
            sha256,
            db_cache,
        } => {
            crate::discovery::verify_provider(&executable, &sha256, provider.name())?;
            let mut settings =
                toml::Value::try_from(json!({"executable":executable, "sha256":sha256}))?;
            match (provider, db_cache) {
                (LocalProvider::Grype, Some(cache)) => {
                    crate::grype::resolve_cache(&cache)?;
                    settings["db_cache"] = toml::Value::try_from(cache)?;
                }
                (LocalProvider::Syft, None) => (),
                _ => anyhow::bail!("supply --db-cache only for Grype"),
            }
            table(&mut document, "providers")?.insert(
                provider.name(),
                toml_edit::ser::to_document(&settings)?.into_item(),
            );
        }
    }
    let bytes = document.to_string().into_bytes();
    ensure!(
        bytes.len() <= MAX_CONFIG_BYTES,
        "updated profile exceeds the size limit"
    );
    let config = Config::parse(&bytes, &path)?;
    let mut temp =
        tempfile::NamedTempFile::new_in(path.parent().context("missing profile directory")?)?;
    #[cfg(windows)]
    preserve_access_rules(&path, temp.path())?;
    temp.write_all(&bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(describe(&config, &sha256_hex(&bytes)))
}

#[cfg(windows)]
fn preserve_access_rules(source: &Path, staged: &Path) -> Result<()> {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|root| root.is_absolute())
        .context("Windows system directory is unavailable")?;
    let status =
        std::process::Command::new(root.join("System32/WindowsPowerShell/v1.0/powershell.exe"))
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                include_str!("profile_access.ps1"),
            ])
            .env_clear()
            .env("SystemRoot", &root)
            .env("WINDIR", &root)
            .env("ASE_PROFILE_SOURCE", dunce::simplified(source))
            .env("ASE_PROFILE_STAGE", dunce::simplified(staged))
            .output()?;
    ensure!(
        status.status.success(),
        "could not preserve Windows profile access rules: {}",
        String::from_utf8_lossy(&status.stderr).trim()
    );
    Ok(())
}

pub fn execute(path: &Path, command: ProfileCommand) -> Result<Value> {
    match command {
        ProfileCommand::Show => {
            let bytes = crate::input::read_limited(path, MAX_CONFIG_BYTES)?;
            Ok(describe(&Config::parse(&bytes, path)?, &sha256_hex(&bytes)))
        }
        ProfileCommand::Edit(edit) => update(path, None, None, edit),
    }
}
