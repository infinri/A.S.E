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
use crate::notify::{
    GOVSLACK_WEBHOOK_HOST, SLACK_WEBHOOK_HOST, is_notification_env_name, is_slack_dashboard_root,
};
use crate::project_access::{check_managed_profile, parse_digest, valid_name};
use crate::provider_setup::{LocalProvider, verify_local};
use crate::store::notifications::is_destination_name;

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
        #[arg(long)]
        #[serde(default)]
        verified_remediation: Vec<String>,
    },
    /// Add a Slack destination backed by a dedicated worker environment variable.
    Slack {
        name: String,
        #[arg(long)]
        endpoint_env: String,
        #[arg(long)]
        #[serde(default)]
        government: bool,
        #[arg(long)]
        #[serde(default)]
        include_findings: bool,
        #[arg(long)]
        dashboard_base_url: Option<String>,
    },
    /// Store the digest of a new read-only project API credential.
    CreateProjectCredential {
        name: String,
        #[arg(long)]
        sha256: String,
        #[arg(long = "target", required = true)]
        targets: Vec<i64>,
    },
    /// Revoke a profile-managed project API credential.
    RevokeProjectCredential { name: String },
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
            verified_remediation,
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
            if p0.is_empty()
                && p1.is_empty()
                && grype_summary.is_empty()
                && verified_remediation.is_empty()
            {
                routes.remove(&owner);
            } else {
                routes.insert(
                    &owner,
                    toml_edit::ser::to_document(&OwnerRoute {
                        p0,
                        p1,
                        grype_summary,
                        verified_remediation,
                    })?
                    .into_item(),
                );
            }
        }
        Change::Slack {
            name,
            endpoint_env,
            government,
            include_findings,
            dashboard_base_url,
        } => {
            ensure!(
                is_destination_name(&name),
                "invalid notification destination name"
            );
            ensure!(
                !config.notifications.contains_key(&name),
                Conflict("notification destination name already exists")
            );
            ensure!(
                is_notification_env_name(&endpoint_env)
                    && endpoint_env
                        .strip_prefix("ASE_SLACK_WEBHOOK_")
                        .is_some_and(|suffix| {
                            suffix
                                .bytes()
                                .any(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
                        }),
                "use a dedicated ASE_SLACK_WEBHOOK_ environment variable"
            );
            let host = if government {
                GOVSLACK_WEBHOOK_HOST
            } else {
                SLACK_WEBHOOK_HOST
            };
            let mut destination = toml_edit::Table::new();
            destination.insert("provider", toml_edit::value("slack"));
            destination.insert("allowed_host", toml_edit::value(host));
            destination.insert("endpoint_env", toml_edit::value(endpoint_env));
            destination.insert("include_findings", toml_edit::value(include_findings));
            if let Some(url) = dashboard_base_url {
                ensure!(
                    is_slack_dashboard_root(&url),
                    "use the A.S.E. dashboard root URL"
                );
                destination.insert("dashboard_base_url", toml_edit::value(url));
            }
            table(document, "notifications")?.insert(&name, Item::Table(destination));
        }
        Change::CreateProjectCredential {
            name,
            sha256,
            targets,
        } => {
            ensure!(
                config.project_api.enabled,
                "managed project credentials are disabled"
            );
            ensure!(valid_name(&name), "invalid managed project credential name");
            let digest = parse_digest(&sha256).context("invalid project credential digest")?;
            ensure!(
                !config.project_api.accounts.contains_key(&name)
                    && config
                        .project_api
                        .accounts
                        .values()
                        .all(|account| account.sha256 != digest),
                Conflict("project credential name or token already exists")
            );
            let accounts = table(document, "project_api")?
                .entry("accounts")
                .or_insert(Item::Table(toml_edit::Table::new()))
                .as_table_like_mut()
                .context("invalid managed project credential section")?;
            accounts.insert(
                &name,
                toml_edit::ser::to_document(&json!({"sha256":sha256,"targets":targets}))?
                    .into_item(),
            );
        }
        Change::RevokeProjectCredential { name } => {
            ensure!(
                config.project_api.accounts.contains_key(&name),
                Conflict("project credential does not exist")
            );
            table(document, "project_api")?
                .get_mut("accounts")
                .and_then(Item::as_table_like_mut)
                .context("invalid managed project credential section")?
                .remove(&name);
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
    if matches!(
        &edit,
        ProfileEdit::Manage(Change::CreateProjectCredential { .. })
    ) {
        check_managed_profile(&path)?;
    }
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
                    settings
                        .as_table_mut()
                        .context("invalid provider settings")?
                        .insert("db_cache".into(), toml::Value::try_from(cache)?);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn slack(reference: &str, dashboard_base_url: Option<String>) -> ProfileEdit {
        ProfileEdit::Manage(Change::Slack {
            name: "alerts".into(),
            endpoint_env: reference.into(),
            government: false,
            include_findings: false,
            dashboard_base_url,
        })
    }

    #[test]
    fn slack_profile_changes_are_revision_checked_create_only_and_redacted() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("ase.toml");
        let original = b"[worker]\ntrusted_local_providers = false\n";
        std::fs::write(&path, original)?;
        let revision = sha256_hex(original);
        let reference = "ASE_SLACK_WEBHOOK_ALERTS";

        for input in [
            slack("ASE_API_TOKEN", None),
            slack("https://hooks.slack.com/services/synthetic", None),
            slack(reference, Some("https://example.test/?token=secret".into())),
            slack(
                reference,
                Some("https://hooks.slack.com/services/synthetic".into()),
            ),
        ] {
            assert!(update(&path, Some(&revision), None, input).is_err());
            assert_eq!(std::fs::read(&path)?, original);
        }

        let saved = update(&path, Some(&revision), None, slack(reference, None))?;
        assert_eq!(saved["slack_destinations"], json!(["alerts"]));
        assert!(!saved.to_string().contains(reference));
        let document = std::fs::read_to_string(&path)?;
        assert!(document.contains("hooks.slack.com"));
        assert!(document.contains(reference));

        let updated_revision = saved["revision"].as_str().context("missing revision")?;
        for expected in [&revision, updated_revision] {
            let err = update(&path, Some(expected), None, slack(reference, None)).unwrap_err();
            assert!(err.is::<Conflict>());
            assert_eq!(std::fs::read_to_string(&path)?, document);
        }
        Ok(())
    }

    #[test]
    fn managed_project_credentials_require_permission_and_store_only_a_digest() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("ase.toml");
        let token = format!("ase-project-{}", "b".repeat(64));
        let sha256 = sha256_hex(&token);
        let digest = parse_digest(&sha256).context("invalid fixture digest")?;
        let create = || {
            ProfileEdit::Manage(Change::CreateProjectCredential {
                name: "agent".into(),
                sha256: sha256.clone(),
                targets: vec![4, 7],
            })
        };
        std::fs::write(&path, "")?;
        assert!(update(&path, None, None, create()).is_err());

        std::fs::write(&path, "[project_api]\nenabled = true\n")?;
        let saved = update(&path, None, None, create())?;
        let profile = std::fs::read_to_string(&path)?;
        assert!(profile.contains(&sha256));
        assert!(!profile.contains(&token));
        assert!(!saved.to_string().contains(&sha256));
        let settings = Config::load(Some(&path))?;
        let account = settings
            .project_api
            .find(&digest)
            .context("missing credential")?;
        assert_eq!(account.target_ids(), [4, 7]);
        assert!(account.allows("/targets/4/inventory"));
        assert!(
            !settings.project_api.grants(true)[0]
                .to_string()
                .contains(&sha256)
        );
        assert!(
            update(&path, None, None, create())
                .unwrap_err()
                .is::<Conflict>()
        );

        let revision = saved["revision"]
            .as_str()
            .context("missing saved revision")?;
        update(
            &path,
            Some(revision),
            None,
            ProfileEdit::Manage(Change::RevokeProjectCredential {
                name: "agent".into(),
            }),
        )?;
        let settings = Config::load(Some(&path))?;
        assert!(settings.project_api.find(&digest).is_none());
        assert!(!std::fs::read_to_string(&path)?.contains(&sha256));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn managed_project_credentials_require_protected_profile_writes() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("ase.toml");
        std::fs::write(&path, "[project_api]\nenabled = true\n")?;
        let issue = || {
            ProfileEdit::Manage(Change::CreateProjectCredential {
                name: "agent".into(),
                sha256: "a".repeat(64),
                targets: vec![1],
            })
        };
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664))?;
        assert!(update(&path, None, None, issue()).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777))?;
        assert!(update(&path, None, None, issue()).is_err());
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        assert!(update(&path, None, None, issue()).is_ok());
        Ok(())
    }
}
