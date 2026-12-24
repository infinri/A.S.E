use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::{
    Config,
    config::MAX_CONFIG_BYTES,
    discovery::{bounded_provider_output, isolated_command, run_bounded, stage_verified_provider},
    input::{read_limited, sha256_hex},
    profile::{self, ProfileEdit},
    provider_setup::LocalProvider,
};

use super::{catalog_status_command, require_current_catalog_build, resolve_cache};

const UPDATE_TIMEOUT: Duration = Duration::from_secs(600);
const CHECK_TIMEOUT: Duration = Duration::from_secs(60);
const PREVIOUS_CACHE_RETENTION: Duration = Duration::from_secs(60 * 60);
const RETIRED: &str = ".retired";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Check {
    current_db: Option<Build>,
    update_available: bool,
}

#[derive(Deserialize)]
struct Build {
    built: DateTime<Utc>,
}

fn command(executable: &Path, work: &Path, cache: &Path) -> Result<tokio::process::Command> {
    let mut cmd = isolated_command(executable, work);
    cmd.env("GRYPE_DB_CACHE_DIR", super::cache_argument(cache)?)
        .env("GRYPE_DB_UPDATE_URL", "https://grype.anchore.io/databases")
        .env("GRYPE_CHECK_FOR_APP_UPDATE", "false")
        .env("GRYPE_DB_VALIDATE_BY_HASH_ON_START", "true")
        .env("GRYPE_DB_VALIDATE_AGE", "true");
    Ok(cmd)
}

async fn update(executable: &Path, work: &Path, cache: &Path) -> Result<()> {
    let mut cmd = command(executable, work, cache)?;
    cmd.args(["db", "update"]);
    run_bounded(&mut cmd, UPDATE_TIMEOUT, "grype db update").await?;
    Ok(())
}

async fn validate(executable: &Path, work: &Path, cache: &Path) -> Result<DateTime<Utc>> {
    let root = resolve_cache(cache)?;
    let raw = run_bounded(
        &mut catalog_status_command(executable, work, &root)?,
        CHECK_TIMEOUT,
        "grype db status",
    )
    .await?;
    let status: super::DatabaseStatus =
        serde_json::from_slice(&raw).context("invalid Grype catalog status")?;
    let schema = status.schema_version.trim_start_matches('v');
    ensure!(
        status.valid
            && schema.split('.').next() == Some("6")
            && status.path.canonicalize()? == root.join("6/vulnerability.db").canonicalize()?,
        "Grype catalog validation failed"
    );
    require_current_catalog_build(&status.built, Utc::now())?;
    Ok(DateTime::parse_from_rfc3339(&status.built)?.to_utc())
}

async fn prepare(provider: &Path, pin: &str) -> Result<(tempfile::TempDir, PathBuf)> {
    let provider = provider.to_owned();
    let pin = pin.to_owned();
    tokio::task::spawn_blocking(move || {
        let work = tempfile::tempdir()?;
        let executable = stage_verified_provider(&provider, &pin, work.path(), "grype")?;
        fs::write(work.path().join("grype.yaml"), super::CONFIG)?;
        Ok((work, executable))
    })
    .await
    .context("preparing verified Grype catalog maintenance")?
}

pub(crate) async fn initialize_catalog(provider: &Path, pin: &str, cache: &Path) -> Result<()> {
    let (work, executable) = prepare(provider, pin).await?;
    update(&executable, work.path(), cache).await
}

fn cache_storage(profile_path: &Path, active_cache: &Path) -> Result<PathBuf> {
    let folder = format!(
        ".ase-grype-{}",
        sha256_hex(profile_path.as_os_str().as_encoded_bytes())
    );
    let parent = active_cache
        .parent()
        .context("Grype cache needs a parent")?;
    let storage = if parent
        .file_name()
        .is_some_and(|name| name == folder.as_str())
    {
        parent.to_path_buf()
    } else {
        parent.join(folder)
    };
    if !storage.exists() {
        match fs::create_dir(&storage) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
    }
    ensure!(
        storage.symlink_metadata()?.is_dir(),
        "Grype cache storage must be a regular directory"
    );
    Ok(storage)
}

fn is_managed(cache: &Path, storage: &Path) -> bool {
    cache.parent() == Some(storage)
        && cache
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"catalog-"))
}

fn prune_retired(storage: &Path, active: &Path) -> Result<()> {
    for entry in fs::read_dir(storage)? {
        let entry = entry?;
        let path = entry.path();
        if path == active || !entry.file_type()?.is_dir() || !is_managed(&path, storage) {
            continue;
        }
        let old = fs::symlink_metadata(path.join(RETIRED))
            .ok()
            .filter(|metadata| metadata.is_file())
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|time| time.elapsed().ok())
            .is_some_and(|age| age >= PREVIOUS_CACHE_RETENTION);
        if old {
            fs::remove_dir_all(&path)?;
        }
    }
    Ok(())
}

pub(crate) async fn renew_catalog(path: &Path) -> Result<DateTime<Utc>> {
    let path = std::path::absolute(path)?;
    ensure!(
        path.symlink_metadata()?.file_type().is_file(),
        "Grype catalog renewal requires a regular profile file"
    );
    let bytes = read_limited(&path, MAX_CONFIG_BYTES)?;
    let config = Config::parse(&bytes, &path)?;
    let (provider, pin) = config
        .providers
        .executable(LocalProvider::Grype, None, None)?;
    let active = config.providers.grype_cache(None)?;
    ensure!(
        active.is_absolute(),
        "Grype catalog maintenance requires an absolute cache path"
    );
    let storage = cache_storage(&path, active)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(storage.join("update.lock"))?;
    lock.try_lock()
        .map_err(|error| anyhow::anyhow!("Grype catalog update lock unavailable: {error}"))?;
    if prune_retired(&storage, active).is_err() {
        eprintln!("Grype catalog maintenance could not clean up a retired managed cache.");
    }

    let (work, executable) = prepare(provider, pin).await?;
    let mut cmd = command(&executable, work.path(), active)?;
    cmd.args(["db", "check", "-o", "json"]);
    let (raw, status, _) =
        bounded_provider_output(&mut cmd, CHECK_TIMEOUT, "grype db check").await?;
    ensure!(
        status.success() || status.code() == Some(100),
        "Grype catalog lookup failed with {status}"
    );
    let check: Check = serde_json::from_slice(&raw).context("invalid Grype catalog check")?;
    if !check.update_available
        && let Ok(built) = validate(&executable, work.path(), active).await
    {
        return Ok(built);
    }

    let staged = tempfile::Builder::new()
        .prefix("catalog-")
        .tempdir_in(&storage)?;
    update(&executable, work.path(), staged.path()).await?;
    let built = validate(&executable, work.path(), staged.path()).await?;
    ensure!(
        check.current_db.is_none_or(|current| {
            built > current.built || (!check.update_available && built == current.built)
        }),
        "refusing to publish an older Grype catalog"
    );
    let edit = ProfileEdit::Bind {
        provider: LocalProvider::Grype,
        executable: provider.to_path_buf(),
        sha256: pin.to_owned(),
        db_cache: Some(staged.path().to_path_buf()),
    };
    let active = active.to_path_buf();
    tokio::task::spawn_blocking(move || {
        profile::update(&path, Some(&sha256_hex(&bytes)), Some(&config), edit)?;
        let _ = staged.keep();
        if is_managed(&active, &storage)
            && let Err(error) = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(active.join(RETIRED))
            && error.kind() != std::io::ErrorKind::AlreadyExists
        {
            eprintln!("Grype catalog maintenance could not mark the previous cache as retired.");
        }
        Ok(built)
    })
    .await
    .context("publishing the verified Grype catalog")?
}
