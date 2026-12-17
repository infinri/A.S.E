use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{discovery, grype};

#[derive(Clone, Copy, ValueEnum)]
pub enum LocalProvider {
    Syft,
    Grype,
}

impl LocalProvider {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Syft => "syft",
            Self::Grype => "grype",
        }
    }
}

#[derive(Subcommand)]
pub enum ProviderCommand {
    /// List the locally supported providers and their configuration status.
    List,
    /// Check an executable pin and, for Grype, the local cache layout.
    Verify { provider: LocalProvider },
    /// Install a verified executable from a pinned official provider release.
    Install {
        provider: LocalProvider,
        /// Operator-controlled directory for the versioned executable.
        #[arg(long)]
        directory: PathBuf,
        /// Install an offline copy of the pinned official archive.
        #[arg(
            long,
            conflicts_with = "allow_download",
            required_unless_present = "allow_download"
        )]
        archive: Option<PathBuf>,
        /// Download the pinned archive from the provider's official GitHub release.
        #[arg(long)]
        allow_download: bool,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocalProviders {
    syft: Option<Executable>,
    pub(crate) syft_memory_limit_mib: Option<std::num::NonZeroU16>,
    grype: Option<GrypeSetup>,
    cve_binary_tool: Option<Executable>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Executable {
    executable: PathBuf,
    sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrypeSetup {
    executable: PathBuf,
    sha256: String,
    db_cache: PathBuf,
}

#[derive(Serialize)]
pub(crate) struct Verification {
    provider: &'static str,
    sha256_verified: bool,
    grype_cache_layout_checked: bool,
}

impl LocalProviders {
    pub(crate) fn binary_signature_launcher(&self) -> Option<(&Path, &str)> {
        self.cve_binary_tool
            .as_ref()
            .map(|config| (config.executable.as_path(), config.sha256.as_str()))
    }

    pub(crate) fn configured_executable(&self, provider: LocalProvider) -> Option<(&Path, &str)> {
        match provider {
            LocalProvider::Syft => self
                .syft
                .as_ref()
                .map(|config| (config.executable.as_path(), config.sha256.as_str())),
            LocalProvider::Grype => self
                .grype
                .as_ref()
                .map(|config| (config.executable.as_path(), config.sha256.as_str())),
        }
    }

    pub fn executable<'a>(
        &'a self,
        provider: LocalProvider,
        path: Option<&'a Path>,
        sha256: Option<&'a str>,
    ) -> Result<(&'a Path, &'a str)> {
        let name = provider.name();
        match (path, sha256) {
            (Some(path), Some(sha256)) => Ok((path, sha256)),
            (None, None) => self.configured_executable(provider).with_context(|| {
                format!("configure [providers.{name}] or pass --{name} and --{name}-sha256")
            }),
            _ => bail!("provide --{name} and --{name}-sha256 together"),
        }
    }

    pub fn grype_cache<'a>(&'a self, cache: Option<&'a Path>) -> Result<&'a Path> {
        cache
            .or_else(|| self.grype.as_ref().map(|config| config.db_cache.as_path()))
            .context("configure providers.grype.db_cache or pass --grype-db-cache")
    }

    pub(crate) async fn verify_configured(&self, provider: LocalProvider) -> Result<Verification> {
        let name = provider.name();
        let (path, expected) = self
            .configured_executable(provider)
            .with_context(|| format!("set [providers.{name}] in the file passed with --config"))?;
        let path = path.to_owned();
        let expected = expected.to_owned();
        let cache = match provider {
            LocalProvider::Syft => None,
            LocalProvider::Grype => Some(self.grype_cache(None)?.to_owned()),
        };
        tokio::task::spawn_blocking(move || {
            verify_local(provider, &path, &expected, cache.as_deref())
        })
        .await
        .context("checking local provider")?
    }

    pub async fn execute(&self, command: ProviderCommand) -> Result<Value> {
        match command {
            ProviderCommand::List => Ok(json!({
                "syft": { "configured": self.syft.is_some() },
                "grype": { "configured": self.grype.is_some() },
                "cve-binary-tool": { "configured": self.cve_binary_tool.is_some() },
            })),
            ProviderCommand::Install {
                provider,
                directory,
                archive,
                allow_download,
            } => {
                crate::provider_install::install(provider, directory, archive, allow_download).await
            }
            ProviderCommand::Verify { provider } => {
                Ok(json!(self.verify_configured(provider).await?))
            }
        }
    }
}

pub(crate) fn verify_local(
    provider: LocalProvider,
    path: &Path,
    expected: &str,
    cache: Option<&Path>,
) -> Result<Verification> {
    discovery::verify_provider(path, expected, provider.name())?;
    if let Some(cache) = cache {
        grype::resolve_cache(cache)?;
    }
    Ok(Verification {
        provider: provider.name(),
        sha256_verified: true,
        grype_cache_layout_checked: cache.is_some(),
    })
}
