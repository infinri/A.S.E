use std::{collections::BTreeSet, path::Path};

use anyhow::{Context, Result, ensure};

use crate::{
    discovery,
    discovery::SourceKind,
    discovery_sources,
    runtime::Database,
    store::{self, advisory::AdvisoryStore, bulk},
};

#[derive(clap::Args, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    /// Existing local path or a source identifier.
    pub source: String,
    /// Register this product and version as declared infrastructure inventory.
    #[arg(long)]
    pub version: Option<String>,
    /// Short display name. Defaults to the source identifier.
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    owner: Option<String>,
}

impl Registration {
    pub(crate) async fn register(
        &self,
        store: AdvisoryStore<'_>,
        source_kind: Option<SourceKind>,
        monitor_local: bool,
    ) -> Result<store::Target> {
        let source = self.source.as_str();
        let name = self.name.as_deref().unwrap_or(source);
        let owner = self.owner.as_deref();
        let version = self.version.as_deref();
        ensure!(!name.trim().is_empty(), "target name is required");
        ensure!(!source.trim().is_empty(), "target source is required");
        if let Some(owner) = owner {
            ensure!(!owner.trim().is_empty(), "target owner cannot be blank");
        }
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
                store::Registration::LocalMonitor(crate::runtime::unix_seconds()?),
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
}

pub(crate) async fn refresh(
    db: &Database,
    root: Option<&Path>,
    organization: Option<&str>,
) -> Result<Vec<bulk::Receipt>> {
    if let Some(root) = root {
        ensure!(root.canonicalize()? == root, "watched root has moved");
        let mut sources = BTreeSet::new();
        for entry in root.read_dir()? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() || entry.file_name().to_string_lossy().starts_with('.')
            {
                continue;
            }
            let path = entry.path();
            let manifests = [
                "Cargo.toml",
                "composer.json",
                "package.json",
                "go.mod",
                "pyproject.toml",
                "requirements.txt",
                "pom.xml",
                "build.gradle",
                "Gemfile",
                "Dockerfile",
                ".git",
            ];
            let mut found = false;
            for name in manifests {
                if crate::input::entry_exists(&path.join(name))? {
                    found = true;
                    break;
                }
            }
            if !found {
                continue;
            }
            let source = discovery::registration_source(
                path.to_str().context("project path must be UTF-8")?,
                Some(discovery::SourceKind::Directory),
            )?;
            ensure!(
                discovery::registered_source(&source).and_then(|(_, path)| path.parent())
                    == Some(root),
                "project moved outside watched root"
            );
            ensure!(source.len() <= 4096, "project path too long");
            sources.insert(source);
            ensure!(
                sources.len() <= 1000,
                "watch a narrower root with at most 1000 projects"
            );
        }
        let count = sources.len();
        return Ok(vec![
            bulk::register_sources(db.advisory(), sources, count, None).await?,
        ]);
    }
    refresh_organization(
        db,
        organization.context("select a root or organization")?,
        None,
        false,
    )
    .await
}

pub(crate) async fn refresh_organization(
    db: &Database,
    organization: &str,
    owner: Option<&str>,
    include_subgroups: bool,
) -> Result<Vec<bulk::Receipt>> {
    ensure!(
        ["github:", "gitlab:", "bitbucket:", "azure:"]
            .iter()
            .any(|prefix| organization.starts_with(prefix)),
        "select a hosted organization catalog"
    );
    let mut page = 1;
    let mut receipts = Vec::new();
    loop {
        let discovery_sources::CatalogPage::Numbered {
            sources, next_page, ..
        } = discovery_sources::catalog(organization, page, None, include_subgroups).await?
        else {
            unreachable!("hosted organizations use numbered catalog pages");
        };
        receipts.push(bulk::register_page(db.advisory(), sources, owner).await?);
        if next_page.is_none() {
            break;
        }
        page += 1;
        ensure!(
            page <= 10_000,
            "organization catalog exceeds supported pagination"
        );
    }
    Ok(receipts)
}
