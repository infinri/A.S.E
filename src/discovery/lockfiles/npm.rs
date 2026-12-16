use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

use super::{Node, Nodes};

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Entry {
    name: String,
    version: String,
    private: bool,
    dev: bool,
    link: bool,
    resolved: String,
    dependencies: BTreeMap<String, String>,
    dev_dependencies: BTreeMap<String, String>,
    optional_dependencies: BTreeMap<String, String>,
    peer_dependencies: BTreeMap<String, String>,
}

impl Entry {
    fn link_target(&self) -> Option<&str> {
        self.link
            .then(|| self.resolved.strip_prefix("./").unwrap_or(&self.resolved))
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Legacy {
    version: String,
    dev: bool,
    requires: BTreeMap<String, String>,
    dependencies: BTreeMap<String, Legacy>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Lock {
    name: String,
    version: String,
    lockfile_version: u64,
    packages: BTreeMap<String, Entry>,
    dependencies: BTreeMap<String, Legacy>,
}

fn flatten_legacy(
    parent: &str,
    dependencies: BTreeMap<String, Legacy>,
    entries: &mut BTreeMap<String, Entry>,
) {
    for (name, package) in dependencies {
        let path = installed_path(parent, &name);
        let (name, version) = package
            .version
            .strip_prefix("npm:")
            .and_then(|alias| alias.rsplit_once('@'))
            .unwrap_or((name.as_str(), package.version.as_str()));
        entries.insert(
            path.clone(),
            Entry {
                name: name.to_owned(),
                version: version.to_owned(),
                dev: package.dev,
                dependencies: package.requires,
                ..Entry::default()
            },
        );
        flatten_legacy(&path, package.dependencies, entries);
    }
}

fn installed_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        format!("node_modules/{name}")
    } else {
        format!("{parent}/node_modules/{name}")
    }
}

fn installed_name(path: &str) -> &str {
    path.rsplit("node_modules/").next().unwrap_or(path)
}

fn package_name(name: &str) -> bool {
    if let Some((scope, name)) = name.split_once('/') {
        scope.starts_with('@') && scope.len() > 1 && simple_name(&scope[1..]) && simple_name(name)
    } else {
        simple_name(name)
    }
}

fn simple_name(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
}

fn resolve<'a>(
    entries: &'a BTreeMap<String, Entry>,
    mut parent: &str,
    dependency: &str,
) -> Option<&'a str> {
    if !package_name(dependency) {
        return None;
    }
    loop {
        if parent.rsplit('/').next() != Some("node_modules")
            && let Some((path, entry)) = entries.get_key_value(&installed_path(parent, dependency))
        {
            let Some(target) = entry.link_target() else {
                return Some(path);
            };
            return entries
                .get_key_value(target)
                .filter(|(_, entry)| !entry.link)
                .map(|(path, _)| path.as_str());
        }
        if parent.is_empty() {
            return None;
        }
        parent = parent.rsplit_once('/').map_or("", |(previous, _)| previous);
    }
}

pub(super) fn parse(
    bytes: &[u8],
    manifest: impl FnOnce() -> Result<Option<Entry>>,
) -> Result<(Nodes, BTreeSet<String>)> {
    let mut lock: Lock = serde_json::from_slice(bytes).context("invalid npm lockfile")?;
    if !matches!(lock.lockfile_version, 1..=3) {
        return Ok((Nodes::new(), BTreeSet::new()));
    }
    let manifest = manifest()?;
    let private_root = manifest.as_ref().is_some_and(|entry| entry.private);
    if lock.lockfile_version == 1 {
        flatten_legacy("", lock.dependencies, &mut lock.packages);
        let mut root = manifest.unwrap_or_default();
        if !lock.name.is_empty() {
            root.name.clone_from(&lock.name);
        }
        if !lock.version.is_empty() {
            root.version.clone_from(&lock.version);
        }
        lock.packages.insert(String::new(), root);
    }
    let root = lock.packages.entry(String::new()).or_default();
    if root.name.is_empty() {
        root.name = lock.name;
    }
    if root.version.is_empty() {
        root.version = lock.version;
    }
    let local_targets: BTreeSet<_> = lock
        .packages
        .values()
        .filter_map(Entry::link_target)
        .filter(|target| {
            !target.is_empty() && !target.split('/').any(|part| part == "node_modules")
        })
        .collect();
    let mut nodes = Nodes::new();
    let mut unversioned = BTreeSet::new();
    for (path, entry) in &lock.packages {
        if entry.link
            || (!path.is_empty()
                && path
                    .split('/')
                    .any(|part| matches!(part, "" | "." | "..") || part.contains('\\')))
        {
            continue;
        }
        let name = if entry.name.is_empty() {
            installed_name(path)
        } else {
            &entry.name
        };
        let parsed_version = semver::Version::parse(&entry.version);
        if parsed_version.is_err() {
            unversioned.insert(name);
        }
        let mut node = if package_name(name) && parsed_version.is_ok() {
            Node::package("npm", name, &entry.version, entry.dev)?
        } else if path.is_empty() {
            Node::project(if name.is_empty() {
                "npm project".into()
            } else {
                name.to_owned()
            })
        } else {
            continue;
        };
        node.installed_path = Some(if path.is_empty() {
            ".".into()
        } else {
            path.clone()
        });
        node.local_package = if path.is_empty() {
            private_root || entry.private
        } else {
            local_targets.contains(path.as_str()) || entry.resolved.starts_with("file:")
        };
        nodes.insert(path.clone(), node);
    }

    let paths: BTreeSet<_> = nodes.keys().cloned().collect();
    for (path, node) in &mut nodes {
        let entry = &lock.packages[path];
        for name in entry
            .dependencies
            .keys()
            .chain(entry.optional_dependencies.keys())
            .chain(entry.peer_dependencies.keys())
        {
            if let Some(target) =
                resolve(&lock.packages, path, name).filter(|target| paths.contains(*target))
            {
                node.edge(target.to_owned(), false);
            }
        }
        if !path.split('/').any(|part| part == "node_modules") {
            for name in entry.dev_dependencies.keys() {
                if let Some(target) =
                    resolve(&lock.packages, path, name).filter(|target| paths.contains(*target))
                {
                    node.edge(target.to_owned(), true);
                }
            }
        }
    }
    let aliases = lock
        .packages
        .iter()
        .filter_map(|(path, entry)| {
            let target = nodes.get(entry.link_target()?)?;
            let name = installed_name(path);
            (target.local_package
                && name != path
                && package_name(name)
                && !unversioned.contains(name))
            .then(|| name.to_owned())
        })
        .collect();
    Ok((nodes, aliases))
}
