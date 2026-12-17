mod npm;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use packageurl::PackageUrl;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{NPM_SHRINKWRAP, STDOUT_LIMIT, SourceKind};

const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_TOTAL: usize = 64 * 1024 * 1024;
const MAX_FILES: usize = 1024;
pub(crate) const LOCK_SCOPE: &str = "ase:lockfile:scope";
pub(crate) const LOCK_PATH: &str = "ase:lockfile:path";
pub(crate) const DEV_EDGE: &str = "ase:lockfile:development-dependency";
pub(crate) const INSTALLED_PATH: &str = "ase:lockfile:installed-path";

struct Node {
    name: String,
    version: Option<String>,
    purl: Option<String>,
    installed_path: Option<String>,
    local_package: bool,
    development: bool,
    edges: BTreeMap<String, bool>,
}

impl Node {
    fn project(name: String) -> Self {
        Self {
            name,
            version: None,
            purl: None,
            installed_path: None,
            local_package: false,
            development: false,
            edges: BTreeMap::new(),
        }
    }

    fn package(ecosystem: &str, name: &str, version: &str, development: bool) -> Result<Self> {
        let (namespace, name_part) = name.rsplit_once('/').unwrap_or(("", name));
        let mut purl = PackageUrl::new(ecosystem, name_part)?;
        if !namespace.is_empty() {
            purl.with_namespace(namespace)?;
        }
        purl.with_version(version)?;
        let purl = crate::inventory::canonical_registry_purl(purl).to_string();
        Ok(Self {
            name: name.to_owned(),
            version: Some(version.to_owned()),
            purl: Some(purl),
            installed_path: None,
            local_package: false,
            development,
            edges: BTreeMap::new(),
        })
    }

    fn edge(&mut self, target: String, development: bool) {
        self.edges
            .entry(target)
            .and_modify(|previous| *previous &= development)
            .or_insert(development);
    }
}

type Nodes = BTreeMap<String, Node>;

struct Lockfile {
    path: String,
    provider_path: String,
    shadowed: Option<String>,
    cataloger: &'static str,
    nodes: Nodes,
    link_aliases: BTreeSet<String>,
}

#[derive(Default)]
pub(super) struct Lockfiles {
    manifests: Vec<Lockfile>,
    inputs: BTreeMap<PathBuf, [u8; 32]>,
    bytes: usize,
}

fn lock_name(name: &str) -> bool {
    matches!(
        name,
        "composer.lock" | "Pipfile.lock" | "package-lock.json" | NPM_SHRINKWRAP
    )
}

fn regular(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn read(path: &Path) -> Result<Vec<u8>> {
    ensure!(
        regular(path)?,
        "lock input must be a regular file: {}",
        path.display()
    );
    let file = File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "lock input must be a regular file: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_FILE,
        "lock input exceeds size limit: {}",
        path.display()
    );
    Ok(bytes)
}

fn virtual_path(root: &Path, path: &Path) -> Result<String> {
    let parts = path
        .strip_prefix(root)?
        .iter()
        .map(|part| part.to_str().context("lock input path must be UTF-8"))
        .collect::<Result<Vec<_>>>()?;
    Ok(format!("/{}", parts.join("/")))
}

impl Lockfiles {
    pub(super) fn capture(
        kind: SourceKind,
        source: &Path,
        original_name: Option<&str>,
    ) -> Result<Self> {
        let mut output = Self::default();
        match kind {
            SourceKind::OciArchive => {}
            SourceKind::File => {
                if let Some(name) = original_name
                    .or_else(|| source.file_name()?.to_str())
                    .filter(|name| lock_name(name))
                {
                    let directory = source.parent().context("lock input directory is missing")?;
                    output.capture_one(directory, source, name, false)?;
                }
            }
            SourceKind::Directory => {
                let mut directories = vec![source.to_owned()];
                let mut paths = Vec::new();
                while let Some(directory) = directories.pop() {
                    for entry in fs::read_dir(directory)? {
                        let entry = entry?;
                        let kind = entry.file_type()?;
                        let name = entry.file_name();
                        if kind.is_dir() && name != ".git" && name != "node_modules" {
                            directories.push(entry.path());
                        } else if kind.is_file() && name.to_str().is_some_and(lock_name) {
                            paths.push(entry.path());
                            ensure!(paths.len() <= MAX_FILES, "too many supported lockfiles");
                        }
                    }
                }
                paths.sort();
                for path in paths {
                    let name = path
                        .file_name()
                        .and_then(|value| value.to_str())
                        .context("invalid lockfile name")?;
                    if name == "package-lock.json" && regular(&path.with_file_name(NPM_SHRINKWRAP))?
                    {
                        continue;
                    }
                    output.capture_one(source, &path, name, name == NPM_SHRINKWRAP)?;
                }
            }
        }
        Ok(output)
    }

    fn input(&mut self, path: &Path) -> Result<Vec<u8>> {
        let bytes = read(path)?;
        self.bytes += bytes.len();
        ensure!(
            self.bytes <= MAX_TOTAL,
            "lock inputs exceed total discovery size limit"
        );
        self.inputs
            .insert(path.to_owned(), Sha256::digest(&bytes).into());
        Ok(bytes)
    }

    fn adjacent<T: serde::de::DeserializeOwned>(
        &mut self,
        lockfile: &Path,
        name: &str,
    ) -> Result<Option<T>> {
        let path = lockfile.with_file_name(name);
        if regular(&path)? {
            let bytes = self.input(&path)?;
            return Ok(Some(serde_json::from_slice(&bytes).with_context(|| {
                format!("invalid manifest {}", path.display())
            })?));
        }
        Ok(None)
    }

    fn capture_one(
        &mut self,
        root: &Path,
        file: &Path,
        name: &str,
        prefer_shrinkwrap: bool,
    ) -> Result<()> {
        let provider_path = virtual_path(root, file)?;
        let path = virtual_path(root, &file.with_file_name(name))?;
        let bytes = self.input(file)?;
        let (cataloger, contents) = match name {
            "composer.lock" => (
                "php-composer-lock-cataloger",
                composer(&bytes, self.adjacent(file, "composer.json")?)
                    .map(|nodes| (nodes, BTreeSet::new())),
            ),
            "Pipfile.lock" => (
                "python-package-cataloger",
                pipenv(&bytes).map(|nodes| (nodes, BTreeSet::new())),
            ),
            _ => (
                "javascript-lock-cataloger",
                npm::parse(&bytes, || self.adjacent(file, "package.json")),
            ),
        };
        let (nodes, link_aliases) = contents.with_context(|| format!("invalid lockfile {path}"))?;
        let shadowed = prefer_shrinkwrap
            .then(|| virtual_path(root, &file.with_file_name("package-lock.json")))
            .transpose()?;
        self.manifests.push(Lockfile {
            path,
            provider_path,
            shadowed,
            cataloger,
            nodes,
            link_aliases,
        });
        Ok(())
    }

    pub(super) fn apply(self, raw: Vec<u8>) -> Result<Vec<u8>> {
        if self.manifests.is_empty() {
            return Ok(raw);
        }
        for (path, digest) in self.inputs {
            ensure!(
                Sha256::digest(read(&path)?)[..] == digest,
                "lock input changed during discovery: {}",
                path.display()
            );
        }
        let mut document: Value = serde_json::from_slice(&raw)?;
        let mut components = take_array(&mut document, "components")?;
        let mut dependencies = take_array(&mut document, "dependencies")?;
        for manifest in self.manifests {
            manifest.merge(&mut components, &mut dependencies)?;
        }
        document["components"] = Value::Array(components);
        if !dependencies.is_empty() {
            document["dependencies"] = Value::Array(dependencies);
        }
        let corrected = serde_json::to_vec(&document)?;
        ensure!(
            corrected.len() <= STDOUT_LIMIT,
            "corrected inventory exceeds discovery output limit"
        );
        Ok(corrected)
    }
}

fn take_array(document: &mut Value, name: &str) -> Result<Vec<Value>> {
    match document
        .as_object_mut()
        .context("Syft inventory must be an object")?
        .remove(name)
    {
        None => Ok(Vec::new()),
        Some(Value::Array(values)) => Ok(values),
        _ => anyhow::bail!("invalid Syft inventory {name}"),
    }
}

fn from_catalog(component: &Value, cataloger: &str, path: &str) -> bool {
    let Some(properties) = component["properties"].as_array() else {
        return false;
    };
    let mut locations = properties.iter().filter(|p| {
        p["name"]
            .as_str()
            .is_some_and(|name| name.starts_with("syft:location:") && name.ends_with(":path"))
    });
    locations.next().is_some_and(|p| p["value"] == path)
        && locations.next().is_none()
        && properties
            .iter()
            .any(|p| p["name"] == "syft:package:foundBy" && p["value"] == cataloger)
}

fn property(component: &mut Value, name: &str, value: &str) -> Result<()> {
    if component["properties"].is_null() {
        component["properties"] = json!([]);
    }
    component["properties"]
        .as_array_mut()
        .context("invalid Syft component properties")?
        .push(json!({"name":name,"value":value}));
    Ok(())
}

impl Lockfile {
    fn merge(self, components: &mut Vec<Value>, dependencies: &mut Vec<Value>) -> Result<()> {
        let mut removed = BTreeSet::new();
        if self.shadowed.is_some() || !self.link_aliases.is_empty() {
            components.retain(|component| {
                let shadowed = self
                    .shadowed
                    .as_deref()
                    .is_some_and(|path| from_catalog(component, self.cataloger, path));
                let link = component["version"].is_null()
                    && component["name"]
                        .as_str()
                        .is_some_and(|name| self.link_aliases.contains(name))
                    && from_catalog(component, self.cataloger, &self.provider_path);
                if (shadowed || link)
                    && let Some(id) = component["bom-ref"].as_str()
                {
                    removed.insert(id.to_owned());
                    return false;
                }
                true
            });
        }
        let mut existing = BTreeMap::<_, Vec<_>>::new();
        let mut scoped = BTreeSet::new();
        for (index, component) in components.iter().enumerate() {
            if from_catalog(component, self.cataloger, &self.provider_path)
                && let (Some(purl), Some(id)) =
                    (component["purl"].as_str(), component["bom-ref"].as_str())
            {
                scoped.insert(id.to_owned());
                let purl = purl.parse::<PackageUrl>().map_or_else(
                    |_| purl.to_owned(),
                    |value| crate::inventory::canonical_registry_purl(value).to_string(),
                );
                existing.entry(purl).or_default().push(index);
            }
        }
        let mut refs = BTreeMap::new();
        let mut indexes = BTreeMap::new();
        for (key, node) in &self.nodes {
            let index = if let Some(index) = node
                .purl
                .as_ref()
                .and_then(|purl| existing.get_mut(purl))
                .and_then(Vec::pop)
            {
                index
            } else {
                let id = format!(
                    "ase-lockfile:{}",
                    hex::encode(Sha256::digest(format!("{}\0{key}", self.path)))
                );
                let mut component = json!({"type": if key.is_empty() { "application" } else { "library" },
                    "bom-ref":id,"name":node.name});
                if let Some(purl) = &node.purl {
                    component["purl"] = json!(purl);
                    component["version"] = json!(node.version);
                }
                property(&mut component, "syft:location:0:path", &self.path)?;
                components.push(component);
                components.len() - 1
            };
            let component = &mut components[index];
            let id = component["bom-ref"]
                .as_str()
                .context("lock component has no reference")?
                .to_owned();
            if node.local_package {
                let fields = component
                    .as_object_mut()
                    .context("invalid Syft component")?;
                fields.remove("purl");
                fields.remove("cpe");
            } else if let Some(purl) = &node.purl {
                component["purl"] = json!(purl);
            }
            property(component, LOCK_PATH, &self.path)?;
            if let Some(path) = &node.installed_path {
                property(component, INSTALLED_PATH, path)?;
            }
            property(
                component,
                LOCK_SCOPE,
                if node.development {
                    "development"
                } else {
                    "production"
                },
            )?;
            indexes.insert(key, index);
            refs.insert(key, id);
        }

        let mut corrected = BTreeMap::<String, BTreeSet<String>>::new();
        for (key, node) in &self.nodes {
            let from = &refs[key];
            for (target, development) in &node.edges {
                let to = &refs[target];
                if from == to {
                    continue;
                }
                corrected
                    .entry(from.clone())
                    .or_default()
                    .insert(to.clone());
                if *development {
                    property(&mut components[indexes[key]], DEV_EDGE, to)?;
                }
            }
        }
        let replace_graph = self.cataloger != "python-package-cataloger" && !self.nodes.is_empty();
        let corrected_sources: BTreeSet<_> = refs.values().map(String::as_str).collect();
        if removed.is_empty() && !replace_graph && corrected.is_empty() {
            return Ok(());
        }
        dependencies.retain(|dependency| {
            !dependency["ref"]
                .as_str()
                .is_some_and(|id| removed.contains(id))
        });
        for dependency in dependencies.iter_mut() {
            let Some(id) = dependency["ref"].as_str().map(str::to_owned) else {
                continue;
            };
            let replacement = corrected.remove(&id);
            if let Some(edges) = dependency
                .get_mut("dependsOn")
                .and_then(Value::as_array_mut)
            {
                edges.retain(|edge| {
                    edge.as_str().is_none_or(|to| {
                        !removed.contains(to)
                            && !(replace_graph
                                && corrected_sources.contains(id.as_str())
                                && scoped.contains(to))
                    })
                });
                edges.extend(replacement.into_iter().flatten().map(Value::String));
                edges.sort_unstable_by(|a, b| a.as_str().cmp(&b.as_str()));
                edges.dedup();
            } else if let Some(replacement) = replacement {
                dependency["dependsOn"] = json!(replacement);
            }
            if let Some(provides) = dependency.get_mut("provides").and_then(Value::as_array_mut) {
                provides.retain(|edge| edge.as_str().is_none_or(|to| !removed.contains(to)));
            }
        }
        for (id, edges) in corrected {
            dependencies.push(json!({"ref":id,"dependsOn":edges}));
        }
        Ok(())
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ComposerPackage {
    name: String,
    version: String,
    require: BTreeMap<String, String>,
    #[serde(rename = "require-dev")]
    require_dev: BTreeMap<String, String>,
}

fn composer(bytes: &[u8], root: Option<ComposerPackage>) -> Result<Nodes> {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        packages: Vec<ComposerPackage>,
        #[serde(default, rename = "packages-dev")]
        packages_dev: Vec<ComposerPackage>,
    }
    let lock: Lock = serde_json::from_slice(bytes).context("invalid Composer lockfile")?;
    let mut nodes = Nodes::new();
    for (development, packages) in [(false, &lock.packages), (true, &lock.packages_dev)] {
        for package in packages {
            let node = Node::package("composer", &package.name, &package.version, development)?;
            if let Some(previous) = nodes.get(&package.name) {
                ensure!(
                    previous.purl == node.purl,
                    "conflicting versions in Composer lock for {}",
                    package.name
                );
            }
            nodes.entry(package.name.clone()).or_insert(node);
        }
    }
    let names: BTreeSet<_> = nodes.keys().cloned().collect();
    for package in lock.packages.into_iter().chain(lock.packages_dev) {
        let node = nodes
            .get_mut(&package.name)
            .expect("locked package was inserted");
        for name in package
            .require
            .into_keys()
            .filter(|name| names.contains(name))
        {
            node.edge(name, false);
        }
    }
    if let Some(root) = root {
        let mut node = Node::project(if root.name.is_empty() {
            "Composer project".into()
        } else {
            root.name
        });
        for (development, requirements) in [(false, root.require), (true, root.require_dev)] {
            for name in requirements.into_keys().filter(|name| names.contains(name)) {
                node.edge(name, development);
            }
        }
        nodes.insert(String::new(), node);
    }
    Ok(nodes)
}

fn pipenv(bytes: &[u8]) -> Result<Nodes> {
    #[derive(Deserialize)]
    struct Pin {
        version: Option<String>,
    }
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        default: BTreeMap<String, Pin>,
        #[serde(default)]
        develop: BTreeMap<String, Pin>,
    }
    let lock: Lock = serde_json::from_slice(bytes).context("invalid Pipenv lockfile")?;
    let mut nodes = Nodes::new();
    for (development, pins) in [(false, lock.default), (true, lock.develop)] {
        for (name, pin) in pins {
            let Some(version) = pin
                .version
                .as_deref()
                .and_then(|version| version.strip_prefix("=="))
            else {
                continue;
            };
            if version.parse::<pep440_rs::Version>().is_err() {
                continue;
            }
            let node = Node::package("pypi", &name, version, development)?;
            let key = node.purl.clone().expect("package has identity");
            nodes.entry(key).or_insert(node);
        }
    }
    Ok(nodes)
}
