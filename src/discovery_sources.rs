use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use oci_spec::distribution::Reference;
use reqwest::{
    Client, Url,
    header::{AUTHORIZATION, HeaderValue},
};

mod git;
pub(crate) use git::stage_manifests;
mod github;
mod registry;
mod repository;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::input::read_json;

const PAGE_SIZE: usize = 100;
const MAX_CATALOG_BYTES: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct RepositoryName {
    full_name: String,
}

fn segment(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 255
        && !matches!(text, "." | "..")
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn github_repository(source: &str) -> Result<(&str, &str)> {
    let (owner, repo) = source
        .strip_prefix("github:")
        .and_then(|s| s.split_once('/'))
        .context("expected github:OWNER/REPOSITORY")?;
    ensure!(
        segment(owner) && segment(repo),
        "invalid GitHub repository name"
    );
    Ok((owner, repo))
}

fn azure_name(name: &str) -> bool {
    !name.trim().is_empty()
        && !matches!(name, "." | "..")
        && name.len() <= 255
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

fn azure_repository(org: &str, project: &str, repo: &str) -> Result<String> {
    ensure!(
        segment(org) && azure_name(project) && azure_name(repo),
        "invalid Azure repository path"
    );
    let mut url = Url::parse("https://dev.azure.com/")?;
    url.path_segments_mut()
        .expect("HTTPS URL has path segments")
        .extend([org, project, "_git", repo]);
    Ok(format!("git+{url}"))
}

pub(crate) fn registered_remote(source: &str) -> Result<Option<String>> {
    if source.starts_with("github:") {
        let (owner, repo) = github_repository(source)?;
        return Ok(Some(format!("github:{owner}/{repo}")));
    }
    if let Some(path) = source.strip_prefix("azure:") {
        let (org, path) = path
            .split_once('/')
            .context("expected azure:ORGANIZATION/PROJECT/REPOSITORY")?;
        let (project, repo) = path
            .split_once('/')
            .context("expected azure:ORGANIZATION/PROJECT/REPOSITORY")?;
        return Ok(Some(azure_repository(org, project, repo)?));
    }
    if let Some(image) = source.strip_prefix("container:") {
        let reference = image
            .parse::<Reference>()
            .context("invalid OCI image reference")?;
        return Ok(Some(format!("container:{reference}")));
    }
    for (prefix, host) in [("gitlab:", "gitlab.com"), ("bitbucket:", "bitbucket.org")] {
        if let Some(path) = source.strip_prefix(prefix) {
            let (group, repo) = path
                .rsplit_once('/')
                .context("expected a repository path with a namespace")?;
            ensure!(
                group.split('/').all(segment)
                    && segment(repo)
                    && (prefix == "gitlab:" || !group.contains('/')),
                "invalid repository path"
            );
            return Ok(Some(format!("git+https://{host}/{path}")));
        }
    }
    if let Some(raw) = source
        .strip_prefix("git+")
        .or_else(|| source.starts_with("https://").then_some(source))
    {
        let url = Url::parse(raw).context("invalid HTTPS Git repository URL")?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() != "/",
            "use a credential-free HTTPS repository URL without a query or fragment"
        );
        if url.host_str() == Some("github.com") && url.port().is_none() {
            let path = url.path().trim_matches('/');
            let path = path.strip_suffix(".git").unwrap_or(path);
            let id = format!("github:{path}");
            github_repository(&id)?;
            return Ok(Some(id));
        }
        return Ok(Some(format!("git+{url}")));
    }
    Ok(None)
}

pub(crate) fn declaration(product: &str, version: &str) -> Result<Vec<u8>> {
    ensure!(
        !product.trim().is_empty()
            && product.len() <= 255
            && !product.chars().any(char::is_control),
        "enter a product name of at most 255 bytes"
    );
    ensure!(
        !version.trim().is_empty()
            && version.len() <= 128
            && !version.chars().any(char::is_control),
        "enter a version of at most 128 bytes"
    );
    Ok(serde_json::to_vec(&json!({
        "bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "components":[{"type":"application","name":product,"version":version}]
    }))?)
}

fn source_client(source: &str) -> Result<Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Some(token) = std::env::var_os("ASE_SOURCE_BEARER_TOKEN") {
        ensure!(
            scope_matches(source),
            "include the exact requested source in ASE_SOURCE_SCOPE before using its bearer token"
        );
        let token = token.to_str().context("source token must be ASCII")?;
        ensure!(
            crate::input::is_visible_ascii(token, 1..=16384),
            "invalid source bearer token"
        );
        let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
            .context("invalid source bearer token")?;
        value.set_sensitive(true);
        headers.insert(AUTHORIZATION, value);
    }

    Ok(crate::input::https_client(Duration::from_secs(30))
        .default_headers(headers)
        .user_agent(concat!(
            "ase/",
            env!("CARGO_PKG_VERSION"),
            " (source discovery)"
        ))
        .build()?)
}

fn scope_matches(source: &str) -> bool {
    std::env::var("ASE_SOURCE_SCOPE").is_ok_and(|scope| source_in_scope(&scope, source))
}

fn source_in_scope(scope: &str, source: &str) -> bool {
    if !scope.contains(',') || !scope.starts_with("github:") {
        return scope == source;
    }
    let Some(requested) = source.strip_prefix("github:") else {
        return false;
    };
    scope
        .split(',')
        .map(str::trim)
        .try_fold(false, |matched, entry| {
            let repository = entry.strip_prefix("github:").unwrap_or(entry);
            let (owner, name) = repository.split_once('/')?;
            (segment(owner) && segment(name)).then_some(matched || repository == requested)
        })
        .unwrap_or(false)
}

#[cfg(test)]
#[test]
fn github_scope_authorizes_only_listed_repositories() {
    let scope = "github:example/one, example/two, github:example/three";
    for source in [
        "github:example/one",
        "github:example/two",
        "github:example/three",
    ] {
        assert!(source_in_scope(scope, source));
    }
    for source in [
        "github:example",
        "github:example/two-extra",
        "git+https://github.com/example/two.git",
    ] {
        assert!(!source_in_scope(scope, source));
    }
    for invalid in [
        "github:example/one,",
        "github:example/one, example/*",
        "github:example/one, gitlab:example/two",
    ] {
        assert!(!source_in_scope(invalid, "github:example/one"));
    }
    assert!(source_in_scope("github:example", "github:example"));
    assert!(source_in_scope("github:example/one", "github:example/one"));
    assert!(source_in_scope(
        "container:registry.example/repo:tag",
        "container:registry.example/repo:tag"
    ));
}

pub(crate) fn is_remote_source(source: &str) -> bool {
    source.starts_with("github:") || source.starts_with("container:") || source.starts_with("git+")
}

pub(crate) fn validate_remote_inventory(source: &str) -> Result<()> {
    if source.starts_with("git+") {
        registered_remote(source)?.context("invalid Git remote")?;
        return Ok(());
    }
    ensure!(
        source.starts_with("github:") || source.starts_with("container:"),
        "unsupported remote inventory source"
    );
    if let Some(image) = source.strip_prefix("container:") {
        ensure!(
            image.parse::<Reference>()?.digest().is_some(),
            "register the image by digest before scheduling an SBOM refresh"
        );
    }
    Ok(())
}

pub(crate) async fn repository_inventory(
    source: &str,
    providers: Option<&crate::provider_setup::LocalProviders>,
) -> Result<(Vec<u8>, crate::store::InventoryOrigin)> {
    use crate::store::InventoryOrigin;
    let registered = registered_remote(source)?
        .context("register a GitHub repository or OCI image before fetching its SBOM")?;
    let client = source_client(&registered)?;
    if let Some(image) = registered.strip_prefix("container:") {
        ensure!(
            scope_matches(&registered),
            "set ASE_SOURCE_SCOPE to the exact registered image before contacting its registry"
        );
        return registry::inventory(&client, image, providers).await;
    }
    let (git_url, published) = if let Some(url) = registered.strip_prefix("git+") {
        let published = if let Ok(repository) = repository::identify(&registered) {
            Some(repository::inventory(&client, repository).await)
        } else {
            None
        };
        (url.to_owned(), published)
    } else {
        let (owner, repo) = github_repository(&registered)?;
        let published = github::inventory(&client, owner, repo).await
            .context("could not fetch the GitHub dependency graph SBOM; check repository visibility and dependency graph availability");
        (
            format!("https://github.com/{owner}/{repo}.git"),
            Some(published),
        )
    };
    match published {
        Some(Ok(raw)) => return Ok((raw, InventoryOrigin::Import)),
        Some(Err(error))
            if providers.is_none()
                || !error
                    .downcast_ref::<crate::input::RemoteStatus>()
                    .is_some_and(|s| matches!(s.0.as_u16(), 404 | 409 | 410)) =>
        {
            return Err(error);
        }
        _ => {}
    }
    let providers = providers.context(
        "approved local Syft execution is required for a Git repository without a published SBOM",
    )?;
    ensure!(
        scope_matches(&registered),
        "include the exact repository in ASE_SOURCE_SCOPE before Git acquisition"
    );
    Ok((
        git::inventory(&client, &git_url, providers).await?,
        InventoryOrigin::Syft,
    ))
}

async fn bitbucket_catalog(
    client: &Client,
    workspace: &str,
    page: u32,
) -> Result<(Vec<String>, Option<u32>)> {
    #[derive(Deserialize)]
    struct Repos {
        next: Option<String>,
        values: Vec<RepositoryName>,
    }
    ensure!(segment(workspace), "expected bitbucket:WORKSPACE");
    let endpoint = format!("https://api.bitbucket.org/2.0/repositories/{workspace}");
    let url = format!("{endpoint}?pagelen={PAGE_SIZE}&fields=next,values.full_name&page={page}");
    let repos: Repos = read_json(client.get(url), MAX_CATALOG_BYTES).await?;
    ensure!(
        repos.values.len() <= PAGE_SIZE,
        "unexpected Bitbucket page size"
    );
    let mut sources = Vec::new();
    for repo in repos.values {
        let (org, name) = repo
            .full_name
            .split_once('/')
            .context("invalid Bitbucket repository path")?;
        ensure!(
            org.eq_ignore_ascii_case(workspace) && segment(name),
            "repository outside requested Bitbucket workspace"
        );
        sources.push(format!("bitbucket:{org}/{name}"));
    }
    let next_page = if let Some(next) = repos.next {
        let url = Url::parse(&next)?;
        ensure!(
            url.as_str().split('?').next() == Some(&endpoint)
                && url
                    .query_pairs()
                    .any(|(key, value)| key == "page" && value.parse::<u32>() == Ok(page + 1)),
            "unsupported Bitbucket continuation; repeat discovery with an updated client"
        );
        Some(page + 1)
    } else {
        None
    };
    Ok((sources, next_page))
}

async fn azure_catalog(client: &Client, scope: &str, page: u32) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Project {
        name: String,
        id: String,
    }
    #[derive(Deserialize)]
    struct Repository {
        name: String,
        project: Project,
    }
    #[derive(Deserialize)]
    struct Repositories {
        count: usize,
        value: Vec<Repository>,
    }
    ensure!(
        page == 1,
        "Azure DevOps returns its repository list in one response"
    );
    let (org, project) = scope
        .split_once('/')
        .map_or((scope, None), |(org, p)| (org, Some(p)));
    ensure!(
        segment(org) && project.is_none_or(azure_name),
        "expected azure:ORGANIZATION[/PROJECT]"
    );
    let mut url = Url::parse("https://dev.azure.com/")?;
    {
        let mut path = url
            .path_segments_mut()
            .expect("HTTPS URL has path segments");
        path.push(org);
        if let Some(project) = project {
            path.push(project);
        }
        path.extend(["_apis", "git", "repositories"]);
    }
    url.query_pairs_mut().append_pair("api-version", "7.1");
    let repos: Repositories = read_json(client.get(url), MAX_CATALOG_BYTES).await?;
    ensure!(
        repos.count == repos.value.len(),
        "incomplete Azure DevOps repositories response"
    );
    repos
        .value
        .into_iter()
        .map(|r| {
            ensure!(
                project.is_none_or(|p| r.project.name.eq_ignore_ascii_case(p)
                    || r.project.id.eq_ignore_ascii_case(p)),
                "repository outside requested Azure DevOps project"
            );
            azure_repository(org, &r.project.name, &r.name)
        })
        .collect()
}

pub(crate) async fn resolve_image(source: &str) -> Result<Value> {
    ensure!(
        scope_matches(source),
        "set ASE_SOURCE_SCOPE to the exact image tag before contacting its registry"
    );
    let image: Reference = source
        .strip_prefix("container:")
        .context("--resolve-digest requires a container image tag")?
        .parse()?;
    let identity = registry::resolve_tag(&source_client(source)?, &image).await?;
    Ok(json!({"source": source, "sources": [format!("container:{identity}")]}))
}

#[derive(serde::Serialize)]
#[serde(untagged)]
pub(crate) enum CatalogPage<'a> {
    Numbered {
        next_page: Option<u32>,
        page: u32,
        source: &'a str,
        sources: Vec<String>,
    },
    Tags {
        after_tag: Option<&'a str>,
        next_after_tag: Option<String>,
        source: &'a str,
        sources: Vec<String>,
    },
}

pub(crate) async fn organization_catalog(
    source: &str,
    page: u32,
    include_subgroups: bool,
) -> Result<(Vec<String>, Option<u32>)> {
    ensure!(
        !include_subgroups || source.starts_with("gitlab:"),
        "--include-subgroups requires a GitLab group"
    );
    let client = source_client(source)?;
    let authenticated = std::env::var_os("ASE_SOURCE_BEARER_TOKEN").is_some();
    let (sources, next_page) = if let Some(org) = source.strip_prefix("github:") {
        ensure!(segment(org), "expected github:ORGANIZATION");
        let visibility = if authenticated { "all" } else { "public" };
        let url = format!(
            "https://api.github.com/orgs/{org}/repos?type={visibility}&sort=full_name&per_page={PAGE_SIZE}&page={page}"
        );
        let repos: Vec<RepositoryName> = read_json(client.get(url), MAX_CATALOG_BYTES).await?;
        ensure!(repos.len() <= PAGE_SIZE, "unexpected repository page size");
        let next_page = (repos.len() == PAGE_SIZE).then_some(page + 1);
        let mut sources = Vec::new();
        for repo in repos {
            let source = format!("github:{}", repo.full_name);
            let (owner, _) = github_repository(&source)?;
            ensure!(
                owner.eq_ignore_ascii_case(org),
                "repository is outside requested organization"
            );
            sources.push(source);
        }
        (sources, next_page)
    } else if let Some(workspace) = source.strip_prefix("bitbucket:") {
        bitbucket_catalog(&client, workspace, page).await?
    } else if let Some(scope) = source.strip_prefix("azure:") {
        (azure_catalog(&client, scope, page).await?, None)
    } else if let Some(group) = source.strip_prefix("gitlab:") {
        ensure!(
            group.len() <= 255 && group.split('/').all(segment),
            "expected gitlab:GROUP[/SUBGROUP]"
        );
        let mut url = Url::parse("https://gitlab.com/api/v4/groups/")?;
        url.path_segments_mut()
            .expect("HTTPS URL has path segments")
            .pop_if_empty()
            .push(group)
            .push("projects");
        if !authenticated {
            url.query_pairs_mut().append_pair("visibility", "public");
        }
        if include_subgroups {
            url.query_pairs_mut()
                .append_pair("include_subgroups", "true");
        }
        url.query_pairs_mut()
            .append_pair("with_shared", "false")
            .append_pair("order_by", "id")
            .append_pair("sort", "asc")
            .append_pair("per_page", &PAGE_SIZE.to_string())
            .append_pair("page", &page.to_string());
        #[derive(Deserialize)]
        struct Project {
            path_with_namespace: String,
        }
        let projects: Vec<Project> = read_json(client.get(url), MAX_CATALOG_BYTES).await?;
        ensure!(projects.len() <= PAGE_SIZE, "unexpected project page size");
        let next_page = (projects.len() == PAGE_SIZE).then_some(page + 1);
        let mut sources = Vec::new();
        for project in projects {
            let (namespace, project) = project
                .path_with_namespace
                .rsplit_once('/')
                .context("invalid project path")?;
            ensure!(
                (namespace.eq_ignore_ascii_case(group)
                    || (include_subgroups
                        && namespace
                            .get(..group.len())
                            .is_some_and(|s| s.eq_ignore_ascii_case(group))
                        && namespace
                            .get(group.len()..)
                            .is_some_and(|rest| rest.starts_with('/'))
                        && namespace.split('/').all(segment)))
                    && segment(project),
                "project outside requested GitLab group"
            );
            sources.push(format!("gitlab:{namespace}/{project}"));
        }
        (sources, next_page)
    } else {
        bail!(
            "use github:ORGANIZATION, gitlab:GROUP, bitbucket:WORKSPACE, azure:ORGANIZATION[/PROJECT], or container:docker.io/NAMESPACE/REPOSITORY"
        )
    };
    Ok((sources, next_page))
}

pub(crate) async fn catalog<'a>(
    source: &'a str,
    page: u32,
    after_tag: Option<&'a str>,
) -> Result<CatalogPage<'a>> {
    ensure!(
        after_tag.is_none() || source.starts_with("container:"),
        "--after-tag requires an OCI registry"
    );
    let (sources, next_page) = if let Some(image) = source.strip_prefix("container:") {
        let client = source_client(source)?;
        let authenticated = std::env::var_os("ASE_SOURCE_BEARER_TOKEN").is_some();
        let reference: Reference = image.parse().context("invalid OCI repository")?;
        if reference.registry() != "docker.io" || authenticated || after_tag.is_some() {
            ensure!(page == 1, "use --after-tag for OCI registry continuation");
            ensure!(
                scope_matches(source),
                "set ASE_SOURCE_SCOPE to the exact registry catalog source before contacting its registry"
            );
            return registry::tags(&client, source, &reference, after_tag).await;
        }
        let (namespace, repo) = reference
            .repository()
            .split_once('/')
            .context("expected Docker Hub namespace/repository")?;
        ensure!(
            segment(namespace) && segment(repo),
            "expected Docker Hub namespace/repository"
        );
        let url = format!(
            "https://hub.docker.com/v2/namespaces/{namespace}/repositories/{repo}/tags?page_size={PAGE_SIZE}&page={page}"
        );
        #[derive(Deserialize)]
        struct Tags {
            next: Option<String>,
            results: Vec<Tag>,
        }
        #[derive(Deserialize)]
        struct Tag {
            name: String,
            digest: Option<String>,
        }
        let tags: Tags = read_json(client.get(url), MAX_CATALOG_BYTES).await?;
        ensure!(
            tags.results.len() <= PAGE_SIZE,
            "unexpected registry page size"
        );
        let mut images = Vec::new();
        for tag in tags.results {
            ensure!(segment(&tag.name), "invalid image tag in registry metadata");
            let tagged = format!("docker.io/{namespace}/{repo}:{}", tag.name);
            let identity = match tag.digest {
                Some(digest) if !digest.is_empty() => format!("{tagged}@{digest}"),
                _ => tagged,
            };
            let image = identity
                .parse::<Reference>()
                .context("invalid image identity in registry metadata")?;
            images.push(format!("container:{image}"));
        }
        (images, tags.next.map(|_| page + 1))
    } else {
        organization_catalog(source, page, false).await?
    };
    Ok(CatalogPage::Numbered {
        next_page,
        page,
        source,
        sources,
    })
}
