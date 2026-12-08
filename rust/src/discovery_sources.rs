use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use oci_spec::distribution::Reference;
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};

use crate::input::read_json;

const PAGE_SIZE: usize = 100;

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

fn public_client() -> Result<Client> {
    Ok(Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .user_agent("A.S.E. public source discovery")
        .build()?)
}

pub(crate) async fn repository_inventory(source: &str) -> Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Export {
        sbom: Box<RawValue>,
    }
    let registered = registered_remote(source)?
        .context("register a public GitHub repository before fetching its SPDX inventory")?;
    let (owner, repo) = github_repository(&registered)?;
    let url = format!("https://api.github.com/repos/{owner}/{repo}/dependency-graph/sbom");
    let export: Export = read_json(public_client()?.get(url), crate::MAX_SBOM_BYTES).await
        .context("could not fetch the public GitHub dependency graph SBOM; check repository visibility and dependency graph availability")?;
    Ok(export.sbom.get().as_bytes().to_vec())
}

async fn bitbucket_catalog(workspace: &str, page: u32) -> Result<(Vec<String>, Option<u32>)> {
    #[derive(Deserialize)]
    struct Repo {
        full_name: String,
    }
    #[derive(Deserialize)]
    struct Repos {
        next: Option<String>,
        values: Vec<Repo>,
    }
    ensure!(segment(workspace), "expected bitbucket:WORKSPACE");
    let endpoint = format!("https://api.bitbucket.org/2.0/repositories/{workspace}");
    let url = format!("{endpoint}?pagelen={PAGE_SIZE}&fields=next,values.full_name&page={page}");
    let repos: Repos = read_json(public_client()?.get(url), 4 * 1024 * 1024).await?;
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

async fn azure_catalog(scope: &str, page: u32) -> Result<Vec<String>> {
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
    let repos: Repositories = read_json(public_client()?.get(url), 4 * 1024 * 1024).await?;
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

pub(crate) async fn catalog(source: &str, page: u32) -> Result<Value> {
    if let Some(org) = source.strip_prefix("github:") {
        ensure!(segment(org), "expected github:ORGANIZATION");
        let url = format!(
            "https://api.github.com/orgs/{org}/repos?type=public&sort=full_name&per_page={PAGE_SIZE}&page={page}"
        );
        #[derive(Deserialize)]
        struct Repo {
            full_name: String,
        }
        let repos: Vec<Repo> = read_json(public_client()?.get(url), 4 * 1024 * 1024).await?;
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
        return Ok(
            json!({"source": source, "page":page, "next_page":next_page, "sources":sources}),
        );
    }
    if let Some(workspace) = source.strip_prefix("bitbucket:") {
        let (sources, next_page) = bitbucket_catalog(workspace, page).await?;
        return Ok(json!({"source":source, "page":page, "next_page":next_page, "sources":sources}));
    }
    if let Some(scope) = source.strip_prefix("azure:") {
        let sources = azure_catalog(scope, page).await?;
        return Ok(json!({"source":source, "page":page, "next_page":null, "sources":sources}));
    }
    if let Some(group) = source.strip_prefix("gitlab:") {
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
        url.query_pairs_mut()
            .append_pair("visibility", "public")
            .append_pair("with_shared", "false")
            .append_pair("order_by", "id")
            .append_pair("sort", "asc")
            .append_pair("per_page", &PAGE_SIZE.to_string())
            .append_pair("page", &page.to_string());
        #[derive(Deserialize)]
        struct Project {
            path_with_namespace: String,
        }
        let projects: Vec<Project> = read_json(public_client()?.get(url), 4 * 1024 * 1024).await?;
        ensure!(projects.len() <= PAGE_SIZE, "unexpected project page size");
        let next_page = (projects.len() == PAGE_SIZE).then_some(page + 1);
        let mut sources = Vec::new();
        for project in projects {
            let (namespace, project) = project
                .path_with_namespace
                .rsplit_once('/')
                .context("invalid project path")?;
            ensure!(
                namespace.eq_ignore_ascii_case(group) && segment(project),
                "project outside requested GitLab group"
            );
            sources.push(format!("gitlab:{namespace}/{project}"));
        }
        return Ok(
            json!({"source": source, "page":page, "next_page":next_page, "sources":sources}),
        );
    }
    if let Some(image) = source.strip_prefix("container:") {
        let reference: Reference = image.parse().context("invalid OCI repository")?;
        ensure!(
            reference.registry() == "docker.io",
            "tag enumeration supports Docker Hub repositories"
        );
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
        let tags: Tags = read_json(public_client()?.get(url), 4 * 1024 * 1024).await?;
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
        return Ok(
            json!({"source":source, "page":page, "next_page":tags.next.map(|_| page+1), "sources":images}),
        );
    }
    bail!(
        "use github:ORGANIZATION, gitlab:GROUP, bitbucket:WORKSPACE, azure:ORGANIZATION[/PROJECT], or container:docker.io/NAMESPACE/REPOSITORY"
    )
}
