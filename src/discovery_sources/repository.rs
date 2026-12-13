use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Url};
use serde::Deserialize;

use crate::input::{read_json, read_response};

enum Repository<'a> {
    Gitlab(&'a str),
    Bitbucket(&'a str),
    Azure {
        org: &'a str,
        project: &'a str,
        repo: &'a str,
    },
}

fn identify(source: &str) -> Result<Repository<'_>> {
    if let Some(path) = source.strip_prefix("git+https://gitlab.com/") {
        let path = path.trim_end_matches('/');
        let path = path.strip_suffix(".git").unwrap_or(path);
        ensure!(
            path.contains('/') && path.split('/').all(super::segment),
            "invalid GitLab project path"
        );
        return Ok(Repository::Gitlab(path));
    }
    if let Some(path) = source.strip_prefix("git+https://bitbucket.org/") {
        let path = path.trim_end_matches('/');
        let path = path.strip_suffix(".git").unwrap_or(path);
        ensure!(
            path.split('/').count() == 2 && path.split('/').all(super::segment),
            "invalid Bitbucket repository path"
        );
        return Ok(Repository::Bitbucket(path));
    }
    if let Some(path) = source.strip_prefix("git+https://dev.azure.com/") {
        let parts: Vec<_> = path.trim_end_matches('/').split('/').collect();
        if let [org, project, "_git", repo] = parts.as_slice() {
            // Preserve previously encoded project and repository names as URL path segments.
            ensure!(
                super::segment(org)
                    && [project, repo].iter().all(|s| super::azure_name(s)
                        && !s.to_ascii_lowercase().contains("%2f")
                        && !s.to_ascii_lowercase().contains("%5c")),
                "invalid Azure repository path"
            );
            return Ok(Repository::Azure { org, project, repo });
        }
    }
    bail!(
        "remote repository acquisition supports GitHub, GitLab.com, Bitbucket Cloud and Azure DevOps; use a trusted checkout or import for this host"
    )
}

pub(super) fn validate(source: &str) -> Result<()> {
    identify(source).map(|_| ())
}

pub(super) async fn inventory(client: &Client, source: &str) -> Result<Vec<u8>> {
    let url = match identify(source)? {
        Repository::Gitlab(path) => {
            let mut url = Url::parse("https://gitlab.com/api/v4/projects/")?;
            url.path_segments_mut()
                .expect("HTTPS URL")
                .pop_if_empty()
                .extend([path, "repository", "files", "sbom.json", "raw"]);
            url.query_pairs_mut().append_pair("ref", "HEAD");
            url
        }
        Repository::Bitbucket(path) => {
            #[derive(Deserialize)]
            struct RepositoryInfo {
                mainbranch: Branch,
            }
            #[derive(Deserialize)]
            struct Branch {
                name: String,
            }
            let base = format!("https://api.bitbucket.org/2.0/repositories/{path}");
            let info: RepositoryInfo = read_json(
                client.get(format!("{base}?fields=mainbranch.name")),
                64 * 1024,
            )
            .await?;
            let branch = info.mainbranch.name;
            ensure!(
                branch.len() <= 255 && branch.split('/').all(super::segment),
                "unsupported Bitbucket default branch"
            );
            let mut url = Url::parse(&base)?;
            url.path_segments_mut()
                .expect("HTTPS URL")
                .extend(["src", &branch, "sbom.json"]);
            url
        }
        Repository::Azure { org, project, repo } => Url::parse(&format!(
            "https://dev.azure.com/{org}/{project}/_apis/git/repositories/{repo}/items?path=/sbom.json&download=true&api-version=7.1"
        ))?,
    };
    let request = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/octet-stream");
    read_response(request, crate::MAX_SBOM_BYTES).await.context("reading sbom.json from the default branch; check the published SBOM and repository read permission")
}
