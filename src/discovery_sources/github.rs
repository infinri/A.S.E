use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{
    Client, RequestBuilder, StatusCode, Url,
    header::{ACCEPT, HeaderMap, LOCATION, RETRY_AFTER},
};
use serde::Deserialize;
use uuid::Uuid;

use crate::input::{RemoteStatus, https_client, read_response, read_success_body};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
struct Report {
    sbom_url: String,
}

fn api_request(client: &Client, url: &str) -> RequestBuilder {
    client
        .get(url)
        .header(ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2026-03-10")
}

fn poll_url(prefix: &str, url: &str) -> Result<String> {
    let id = url
        .split_at_checked(prefix.len())
        .filter(|(received, _)| received.eq_ignore_ascii_case(prefix))
        .map(|(_, id)| id)
        .and_then(|value| Uuid::try_parse(value).ok())
        .context("GitHub returned an invalid SBOM polling URL for this repository")?;
    Ok(format!("{prefix}{id}"))
}

fn download_url(headers: &HeaderMap) -> Result<Url> {
    let url = headers
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Url::parse(value).ok())
        .context("GitHub returned an invalid SBOM download URL")?;
    ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("dgpproduction.blob.core.windows.net")
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "GitHub returned an SBOM download URL outside its approved storage endpoint"
    );
    Ok(url)
}

pub(super) async fn inventory(client: &Client, owner: &str, repo: &str) -> Result<Vec<u8>> {
    let base = format!("https://api.github.com/repos/{owner}/{repo}/dependency-graph/sbom");
    let response = api_request(client, &format!("{base}/generate-report"))
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;
    if response.status() != StatusCode::CREATED {
        return Err(RemoteStatus(response.status()).into());
    }
    let report: Report = serde_json::from_slice(&read_success_body(response, 16 * 1024).await?)
        .context("invalid GitHub SBOM generation response")?;
    let poll = poll_url(&format!("{base}/fetch-report/"), &report.sbom_url)?;
    let download = tokio::time::timeout(POLL_TIMEOUT, async {
        loop {
            let response = api_request(client, &poll)
                .send()
                .await
                .map_err(reqwest::Error::without_url)?;
            match response.status() {
                StatusCode::ACCEPTED => {
                    let seconds = response
                        .headers()
                        .get(RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(1)
                        .clamp(1, 10);
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                }
                StatusCode::FOUND => return download_url(response.headers()),
                status => return Err(RemoteStatus(status).into()),
            }
        }
    })
    .await
    .context("timed out waiting for GitHub to generate the SBOM")??;

    let download_client = https_client(REQUEST_TIMEOUT).build()?;
    read_response(download_client.get(download), crate::MAX_SBOM_BYTES).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn github_sbom_polling_url_is_bound_to_the_requested_repository() {
        let prefix = "https://api.github.com/repos/example/app/dependency-graph/sbom/fetch-report/";
        let id = "4bab1a7e-da63-4828-9488-44e0e01a7c1b";
        let url = format!("{prefix}{id}");
        assert_eq!(poll_url(prefix, &url).unwrap(), url);
        assert_eq!(
            poll_url(&prefix.replace("/example/app/", "/EXAMPLE/App/"), &url).unwrap(),
            url.replace("/example/app/", "/EXAMPLE/App/")
        );
        for invalid in [
            url.replace("api.github.com", "example.com"),
            url.replace("/example/app/", "/example/other/"),
            format!("{url}?unexpected=true"),
        ] {
            assert!(poll_url(prefix, &invalid).is_err());
        }
    }

    #[test]
    fn github_sbom_download_requires_the_github_storage_endpoint() {
        let mut headers = HeaderMap::new();
        headers.insert(
            LOCATION,
            HeaderValue::from_static("https://dgpproduction.blob.core.windows.net/report?sig=abc"),
        );
        assert_eq!(download_url(&headers).unwrap().query(), Some("sig=abc"));
        for invalid in [
            "https://api.github.com/report",
            "http://dgpproduction.blob.core.windows.net/report",
            "https://dgpproduction.blob.core.windows.net:444/report",
            "https://user@dgpproduction.blob.core.windows.net/report",
        ] {
            headers.insert(LOCATION, HeaderValue::from_static(invalid));
            assert!(download_url(&headers).is_err());
        }
    }
}
