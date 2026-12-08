use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};

pub fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let metadata = path
        .metadata()
        .with_context(|| format!("could not inspect {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "expected a regular file: {}",
        path.display()
    );
    ensure!(
        metadata.len() <= limit as u64,
        "input exceeds {limit} bytes"
    );

    let file = File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let mut input = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut input)
        .with_context(|| format!("could not read {}", path.display()))?;
    ensure!(input.len() <= limit, "input exceeds {limit} bytes");
    Ok(input)
}

pub(crate) async fn read_json<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
    limit: usize,
) -> Result<T> {
    serde_json::from_slice(&read_response(request, limit).await?)
        .context("invalid remote response JSON")
}

pub(crate) async fn read_response(
    request: reqwest::RequestBuilder,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut response = request
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("remote request failed")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "remote source returned HTTP {}",
        response.status().as_u16()
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= limit as u64),
        "remote response exceeds its size limit"
    );

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)
        .context("could not read remote response")?
    {
        ensure!(
            chunk.len() <= limit - body.len(),
            "remote response exceeds its size limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
