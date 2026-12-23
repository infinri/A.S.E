use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::ops::RangeInclusive;
use std::path::Path;

use anyhow::{Context, Result, ensure};

pub(crate) const MAX_RETRY_AFTER_SECONDS: u32 = 3_600;

/// Only absence permits a fallback. A dangling link still occupies its path.
pub(crate) fn entry_exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("could not inspect {}", path.display())),
    }
}

fn open_limited(path: &Path, limit: usize) -> Result<(File, usize)> {
    ensure!(
        path.metadata()
            .with_context(|| format!("could not inspect {}", path.display()))?
            .is_file(),
        "expected a regular file: {}",
        path.display()
    );
    let file = File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "expected a regular file: {}",
        path.display()
    );
    ensure!(
        metadata.len() <= limit as u64,
        "input exceeds {limit} bytes"
    );
    Ok((file, metadata.len() as usize))
}

pub fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let (file, length) = open_limited(path, limit)?;
    let mut input = Vec::with_capacity(length);
    file.take(limit as u64 + 1)
        .read_to_end(&mut input)
        .with_context(|| format!("could not read {}", path.display()))?;
    ensure!(input.len() <= limit, "input exceeds {limit} bytes");
    Ok(input)
}

pub(crate) fn is_api_token(token: &str) -> bool {
    is_visible_ascii(token, 32..=1024)
}

pub(crate) fn is_visible_ascii(value: &str, length: RangeInclusive<usize>) -> bool {
    length.contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(crate) fn is_git_revision(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn is_sha256_hex(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn hash_reader(reader: impl Read) -> Result<(u64, String)> {
    hash_stream(reader, u64::MAX, std::io::sink())
}

pub(crate) fn hash_limited(path: &Path, limit: usize) -> Result<(usize, String)> {
    copy_and_hash(path, limit, std::io::sink())
}

/// Hash exactly the bytes sent to the private staging file, even if the source changes.
pub(crate) fn copy_and_hash(
    path: &Path,
    limit: usize,
    destination: impl Write,
) -> Result<(usize, String)> {
    let (file, _) = open_limited(path, limit)?;
    let (size, digest) = hash_stream(file, limit as u64, destination)?;
    Ok((size as usize, digest))
}

fn hash_stream(
    mut reader: impl Read,
    limit: u64,
    mut destination: impl Write,
) -> Result<(u64, String)> {
    let mut hash = Sha256::new();
    let mut chunk = [0; 16 * 1024];
    let mut total = 0;
    loop {
        let count = match reader.read(&mut chunk) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            break;
        }
        ensure!(count as u64 <= limit - total, "input exceeds {limit} bytes");
        total += count as u64;
        hash.update(&chunk[..count]);
        destination.write_all(&chunk[..count])?;
    }
    Ok((total, hex::encode(hash.finalize())))
}

pub(crate) fn https_client(timeout: std::time::Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(timeout)
}

pub(crate) async fn read_json<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
    limit: usize,
) -> Result<T> {
    serde_json::from_slice(&read_response(request, limit).await?)
        .context("invalid remote response JSON")
}

#[derive(Debug)]
pub(crate) struct RemoteStatus(pub reqwest::StatusCode);

impl std::fmt::Display for RemoteStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "remote source returned HTTP {}", self.0.as_u16())
    }
}
impl std::error::Error for RemoteStatus {}

pub(crate) async fn read_response(
    request: reqwest::RequestBuilder,
    limit: usize,
) -> Result<Vec<u8>> {
    let response = request
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("remote request failed")?;
    read_response_body(response, limit).await
}

pub(crate) async fn read_response_body(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>> {
    if response.status() != reqwest::StatusCode::OK {
        return Err(RemoteStatus(response.status()).into());
    }
    read_success_body(response, limit).await
}

pub(crate) fn retry_after(header: Option<&reqwest::header::HeaderValue>) -> Option<u32> {
    let value = header?.to_str().ok()?;
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(seconds.min(u64::from(MAX_RETRY_AFTER_SECONDS)) as u32);
    }
    let due = chrono::DateTime::parse_from_rfc2822(value)
        .ok()?
        .timestamp();
    Some(
        due.saturating_sub(crate::runtime::unix_seconds().ok()?)
            .clamp(0, i64::from(MAX_RETRY_AFTER_SECONDS)) as u32,
    )
}

#[derive(Debug)]
pub(crate) struct RateLimited {
    pub retry_after_seconds: u32,
}

impl std::fmt::Display for RateLimited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "remote returned HTTP {}",
            reqwest::StatusCode::TOO_MANY_REQUESTS
        )
    }
}

impl std::error::Error for RateLimited {}

pub(crate) async fn read_success_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>> {
    if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
        && let Some(retry_after_seconds) =
            retry_after(response.headers().get(reqwest::header::RETRY_AFTER))
    {
        return Err(RateLimited {
            retry_after_seconds,
        }
        .into());
    }
    ensure!(
        response.status().is_success(),
        "remote returned HTTP {}",
        response.status()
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

#[test]
fn in_memory_and_streamed_sha256_match_the_million_a_vector() -> Result<()> {
    let bytes = vec![b'a'; 1_000_000];
    let expected = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    assert_eq!(sha256_hex(&bytes), expected);
    let (size, digest) = hash_reader(bytes.as_slice())?;
    assert_eq!(size, bytes.len() as u64);
    assert_eq!(digest, expected);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn parses_delta_seconds_and_http_date_retry_after() {
        assert_eq!(retry_after(Some(&HeaderValue::from_static("90"))), Some(90));
        assert_eq!(
            retry_after(Some(&HeaderValue::from_static("tomorrow"))),
            None
        );
        let date = HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(retry_after(Some(&date)), Some(0));
        let date = chrono::Utc::now() + chrono::Duration::seconds(90);
        let value =
            HeaderValue::from_str(&date.format("%a, %d %b %Y %H:%M:%S GMT").to_string()).unwrap();
        assert!(matches!(retry_after(Some(&value)), Some(89..=90)));
    }
}
