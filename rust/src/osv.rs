//! Read-only advisory matching through OSV's versioned PURL batch API.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};

const QUERY_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const BATCH_SIZE: usize = 100;
const MAX_PACKAGES: usize = 50_000;
const MAX_PURL_BYTES: usize = 2_048;
const MAX_PAGE_TOKEN_BYTES: usize = 4_096;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PAGES: usize = 16;
const MAX_FINDINGS: usize = 20_000;
const MAX_ESTIMATED_FINDING_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCAN_DURATION: Duration = Duration::from_secs(300);

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub provider: &'static str,
    pub observed_at_unix_seconds: u64,
    pub queried_packages: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub purl: String,
    pub id: String,
    pub modified: String,
}

#[derive(Serialize)]
struct Query<'a> {
    package: PackageQuery<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<String>,
    #[serde(skip)]
    seen_tokens: BTreeSet<String>,
}

#[derive(Serialize)]
struct PackageQuery<'a> {
    purl: &'a str,
}

#[derive(Serialize)]
struct BatchRequest<'a> {
    queries: &'a [Query<'a>],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchResponse {
    results: Vec<QueryResult>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryResult {
    #[serde(default)]
    vulns: Vec<AdvisoryReference>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct AdvisoryReference {
    id: String,
    modified: String,
}

/// OSV can respond with an empty result for an unmapped PURL. Use only
/// application package selectors with known upstream type mappings and
/// ordinary package identity. Distribution and qualified selectors need
/// provider-specific applicability checks.
pub fn supports_purl(purl: &str) -> bool {
    if purl.len() > MAX_PURL_BYTES {
        return false;
    }
    let Ok(parsed) = purl.parse::<PackageUrl>() else {
        return false;
    };
    parsed.version().is_some_and(|version| !version.is_empty())
        && parsed.qualifiers().is_empty()
        && parsed.subpath().is_none()
        && match parsed.ty() {
            "npm" => true,
            "composer" | "golang" | "maven" => parsed.namespace().is_some(),
            "cargo" | "gem" | "nuget" | "pypi" => parsed.namespace().is_none(),
            _ => false,
        }
}

/// Call this only after the caller has authorized disclosure of these
/// package identifiers and versions to OSV.
pub async fn scan(purls: &[String]) -> Result<ScanReport> {
    ensure!(
        purls.len() <= MAX_PACKAGES,
        "OSV scan exceeds {MAX_PACKAGES} package selectors"
    );
    for (index, purl) in purls.iter().enumerate() {
        ensure!(
            supports_purl(purl),
            "package selector {} cannot be queried by OSV",
            index + 1
        );
    }
    let unique: Vec<&str> = purls
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let observed_at_unix_seconds = UNIX_EPOCH
        .elapsed()
        .context("system clock predates the Unix epoch")?
        .as_secs();
    let mut findings = Matches::default();
    if !unique.is_empty() {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .context("could not initialize the OSV HTTPS client")?;

        tokio::time::timeout(MAX_SCAN_DURATION, async {
            for chunk in unique.chunks(BATCH_SIZE) {
                query_batch(&client, chunk, &mut findings).await?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("OSV scan exceeded the five-minute deadline")??;
    }
    Ok(ScanReport {
        provider: "OSV",
        observed_at_unix_seconds,
        queried_packages: unique.len(),
        findings: findings
            .entries
            .into_iter()
            .map(|((purl, id), modified)| Finding {
                purl: purl.to_owned(),
                id,
                modified,
            })
            .collect(),
    })
}

#[derive(Default)]
struct Matches<'a> {
    entries: BTreeMap<(&'a str, String), String>,
    estimated_bytes: usize,
}

impl<'a> Matches<'a> {
    fn insert(&mut self, purl: &'a str, advisory: AdvisoryReference) -> Result<()> {
        let AdvisoryReference { id, modified } = advisory;
        ensure!(
            !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
                && !modified.is_empty()
                && modified.len() <= 128
                && !modified.chars().any(char::is_control),
            "OSV returned an invalid advisory reference"
        );
        let key = (purl, id);
        if let Some(previous) = self.entries.get(&key) {
            ensure!(
                previous == &modified,
                "OSV returned conflicting revisions of the same advisory"
            );
            return Ok(());
        }
        // JSON can expand an input byte to six bytes when escaping it.
        let estimated_bytes = 6 * (purl.len() + modified.len()) + key.1.len() + 96;
        ensure!(
            self.entries.len() < MAX_FINDINGS
                && estimated_bytes <= MAX_ESTIMATED_FINDING_BYTES - self.estimated_bytes,
            "OSV scan exceeds the advisory output limit"
        );
        self.estimated_bytes += estimated_bytes;
        self.entries.insert(key, modified);
        Ok(())
    }
}

async fn query_batch<'a>(
    client: &reqwest::Client,
    purls: &[&'a str],
    findings: &mut Matches<'a>,
) -> Result<()> {
    let mut queries: Vec<_> = purls
        .iter()
        .map(|&purl| Query {
            package: PackageQuery { purl },
            page_token: None,
            seen_tokens: BTreeSet::new(),
        })
        .collect();
    for _ in 0..MAX_PAGES {
        let response = fetch_page(client, &queries).await?;
        queries = advance_page(queries, response, findings)?;
        if queries.is_empty() {
            return Ok(());
        }
    }
    bail!("OSV query exceeded the {MAX_PAGES}-page safety limit")
}

async fn fetch_page(client: &reqwest::Client, queries: &[Query<'_>]) -> Result<BatchResponse> {
    let mut response = client
        .post(QUERY_BATCH_URL)
        .json(&BatchRequest { queries })
        .send()
        .await
        .context("OSV query request failed")?;

    ensure!(
        response.status().is_success(),
        "OSV query returned HTTP {}",
        response.status()
    );
    if let Some(length) = response.content_length() {
        ensure!(
            length <= MAX_RESPONSE_BYTES as u64,
            "OSV response exceeds the size limit"
        );
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.context("could not read OSV reply")? {
        ensure!(
            chunk.len() <= MAX_RESPONSE_BYTES.saturating_sub(body.len()),
            "OSV response exceeds the size limit"
        );
        body.extend_from_slice(&chunk);
    }

    // Do not print the provider's body. It may echo submitted package names.
    serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("OSV returned malformed batch data"))
}

fn advance_page<'a>(
    queries: Vec<Query<'a>>,
    response: BatchResponse,
    findings: &mut Matches<'a>,
) -> Result<Vec<Query<'a>>> {
    ensure!(
        queries.len() == response.results.len(),
        "OSV returned {} results for {} package queries",
        response.results.len(),
        queries.len()
    );
    let mut pending = Vec::new();
    for (mut query, result) in queries.into_iter().zip(response.results) {
        for advisory in result.vulns {
            findings.insert(query.package.purl, advisory)?;
        }
        if let Some(token) = result.next_page_token {
            ensure!(
                !token.is_empty() && token.len() <= MAX_PAGE_TOKEN_BYTES,
                "OSV returned an invalid page token"
            );
            ensure!(
                query.seen_tokens.insert(token.clone()),
                "OSV repeated a pagination token"
            );
            query.page_token = Some(token);
            pending.push(query);
        }
    }
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(purl: &str) -> Query<'_> {
        Query {
            package: PackageQuery { purl },
            page_token: None,
            seen_tokens: BTreeSet::new(),
        }
    }

    #[test]
    fn limits_coverage_to_known_versioned_application_selectors() {
        assert!(supports_purl("pkg:npm/%40test/name@1.0.0"));
        assert!(supports_purl("pkg:cargo/serde@1.0.228"));
        assert!(supports_purl("pkg:composer/vendor/library@1.2.3"));
        assert!(!supports_purl("pkg:generic/library@1.2.3"));
        assert!(!supports_purl("pkg:pypi/package"));
        assert!(!supports_purl("pkg:maven/library@1.2.3"));
        assert!(!supports_purl("pkg:npm/app@1.2.3?repository_url=test"));
        assert!(!supports_purl(
            "pkg:golang/github.com/org/library@v1.2.3#internal"
        ));
    }

    #[test]
    fn sends_the_version_only_in_the_purl_and_resumes_the_selected_query() -> Result<()> {
        let mut findings = Matches::default();
        let purls = ["pkg:npm/one@1.0.0", "pkg:npm/two@2.0.0"];
        let queries = purls.iter().map(|purl| query(purl)).collect();
        let reply = serde_json::from_str(
            r#"{"results":[{},{"vulns":[{"id":"TEST-1","modified":"2026-07-01T00:00:00Z"}],"next_page_token":"resume"}]}"#,
        )?;
        let pending = advance_page(queries, reply, &mut findings)?;
        let request = serde_json::to_value(BatchRequest { queries: &pending })?;
        assert_eq!(
            request,
            serde_json::json!({"queries": [
                {"package": {"purl": purls[1]}, "page_token": "resume"}
            ]})
        );

        let reply = serde_json::from_str(
            r#"{"results":[{"vulns":[{"id":"TEST-1","modified":"2026-07-01T00:00:00Z"},{"id":"TEST-2","modified":"2026-07-02T00:00:00Z"}]}]}"#,
        )?;
        assert!(advance_page(pending, reply, &mut findings)?.is_empty());
        assert_eq!(findings.entries.len(), 2);
        assert!(
            findings
                .entries
                .contains_key(&(purls[1], "TEST-1".to_string()))
        );
        assert!(
            findings
                .entries
                .contains_key(&(purls[1], "TEST-2".to_string()))
        );
        Ok(())
    }

    #[test]
    fn rejects_partial_corrupt_and_repeated_results() -> Result<()> {
        let purl = "pkg:npm/app@1.0.0";
        let mut findings = Matches::default();
        let incomplete_reply = serde_json::from_str(r#"{"results":[]}"#)?;
        assert!(advance_page(vec![query(purl)], incomplete_reply, &mut findings).is_err());
        let errored_reply = r#"{"results":[{"error":"unavailable"}]}"#;
        assert!(serde_json::from_str::<BatchResponse>(errored_reply).is_err());

        let first_reply = serde_json::from_str(r#"{"results":[{"next_page_token":"loop"}]}"#)?;
        let pending = advance_page(vec![query(purl)], first_reply, &mut findings)?;
        let looping_reply = serde_json::from_str(r#"{"results":[{"next_page_token":"loop"}]}"#)?;
        assert!(advance_page(pending, looping_reply, &mut findings).is_err());
        Ok(())
    }

    #[test]
    fn rejects_an_advisory_after_the_output_budget_is_consumed() {
        let mut findings = Matches {
            estimated_bytes: MAX_ESTIMATED_FINDING_BYTES,
            ..Matches::default()
        };
        let advisory = AdvisoryReference {
            id: "TEST-1".to_owned(),
            modified: "2026-07-01T00:00:00Z".to_owned(),
        };
        assert!(findings.insert("pkg:npm/app@1.0.0", advisory).is_err());
        assert!(findings.entries.is_empty());
    }

    #[tokio::test]
    #[ignore = "queries the live OSV service with public package identifiers"]
    async fn live_osv_distinguishes_affected_and_fixed_versions() -> Result<()> {
        let cases = [
            (
                "pkg:npm/lodash@4.17.20",
                "pkg:npm/lodash@4.17.21",
                "GHSA-35jh-r3h4-6jhm",
            ),
            (
                "pkg:pypi/flask@0.12.2",
                "pkg:pypi/flask@3.1.0",
                "PYSEC-2018-66",
            ),
            (
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
                "GHSA-jfh8-c2jp-5v3q",
            ),
            (
                "pkg:cargo/regex@1.5.4",
                "pkg:cargo/regex@1.5.6",
                "RUSTSEC-2022-0013",
            ),
            (
                "pkg:composer/symfony/http-foundation@6.4.28",
                "pkg:composer/symfony/http-foundation@6.4.29",
                "GHSA-3rg7-wf37-54rm",
            ),
            (
                "pkg:golang/golang.org/x/net@v0.16.0",
                "pkg:golang/golang.org/x/net@v0.17.0",
                "GO-2023-2102",
            ),
            (
                "pkg:nuget/Newtonsoft.Json@12.0.3",
                "pkg:nuget/Newtonsoft.Json@13.0.1",
                "GHSA-5crp-9r3c-p9vr",
            ),
            (
                "pkg:gem/rack@2.2.8",
                "pkg:gem/rack@2.2.8.1",
                "GHSA-22f2-v57c-j9cx",
            ),
        ];
        let purls = cases
            .iter()
            .flat_map(|(affected, fixed, _)| [affected.to_string(), fixed.to_string()])
            .collect::<Vec<_>>();
        let report = scan(&purls).await?;
        assert_eq!(report.queried_packages, purls.len());
        for (affected, fixed, id) in cases {
            assert!(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.purl == affected && finding.id == id),
                "OSV did not return {id} for {affected}"
            );
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|finding| finding.purl == fixed && finding.id == id),
                "OSV returned {id} for {fixed}"
            );
        }
        Ok(())
    }
}
