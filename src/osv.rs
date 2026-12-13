//! Read-only advisory matching and metadata from OSV.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use cvss::Cvss;
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};

use crate::providers::{Advisory, AdvisorySeverity, Finding, ScanReport};
use tokio::task::JoinSet;

const QUERY_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const ADVISORY_URL: &str = "https://api.osv.dev/v1/vulns";
const BATCH_SIZE: usize = 100;
const MAX_PACKAGES: usize = 50_000;
const MAX_PURL_BYTES: usize = 2_048;
const MAX_PAGE_TOKEN_BYTES: usize = 4_096;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PAGES: usize = 16;
const MAX_FINDINGS: usize = 20_000;
const MAX_ESTIMATED_FINDING_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCAN_DURATION: Duration = Duration::from_secs(300);
const MAX_ADVISORY_LOOKUPS: usize = 128;
const MAX_CONCURRENT_LOOKUPS: usize = 8;
const MAX_ENRICHMENT_DURATION: Duration = Duration::from_secs(120);

#[derive(Deserialize)]
struct AdvisoryDocument {
    id: String,
    modified: String,
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<SeverityDocument>,
}

#[derive(Deserialize)]
struct SeverityDocument {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "score")]
    vector: String,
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
        let client = client()?;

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

/// Retrieve metadata for OSV-issued advisory IDs in a prior match result.
/// The requests send advisory IDs only. Match and metadata revisions are
/// recorded independently because OSV serves them through separate endpoints.
pub async fn enrich(findings: &[Finding]) -> Result<Vec<Advisory>> {
    let ids = findings
        .iter()
        .map(|finding| finding.id.as_str())
        .collect::<BTreeSet<_>>();
    ensure!(
        ids.len() <= MAX_ADVISORY_LOOKUPS,
        "OSV enrichment exceeds {MAX_ADVISORY_LOOKUPS} distinct advisory IDs"
    );
    ensure!(
        ids.iter().all(|id| valid_advisory_id(id)),
        "OSV enrichment received an invalid advisory ID"
    );
    if ids.is_empty() {
        return Ok(Vec::new());
    }

    let client = client()?;
    let mut ids = ids.into_iter();
    let mut requests = JoinSet::new();
    for id in ids.by_ref().take(MAX_CONCURRENT_LOOKUPS) {
        requests.spawn(fetch_advisory(client.clone(), id.to_owned()));
    }
    tokio::time::timeout(MAX_ENRICHMENT_DURATION, async move {
        let mut advisories = Vec::new();
        while let Some(result) = requests.join_next().await {
            advisories.push(result.context("OSV advisory lookup task failed")??);
            if let Some(id) = ids.next() {
                requests.spawn(fetch_advisory(client.clone(), id.to_owned()));
            }
        }
        advisories.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        Ok(advisories)
    })
    .await
    .context("OSV advisory enrichment exceeded the two-minute deadline")?
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .context("could not initialize the OSV HTTPS client")
}

fn valid_advisory_id(id: &str) -> bool {
    id.len() <= 128
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_timestamp(text: &str) -> bool {
    text.len() <= 128 && text.ends_with('Z') && chrono::DateTime::parse_from_rfc3339(text).is_ok()
}

fn bounded_text(text: &str, max_bytes: usize) -> bool {
    !text.is_empty() && text.len() <= max_bytes && text.bytes().all(|byte| byte.is_ascii_graphic())
}

async fn fetch_advisory(client: reqwest::Client, id: String) -> Result<Advisory> {
    let body = fetch_advisory_document(&client, &id).await?;
    let mut advisory = parse_advisory(&id, &body)
        .with_context(|| format!("OSV advisory {id} metadata is invalid"))?;
    if let Ok(evidence) = parse_fixed_advisory(&id, &body) {
        advisory.published_fixes = evidence
            .fixed
            .iter()
            .filter_map(|(package, versions)| {
                let purl = package.parse::<PackageUrl>().ok()?;
                let version = versions.first()?;
                (versions.len() == 1 && evidence.confirms_fix(&purl, version))
                    .then(|| (package.clone(), version.clone()))
            })
            .take(128)
            .collect();
    }
    Ok(advisory)
}

async fn fetch_advisory_document(client: &reqwest::Client, id: &str) -> Result<Vec<u8>> {
    let response = client
        .get(format!("{ADVISORY_URL}/{id}"))
        .send()
        .await
        .with_context(|| format!("OSV advisory {id} request failed"))?;
    read_response(response)
        .await
        .with_context(|| format!("OSV advisory {id} response failed"))
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum PackageVersion {
    Semver(semver::Version),
    Python(pep440_rs::Version),
    Literal(String),
}

impl PackageVersion {
    fn identity(ecosystem: &str, version: &str) -> Self {
        Self::parse(ecosystem, version).unwrap_or_else(|| Self::Literal(version.to_owned()))
    }

    fn parse(ecosystem: &str, version: &str) -> Option<Self> {
        match ecosystem {
            "cargo" | "npm" | "golang" => {
                let version = if ecosystem == "golang" {
                    version.strip_prefix('v').unwrap_or(version)
                } else {
                    version
                };
                let mut parsed = semver::Version::parse(version).ok()?;
                parsed.build = semver::BuildMetadata::EMPTY;
                Some(Self::Semver(parsed))
            }
            "pypi" => {
                let parsed = version.parse::<pep440_rs::Version>().ok()?;
                (!parsed.is_local()).then_some(Self::Python(parsed))
            }
            _ => None,
        }
    }
}

#[derive(Default)]
struct AffectedVersions {
    intervals: Vec<(Option<PackageVersion>, PackageVersion)>,
}

impl AffectedVersions {
    fn includes(&self, version: &PackageVersion) -> bool {
        self.intervals.iter().any(|(lower, upper)| {
            lower.as_ref().is_none_or(|start| version >= start) && version < upper
        })
    }
}

#[derive(Deserialize)]
struct AffectedRange {
    #[serde(rename = "type")]
    kind: String,
    events: Vec<BTreeMap<String, String>>,
}

impl AffectedRange {
    fn interval(&self, package_type: &str) -> Option<(Option<PackageVersion>, PackageVersion)> {
        let [start, end] = self.events.as_slice() else {
            return None;
        };
        if !matches!(
            (package_type, self.kind.as_str()),
            ("cargo" | "npm" | "golang", "SEMVER") | ("pypi", "ECOSYSTEM")
        ) || start.len() != 1
            || end.len() != 1
        {
            return None;
        }
        let start = start.get("introduced")?;
        let start = match start.as_str() {
            "0" => None,
            version => Some(PackageVersion::parse(package_type, version)?),
        };
        let end = PackageVersion::parse(package_type, end.get("fixed")?)?;
        start
            .as_ref()
            .is_none_or(|v| v < &end)
            .then_some((start, end))
    }
}

pub struct FixedAdvisory {
    pub modified: String,
    pub aliases: Vec<String>,
    affected_versions: BTreeMap<String, Option<AffectedVersions>>,
    listed: BTreeMap<String, BTreeSet<PackageVersion>>,
    pub fixed: BTreeMap<String, BTreeSet<String>>,
}

impl FixedAdvisory {
    pub(crate) fn confirms_fix(&self, purl: &PackageUrl<'_>, deployed: &str) -> bool {
        let mut base = purl.clone();
        base.without_version();
        let key = base.to_string();
        let listed = self.listed.get(&key);
        if listed.is_some_and(|versions| {
            versions.contains(&PackageVersion::identity(purl.ty(), deployed))
        }) {
            return false;
        }
        let exact = self
            .fixed
            .get(&key)
            .is_some_and(|published| published.contains(deployed));
        let Some(Some(evidence)) = self.affected_versions.get(&key) else {
            return exact;
        };
        let Some(deployed) = PackageVersion::parse(purl.ty(), deployed) else {
            return exact;
        };
        if evidence.includes(&deployed) {
            return false;
        }
        exact
            || (purl
                .version()
                .and_then(|v| PackageVersion::parse(purl.ty(), v))
                .is_some_and(|v| {
                    evidence.includes(&v) || listed.is_some_and(|versions| versions.contains(&v))
                })
                && evidence
                    .intervals
                    .iter()
                    .all(|(_, upper)| &deployed >= upper))
    }
}

pub async fn fixed_advisory(id: &str) -> Result<FixedAdvisory> {
    ensure!(valid_advisory_id(id), "invalid OSV advisory ID");
    let raw = fetch_advisory_document(&client()?, id).await?;
    parse_fixed_advisory(id, &raw)
}

pub(crate) fn parse_fixed_advisory(id: &str, raw: &[u8]) -> Result<FixedAdvisory> {
    #[derive(Deserialize)]
    struct Document {
        #[serde(default)]
        affected: Vec<Affected>,
    }
    #[derive(Deserialize)]
    struct Affected {
        package: Option<Package>,
        #[serde(default)]
        versions: Vec<String>,
        #[serde(default)]
        ranges: Vec<AffectedRange>,
    }
    #[derive(Deserialize)]
    struct Package {
        ecosystem: Option<String>,
        purl: Option<String>,
    }
    let metadata = parse_advisory(id, raw)?;
    ensure!(
        metadata.withdrawn.is_none(),
        "withdrawn advisories cannot verify remediation"
    );
    let document: Document = serde_json::from_slice(raw).context("invalid OSV affected data")?;
    let mut fixed = BTreeMap::<_, BTreeSet<_>>::new();
    let mut affected_versions = BTreeMap::<String, Option<AffectedVersions>>::new();
    let mut listed = BTreeMap::<String, BTreeSet<PackageVersion>>::new();
    let mut unidentified_package = false;
    let mut incomplete_fix_ranges = BTreeSet::new();
    for affected in document.affected {
        let ecosystem = affected
            .package
            .as_ref()
            .and_then(|p| p.ecosystem.as_deref());
        let Some(base) = affected
            .package
            .as_ref()
            .and_then(|package| package.purl.as_ref())
            .filter(|purl| bounded_text(purl, MAX_PURL_BYTES))
            .and_then(|purl| purl.parse::<PackageUrl>().ok())
            .filter(|base| {
                base.version().is_none() && base.qualifiers().is_empty() && base.subpath().is_none()
            })
        else {
            unidentified_package = true;
            continue;
        };
        let versions = listed.entry(base.to_string()).or_default();
        let mut comparable = true;
        for version in &affected.versions {
            let identity = PackageVersion::identity(base.ty(), version);
            comparable &= !matches!(identity, PackageVersion::Literal(_));
            versions.insert(identity);
        }
        let evidence = affected_versions
            .entry(base.to_string())
            .or_insert_with(|| Some(AffectedVersions::default()));
        if let Some(known) = evidence {
            if matches!(
                (base.ty(), ecosystem),
                ("cargo", Some("crates.io"))
                    | ("npm", Some("npm"))
                    | ("pypi", Some("PyPI"))
                    | ("golang", Some("Go"))
            ) && !affected.ranges.is_empty()
                && let Some(intervals) = affected
                    .ranges
                    .iter()
                    .map(|range| range.interval(base.ty()))
                    .collect::<Option<Vec<_>>>()
                && comparable
            {
                known.intervals.extend(intervals);
            } else {
                *evidence = None;
            }
        }
        let versions = fixed.entry(base.to_string()).or_default();
        for range in affected.ranges {
            if !matches!(range.kind.as_str(), "SEMVER" | "ECOSYSTEM") {
                continue;
            }
            if !range
                .events
                .last()
                .is_some_and(|event| event.len() == 1 && event.contains_key("fixed"))
            {
                incomplete_fix_ranges.insert(base.to_string());
            }
            for event in range.events {
                if event.len() == 1
                    && let Some(version) = event.get("fixed")
                    && bounded_text(version, MAX_PURL_BYTES)
                {
                    versions.insert(version.clone());
                }
            }
        }
    }
    if unidentified_package {
        affected_versions.clear();
        fixed.clear();
    } else {
        fixed.retain(|package, _| !incomplete_fix_ranges.contains(package));
    }
    Ok(FixedAdvisory {
        affected_versions,
        modified: metadata.modified,
        aliases: metadata.aliases,
        listed,
        fixed,
    })
}

fn parse_advisory(requested_id: &str, body: &[u8]) -> Result<Advisory> {
    let document: AdvisoryDocument = serde_json::from_slice(body)
        .map_err(|_| anyhow::anyhow!("OSV returned malformed advisory data"))?;
    ensure!(
        document.id == requested_id,
        "OSV advisory response ID did not match the request"
    );
    ensure!(
        valid_timestamp(&document.modified)
            && document.withdrawn.as_deref().is_none_or(valid_timestamp),
        "OSV returned an invalid advisory timestamp"
    );
    ensure!(
        document.aliases.len() <= 128 && document.aliases.iter().all(|id| valid_advisory_id(id)),
        "OSV returned invalid advisory aliases"
    );
    ensure!(
        document.severity.len() <= 16
            && document
                .severity
                .iter()
                .all(|entry| bounded_text(&entry.kind, 32) && bounded_text(&entry.vector, 512)),
        "OSV returned invalid advisory severity data"
    );
    let mut aliases = document.aliases;
    aliases.retain(|alias| alias != requested_id);
    aliases.sort_unstable();
    aliases.dedup();
    let severity = document
        .severity
        .into_iter()
        .map(|entry| AdvisorySeverity {
            score: cvss_score(&entry.kind, &entry.vector),
            kind: entry.kind,
            vector: entry.vector,
        })
        .collect();
    Ok(Advisory {
        id: document.id,
        aliases,
        modified: document.modified,
        withdrawn: document.withdrawn,
        severity,
        published_fixes: BTreeMap::new(),
    })
}

fn cvss_score(kind: &str, vector: &str) -> Option<f64> {
    let cvss = vector.parse::<Cvss>().ok()?;
    match (kind, &cvss) {
        ("CVSS_V2", Cvss::CvssV20(_))
        | ("CVSS_V3", Cvss::CvssV30(_) | Cvss::CvssV31(_))
        | ("CVSS_V4", Cvss::CvssV40(_)) => {
            Some(cvss.score()).filter(|score| (0.0..=10.0).contains(score))
        }
        _ => None,
    }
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
            valid_advisory_id(&id) && valid_timestamp(&modified),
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
    let response = client
        .post(QUERY_BATCH_URL)
        .json(&BatchRequest { queries })
        .send()
        .await
        .context("OSV query request failed")?;
    let body = read_response(response)
        .await
        .context("OSV query response failed")?;

    // Do not print the provider's body. It may echo submitted package names.
    serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("OSV returned malformed batch data"))
}

async fn read_response(mut response: reqwest::Response) -> Result<Vec<u8>> {
    ensure!(
        response.status().is_success(),
        "OSV returned HTTP {}",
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

    Ok(body)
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
    fn verifies_later_semver_fixes_only_with_complete_authoritative_ranges() -> Result<()> {
        use serde_json::json;
        let id = "RUSTSEC-2022-0013";
        let affected = "pkg:cargo/regex@1.5.4".parse::<PackageUrl>()?;
        let mut record = json!({
            "package": {"purl":"pkg:cargo/regex", "ecosystem":"crates.io"},
            "ranges": [{"type":"SEMVER", "events":[{"introduced":"0.0.0-0"}, {"fixed":"1.5.5"}]}]
        });
        let advisory = |records: serde_json::Value| {
            parse_fixed_advisory(
                id,
                &serde_json::to_vec(&json!({
                    "id":id,"modified":"2026-12-08T00:00:00Z","affected":records
                }))?,
            )
        };
        let original = record.clone();
        let parsed = advisory(json!([record]))?;
        assert!(parsed.confirms_fix(&affected, "1.5.6"));
        assert!(!parsed.confirms_fix(&affected, "1.5.5-rc.1"));
        assert!(!parsed.confirms_fix(&affected, "v1.5.6"));
        assert!(!parsed.confirms_fix(&"pkg:cargo/regex@1.5.5+build".parse()?, "1.5.6"));
        record["ranges"][0]["events"] = json!([{"introduced":"1.5.6"},{"fixed":"2.0.0"}]);
        let parsed = advisory(json!([original, record]))?;
        assert!(!parsed.confirms_fix(&affected, "1.5.6"));
        assert!(parsed.confirms_fix(&affected, "2.0.1"));
        record["ranges"][0]["events"] = json!([{"introduced":"1.5.6"}]);
        assert!(!advisory(json!([record, original]))?.confirms_fix(&affected, "2.0.1"));
        record["ranges"][0]["events"] = json!([{"introduced":"1.5.4"}]);
        assert!(!advisory(json!([record, original]))?.confirms_fix(&affected, "1.5.5"));
        record = original.clone();
        record["versions"] = json!(["2.0.1"]);
        assert!(!advisory(json!([original, record]))?.confirms_fix(&affected, "2.0.1"));
        record = original.clone();
        record["ranges"][0]["type"] = json!("ECOSYSTEM");
        assert!(!advisory(json!([record]))?.confirms_fix(&affected, "2.0.1"));
        record["versions"] = json!(["1.5.5+listed"]);
        assert!(!advisory(json!([record]))?.confirms_fix(&affected, "1.5.5"));
        Ok(())
    }

    #[test]
    fn verifies_go_semver_boundary_and_requires_an_affected_deployment() -> Result<()> {
        let id = "GHSA-qppj-fm5r-hxr3";
        let advisory = parse_fixed_advisory(
            id,
            &serde_json::to_vec(&serde_json::json!({
                "id":id, "modified":"2026-09-10T03:50:04.757558216Z", "affected":[{
                    "package":{"ecosystem":"Go","purl":"pkg:golang/golang.org/x/net"},
                    "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.17.0"}]}]
                }]
            }))?,
        )?;
        let affected = "pkg:golang/golang.org/x/net@v0.7.0".parse()?;
        assert!(advisory.confirms_fix(&affected, "v0.18.0"));
        assert!(!advisory.confirms_fix(&affected, "v0.17.0-rc.1"));
        assert!(!advisory.confirms_fix(&"pkg:golang/golang.org/x/net@0.17.1".parse()?, "0.18.0"));
        Ok(())
    }

    #[test]
    fn verifies_python_bounds_with_pep440_ordering_and_listed_versions() -> Result<()> {
        use serde_json::json;
        let id = "PYSEC-2018-66";
        let affected = "pkg:pypi/flask@0.12.2".parse::<PackageUrl>()?;
        let advisory = parse_fixed_advisory(
            id,
            &serde_json::to_vec(&json!({
                "id":id, "modified":"2026-12-08T00:00:00Z", "affected":[{
                    "package":{"ecosystem":"PyPI","purl":"pkg:pypi/flask"},
                    "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.12.3"}]}],
                    "versions":["0.12.2", "0.12.3.post2"]}]
            }))?,
        )?;
        assert!(advisory.confirms_fix(&affected, "0.12.3.post1"));
        assert!(advisory.confirms_fix(&affected, "1!0.1"));
        assert!(!advisory.confirms_fix(&affected, "0.12.3rc1"));
        assert!(!advisory.confirms_fix(&affected, "0.12.3.post02"));
        assert!(!advisory.confirms_fix(&affected, "0.12.4+downstream"));
        Ok(())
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

    #[test]
    fn extracts_only_top_level_aliases_and_supported_severity() -> Result<()> {
        let vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N";
        let record = serde_json::to_vec(&serde_json::json!({
            "id": "TEST-1",
            "modified": "2026-07-02T00:00:00Z",
            "withdrawn": "2026-07-01T00:00:00Z",
            "aliases": ["GHSA-1234-abcd-5678", "CVE-2026-1000", "CVE-2026-1000", "TEST-1"],
            "severity": [
                {"type": "CVSS_V3", "score": vector},
                {"type": "CVSS_V4", "score": vector},
                {"type": "FUTURE", "score": "future-score"}
            ],
            "affected": [{"severity": [{"type": "CVSS_V3", "score": vector}]}],
            "related": ["TEST-2"],
            "details": "text that is outside the selected fields"
        }))?;
        let advisory = parse_advisory("TEST-1", &record)?;
        assert_eq!(advisory.modified, "2026-07-02T00:00:00Z");
        assert_eq!(advisory.withdrawn.as_deref(), Some("2026-07-01T00:00:00Z"));
        assert_eq!(advisory.aliases, ["CVE-2026-1000", "GHSA-1234-abcd-5678"]);
        assert_eq!(advisory.severity.len(), 3);
        assert_eq!(advisory.severity[0].vector, vector);
        assert_eq!(advisory.severity[0].score, Some(6.1));
        assert_eq!(advisory.severity[1].score, None);
        assert_eq!(advisory.severity[2].score, None);
        Ok(())
    }

    #[test]
    fn rejects_mismatched_identity_and_unsafe_aliases() -> Result<()> {
        let valid = br#"{"id":"TEST-1","modified":"2026-07-01T00:00:00Z"}"#;
        assert!(parse_advisory("TEST-2", valid).is_err());
        assert!(parse_advisory("TEST-1", valid)?.aliases.is_empty());
        assert!(!valid_advisory_id(".."));
        let invalid_aliases =
            br#"{"id":"TEST-1","modified":"2026-07-01T00:00:00Z","aliases":["a/b"]}"#;
        assert!(parse_advisory("TEST-1", invalid_aliases).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_enrichment_inputs_before_sending_a_request() {
        let finding = |id: String| Finding {
            purl: "pkg:npm/synthetic@1.0.0".into(),
            id,
            modified: "2026-07-01T00:00:00Z".into(),
        };
        let unsafe_id = [finding("../arbitrary".into())];
        assert!(enrich(&unsafe_id).await.is_err());
        let excessive_ids = (0..=MAX_ADVISORY_LOOKUPS)
            .map(|index| finding(format!("TEST-{index}")))
            .collect::<Vec<_>>();
        assert!(enrich(&excessive_ids).await.is_err());
    }

    #[tokio::test]
    #[ignore = "queries the live OSV service with a public advisory ID"]
    async fn live_osv_advisory_metadata_preserves_alias_and_severity() -> Result<()> {
        let id = "GHSA-35jh-r3h4-6jhm";
        let findings = ["pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.19"].map(|purl| Finding {
            purl: purl.to_owned(),
            id: id.to_owned(),
            modified: "2026-07-01T00:00:00Z".to_owned(),
        });
        let advisories = enrich(&findings).await?;
        assert_eq!(advisories.len(), 1);
        let advisory = &advisories[0];
        assert_eq!(advisory.id, id);
        assert_eq!(advisory.withdrawn, None);
        assert!(
            advisory
                .aliases
                .iter()
                .any(|alias| alias == "CVE-2021-23337")
        );
        assert!(advisory.severity.iter().any(|entry| {
            entry.kind == "CVSS_V3" && entry.vector.starts_with("CVSS:3.") && entry.score.is_some()
        }));
        Ok(())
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
