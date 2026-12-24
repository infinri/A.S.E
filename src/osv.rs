//! Read-only advisory matching and metadata from OSV.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use cvss::Cvss;
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};

use crate::input::is_visible_ascii;
use crate::providers::{
    Advisory, AdvisoryProvider, AdvisorySeverity, Finding, ScanReport, advisory_summary,
};
use futures_util::{StreamExt, TryStreamExt, stream};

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
const MAX_REVIEWED_ADVISORY_LOOKUPS: usize = 512;
const MAX_REVIEWED_ADVISORY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_LOOKUPS: usize = 8;
const MAX_ENRICHMENT_DURATION: Duration = Duration::from_secs(120);

#[derive(Deserialize)]
struct AdvisoryDocument {
    id: String,
    summary: Option<serde_json::Value>,
    modified: String,
    published: Option<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<SeverityDocument>,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Deserialize)]
struct SeverityDocument {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "score")]
    vector: String,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<AffectedPackage>,
    #[serde(default)]
    severity: Vec<SeverityDocument>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    ranges: Vec<AffectedRange>,
}

#[derive(Deserialize)]
struct AffectedPackage {
    ecosystem: Option<String>,
    name: Option<String>,
    purl: Option<String>,
}

impl AffectedPackage {
    fn selector(&self) -> Option<PackageUrl<'static>> {
        let reported = if let Some(value) = self.purl.as_deref() {
            if !is_visible_ascii(value, 1..=MAX_PURL_BYTES) {
                return None;
            }
            let selector = value.parse::<PackageUrl>().ok()?;
            if selector.version().is_some()
                || !selector.qualifiers().is_empty()
                || selector.subpath().is_some()
            {
                return None;
            }
            Some(selector)
        } else {
            None
        };
        let ecosystem = self.ecosystem.as_deref()?;
        let (kind, separator) = match ecosystem {
            "crates.io" => ("cargo", None),
            "Go" => ("golang", Some('/')),
            "Maven" => ("maven", Some(':')),
            "npm" => ("npm", Some('/')),
            "NuGet" => ("nuget", None),
            "Packagist" => ("composer", Some('/')),
            "PyPI" => ("pypi", None),
            "RubyGems" => ("gem", None),
            _ => return reported.filter(|selector| !supported_osv_identity(selector)),
        };
        let named = if let Some(name) = self.name.as_deref() {
            if !is_visible_ascii(name, 1..=MAX_PURL_BYTES) {
                return None;
            }
            let (namespace, name) =
                match separator.and_then(|separator| name.rsplit_once(separator)) {
                    Some((namespace, name)) => (Some(namespace), name),
                    None => (None, name),
                };
            let mut selector = PackageUrl::new(kind, name.to_owned()).ok()?;
            if let Some(namespace) = namespace {
                selector.with_namespace(namespace.to_owned()).ok()?;
            }
            Some(selector)
        } else {
            None
        };
        let selector = if let Some(selector) = reported {
            if named.as_ref().is_some_and(|named| {
                named.ty() != selector.ty()
                    || !crate::inventory::matches_registry_name(
                        &selector,
                        &crate::inventory::qualified_name(named),
                    )
            }) {
                return None;
            }
            selector
        } else {
            named?
        };
        (selector.ty() == kind && supported_osv_identity(&selector)).then_some(selector)
    }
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

pub struct Osv;

pub(crate) fn package_selector_key(purl: &PackageUrl<'_>) -> String {
    let mut base = purl.clone();
    base.without_version();
    crate::inventory::canonical_registry_purl(base).to_string()
}

pub(crate) fn saved_published_fix<'a>(
    advisory: &'a serde_json::Value,
    purl: &PackageUrl<'_>,
) -> Option<&'a str> {
    let fixes = &advisory["published_fixes"];
    let fixed = fixes[package_selector_key(purl)].as_str().or_else(|| {
        let mut recorded_key = purl.clone();
        fixes[recorded_key.without_version().to_string()].as_str()
    })?;
    let installed = purl.version()?;
    if installed == fixed
        || PackageVersion::parse(purl.ty(), installed)
            .zip(PackageVersion::parse(purl.ty(), fixed))
            .is_some_and(|(installed, fixed)| installed >= fixed)
    {
        return None;
    }
    Some(fixed)
}

pub(crate) fn supports_package(purl: &PackageUrl<'_>, encoded_len: usize) -> bool {
    encoded_len <= MAX_PURL_BYTES
        && purl.version().is_some_and(|version| !version.is_empty())
        && purl.qualifiers().is_empty()
        && purl.subpath().is_none()
        && supported_osv_identity(purl)
}

fn supported_osv_identity(purl: &PackageUrl<'_>) -> bool {
    match purl.ty() {
        "npm" => true,
        "composer" | "golang" | "maven" => purl.namespace().is_some(),
        "cargo" | "gem" | "nuget" | "pypi" => purl.namespace().is_none(),
        _ => false,
    }
}

impl AdvisoryProvider for Osv {
    fn name(&self) -> &'static str {
        "OSV"
    }

    /// OSV can respond with an empty result for an unmapped PURL. Use only
    /// application package selectors with known upstream type mappings and
    /// ordinary package identity. Distribution and qualified selectors need
    /// provider-specific applicability checks.
    fn supports(&self, purl: &str) -> bool {
        if purl.len() > MAX_PURL_BYTES {
            return false;
        }
        let Ok(parsed) = purl.parse::<PackageUrl>() else {
            return false;
        };
        supports_package(&parsed, purl.len())
    }

    /// Call this only after the caller has authorized disclosure of these
    /// package identifiers and versions to OSV.
    async fn scan(&self, purls: &BTreeSet<String>) -> Result<ScanReport> {
        ensure!(
            purls.len() <= MAX_PACKAGES,
            "OSV scan exceeds {MAX_PACKAGES} package selectors"
        );
        for (index, purl) in purls.iter().enumerate() {
            ensure!(
                self.supports(purl),
                "package selector {} cannot be queried by OSV",
                index + 1
            );
        }
        let observed_at_unix_seconds = UNIX_EPOCH
            .elapsed()
            .context("system clock predates the Unix epoch")?
            .as_secs();
        let mut findings = Matches::default();
        if !purls.is_empty() {
            let client = client()?;

            tokio::time::timeout(MAX_SCAN_DURATION, async {
                let selectors: Vec<_> = purls.iter().map(String::as_str).collect();
                for chunk in selectors.chunks(BATCH_SIZE) {
                    query_batch(&client, chunk, &mut findings).await?;
                }
                Ok::<(), anyhow::Error>(())
            })
            .await
            .context("OSV scan exceeded the five-minute deadline")??;
        }
        Ok(ScanReport {
            provider: self.name(),
            observed_at_unix_seconds,
            queried_packages: purls.len(),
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
    async fn enrich(&self, findings: &[Finding]) -> Result<Vec<Advisory>> {
        enrich_advisories(findings, MAX_ADVISORY_LOOKUPS, None).await
    }

    async fn enrich_reviewed(&self, findings: &[Finding]) -> Result<Vec<Advisory>> {
        enrich_advisories(
            findings,
            MAX_REVIEWED_ADVISORY_LOOKUPS,
            Some(MAX_REVIEWED_ADVISORY_BYTES),
        )
        .await
    }
}

async fn enrich_advisories(
    findings: &[Finding],
    limit: usize,
    aggregate_byte_limit: Option<usize>,
) -> Result<Vec<Advisory>> {
    let ids: BTreeSet<_> = findings.iter().map(|finding| finding.id.as_str()).collect();
    ensure!(
        ids.len() <= limit,
        "OSV enrichment exceeds {limit} distinct advisory IDs"
    );
    ensure!(
        ids.iter().all(|id| valid_advisory_id(id)),
        "OSV enrichment received an invalid advisory ID"
    );
    if ids.is_empty() {
        return Ok(Vec::new());
    }

    let client = client()?;
    let requests = stream::iter(ids)
        .map(|id| fetch_advisory(&client, id))
        .buffer_unordered(MAX_CONCURRENT_LOOKUPS);
    tokio::time::timeout(MAX_ENRICHMENT_DURATION, async {
        futures_util::pin_mut!(requests);
        let mut advisories = Vec::new();
        let mut bytes = 0_usize;
        while let Some(advisory) = requests.try_next().await? {
            if let Some(limit) = aggregate_byte_limit {
                bytes += serde_json::to_vec(&advisory)?.len();
                ensure!(
                    bytes <= limit,
                    "reviewed OSV advisory metadata exceeds {limit} bytes"
                );
            }
            advisories.push(advisory);
        }
        advisories.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        Ok(advisories)
    })
    .await
    .context("OSV advisory enrichment exceeded the two-minute deadline")?
}

fn client() -> Result<reqwest::Client> {
    crate::input::https_client(Duration::from_secs(30))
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

async fn fetch_advisory(client: &reqwest::Client, id: &str) -> Result<Advisory> {
    let body = fetch_advisory_document(client, id).await?;
    enriched_advisory(id, &body)
}

fn enriched_advisory(id: &str, body: &[u8]) -> Result<Advisory> {
    let (mut advisory, affected) = parse_advisory(id, body)
        .with_context(|| format!("OSV advisory {id} metadata is invalid"))?;
    if let Ok(evidence) = fix_evidence(&advisory, affected) {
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
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("OSV advisory {id} request failed"))?;
    crate::input::read_success_body(response, MAX_RESPONSE_BYTES)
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
                let version = crate::inventory::comparison_version(ecosystem, version);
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
    incomplete: bool,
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
    fn fixed_pairs(&self) -> Option<Vec<(&str, &str)>> {
        if !matches!(self.kind.as_str(), "SEMVER" | "ECOSYSTEM")
            || self.events.is_empty()
            || !self.events.len().is_multiple_of(2)
        {
            return None;
        }
        self.events
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[start_event, end_event]| {
                let start = start_event.get("introduced")?;
                let end = end_event.get("fixed")?;
                (start_event.len() == 1
                    && end_event.len() == 1
                    && is_visible_ascii(start, 1..=MAX_PURL_BYTES)
                    && is_visible_ascii(end, 1..=MAX_PURL_BYTES)
                    && start != end
                    && end != "0")
                    .then_some((start.as_str(), end.as_str()))
            })
            .collect()
    }
}

pub struct FixedAdvisory {
    pub modified: String,
    pub aliases: Vec<String>,
    affected_versions: BTreeMap<String, AffectedVersions>,
    listed: BTreeMap<String, BTreeSet<PackageVersion>>,
    pub fixed: BTreeMap<String, BTreeSet<String>>,
}

impl FixedAdvisory {
    pub(crate) fn confirms_fix(&self, purl: &PackageUrl<'_>, deployed: &str) -> bool {
        let key = package_selector_key(purl);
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
        let Some(evidence) = self.affected_versions.get(&key) else {
            return false;
        };
        let Some(deployed) = PackageVersion::parse(purl.ty(), deployed) else {
            return exact;
        };
        if evidence.includes(&deployed) {
            return false;
        }
        exact
            || (!evidence.incomplete
                && !evidence.intervals.is_empty()
                && purl
                    .version()
                    .and_then(|v| PackageVersion::parse(purl.ty(), v))
                    .is_some_and(|v| {
                        evidence.includes(&v)
                            || listed.is_some_and(|versions| versions.contains(&v))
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
    let (metadata, affected) = parse_advisory(id, raw)?;
    fix_evidence(&metadata, affected)
}

fn fix_evidence(metadata: &Advisory, affected: Vec<Affected>) -> Result<FixedAdvisory> {
    ensure!(
        metadata.withdrawn.is_none(),
        "withdrawn advisories cannot verify remediation"
    );
    let mut fixed = BTreeMap::<_, BTreeSet<_>>::new();
    let mut affected_versions = BTreeMap::<String, AffectedVersions>::new();
    let mut listed = BTreeMap::<String, BTreeSet<PackageVersion>>::new();
    let mut unidentified_package = false;
    let mut incomplete_fix_ranges = BTreeSet::new();
    for affected in affected {
        let Some(base) = affected
            .package
            .as_ref()
            .and_then(AffectedPackage::selector)
        else {
            unidentified_package = true;
            continue;
        };
        let key = package_selector_key(&base);
        let versions = listed.entry(key.clone()).or_default();
        let evidence = affected_versions.entry(key.clone()).or_default();
        evidence.incomplete |= affected.ranges.is_empty();
        for version in &affected.versions {
            let identity = PackageVersion::identity(base.ty(), version);
            evidence.incomplete |= matches!(identity, PackageVersion::Literal(_));
            versions.insert(identity);
        }
        let versions = fixed.entry(key.clone()).or_default();
        for range in affected.ranges {
            let Some(pairs) = range.fixed_pairs() else {
                evidence.incomplete = true;
                incomplete_fix_ranges.insert(key.clone());
                continue;
            };
            evidence.incomplete |= !matches!(
                (base.ty(), range.kind.as_str()),
                ("cargo" | "npm" | "golang", "SEMVER") | ("pypi", "ECOSYSTEM")
            );
            for (start, end) in pairs {
                if matches!(base.ty(), "cargo" | "npm" | "golang" | "pypi") {
                    let interval = (|| {
                        let start = if start == "0" {
                            None
                        } else {
                            Some(PackageVersion::parse(base.ty(), start)?)
                        };
                        let end = PackageVersion::parse(base.ty(), end)?;
                        start
                            .as_ref()
                            .is_none_or(|lower| lower < &end)
                            .then_some((start, end))
                    })();
                    let Some(interval) = interval else {
                        evidence.incomplete = true;
                        incomplete_fix_ranges.insert(key.clone());
                        continue;
                    };
                    evidence.intervals.push(interval);
                }
                versions.insert(end.to_owned());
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
        modified: metadata.modified.clone(),
        aliases: metadata.aliases.clone(),
        listed,
        fixed,
    })
}

fn parse_advisory(requested_id: &str, body: &[u8]) -> Result<(Advisory, Vec<Affected>)> {
    let document: AdvisoryDocument = serde_json::from_slice(body)
        .map_err(|_| anyhow::anyhow!("OSV returned malformed advisory data"))?;
    ensure!(
        document.id == requested_id,
        "OSV advisory response ID did not match the request"
    );
    ensure!(
        valid_timestamp(&document.modified)
            && document.published.as_deref().is_none_or(valid_timestamp)
            && document.withdrawn.as_deref().is_none_or(valid_timestamp),
        "OSV returned an invalid advisory timestamp"
    );
    ensure!(
        document.aliases.len() <= 128 && document.aliases.iter().all(|id| valid_advisory_id(id)),
        "OSV returned invalid advisory aliases"
    );
    let mut aliases = document.aliases;
    aliases.retain(|alias| alias != requested_id);
    aliases.sort_unstable();
    aliases.dedup();
    let severity = parse_severity(&document.severity)?;
    let mut package_severity = BTreeMap::<_, Vec<_>>::new();
    for affected in &document.affected {
        if !affected.severity.is_empty()
            && let Some(package) = affected
                .package
                .as_ref()
                .and_then(AffectedPackage::selector)
        {
            package_severity
                .entry(package_selector_key(&package))
                .or_default()
                .extend(parse_severity(&affected.severity)?);
        }
    }
    Ok((
        Advisory {
            id: document.id,
            summary: document
                .summary
                .as_ref()
                .and_then(serde_json::Value::as_str)
                .and_then(advisory_summary)
                .map(str::to_owned),
            aliases,
            modified: document.modified,
            published: document.published,
            withdrawn: document.withdrawn,
            severity,
            package_severity,
            published_fixes: BTreeMap::new(),
        },
        document.affected,
    ))
}

fn parse_severity(severity: &[SeverityDocument]) -> Result<Vec<AdvisorySeverity>> {
    ensure!(
        severity.len() <= 16
            && severity
                .iter()
                .all(|entry| is_visible_ascii(&entry.kind, 1..=32)
                    && is_visible_ascii(&entry.vector, 1..=512)),
        "OSV returned invalid advisory severity data"
    );
    Ok(severity
        .iter()
        .map(|entry| AdvisorySeverity {
            score: cvss_score(&entry.kind, &entry.vector),
            kind: entry.kind.clone(),
            vector: entry.vector.clone(),
        })
        .collect())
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
        .map_err(reqwest::Error::without_url)
        .context("OSV query request failed")?;
    let body = crate::input::read_success_body(response, MAX_RESPONSE_BYTES)
        .await
        .context("OSV query response failed")?;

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
    fn verifies_release_fixes_without_losing_conflicting_ranges_or_package_scope() -> Result<()> {
        use serde_json::json;
        let affected = "pkg:npm/fixture@1.0.0".parse()?;
        let mut document = json!({
            "id":"TEST-1", "modified":"2026-12-08T00:00:00Z", "affected":[
                {"package":{"ecosystem":"npm","name":"fixture"},"ranges":[{
                    "type":"SEMVER", "events":[{"introduced":"0"},{"fixed":"1.1.0"}]
                },{
                    "type":"SEMVER", "events":[{"introduced":"1.0.5"},{"fixed":"2.0.0"}]
                }]},
                {"package":{"ecosystem":"npm","name":"fixture"},"versions":["0.9.0"]}
            ]
        });
        let verify = |document: &serde_json::Value| {
            parse_fixed_advisory("TEST-1", &serde_json::to_vec(document)?)
        };
        let advisory = verify(&document)?;
        assert!(!advisory.confirms_fix(&affected, "1.1.0"));
        assert!(advisory.confirms_fix(&affected, "2.0.0"));
        assert!(!advisory.confirms_fix(&affected, "2.1.0"));

        document["affected"][0]["ranges"] = json!([{
            "type":"SEMVER", "events":[{"introduced":"0"},{"fixed":"1.1.0"},
                {"introduced":"1.2.0"},{"fixed":"2.0.0"}]
        }]);
        let advisory = verify(&document)?;
        assert!(advisory.confirms_fix(&affected, "1.1.0"));
        assert!(!advisory.confirms_fix(&affected, "1.2.0"));
        assert!(advisory.confirms_fix(&affected, "2.0.0"));

        document["affected"][0]["ranges"][0]["events"] = json!([{"fixed":"1.1.0"}]);
        assert!(!verify(&document)?.confirms_fix(&affected, "1.1.0"));
        document["affected"][0]["ranges"][0]["events"] =
            json!([{"introduced":"0"},{"fixed":"1.1.0"}]);
        document["affected"][0]["package"]["purl"] = json!("pkg:npm/other");
        assert!(!verify(&document)?.confirms_fix(&affected, "1.1.0"));
        Ok(())
    }

    #[test]
    fn keeps_package_specific_severity_separate() -> Result<()> {
        let record = serde_json::json!({
            "id":"TEST-2", "modified":"2026-12-08T00:00:00Z", "affected":[
                {"package":{"ecosystem":"npm","name":"@fixture/one"},"severity":[
                    {"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}]},
                {"package":{"ecosystem":"npm","name":"two"},"severity":[
                    {"type":"FUTURE","score":"unrecognized"}]}
            ]
        });
        let advisory = enriched_advisory("TEST-2", &serde_json::to_vec(&record)?)?;
        assert!(advisory.severity.is_empty());
        let first = "pkg:npm/%40fixture/one@1.0.0".parse()?;
        assert_eq!(
            advisory.package_severity[&package_selector_key(&first)][0].score,
            Some(6.1)
        );
        assert_eq!(advisory.package_severity["pkg:npm/two"][0].score, None);
        Ok(())
    }

    #[test]
    fn a_saved_osv_fix_cannot_offer_a_downgrade_or_the_installed_version() -> Result<()> {
        let advisory = serde_json::json!({"published_fixes": {
            "pkg:npm/sample": "1.0.1",
            "pkg:golang/example.org/sample": "v1.0.1",
            "pkg:pypi/sample": "1.0.1.post1",
        }});
        for (purl, expected) in [
            ("pkg:npm/sample@1.0.0", Some("1.0.1")),
            ("pkg:npm/sample@1.0.1+metadata", None),
            ("pkg:npm/sample@2.0.0", None),
            ("pkg:golang/example.org/sample@1.0.1", None),
            ("pkg:pypi/sample@1.0.1.post2", None),
        ] {
            assert_eq!(saved_published_fix(&advisory, &purl.parse()?), expected);
        }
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
                }, {
                    "package":{"ecosystem":"SwiftURL","purl":"pkg:swift/example.org/a/fixture"},
                    "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]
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
        assert!(Osv.supports("pkg:npm/%40test/name@1.0.0"));
        assert!(Osv.supports("pkg:cargo/serde@1.0.228"));
        assert!(Osv.supports("pkg:composer/vendor/library@1.2.3"));
        assert!(!Osv.supports("pkg:generic/library@1.2.3"));
        assert!(!Osv.supports("pkg:pypi/package"));
        assert!(!Osv.supports("pkg:maven/library@1.2.3"));
        assert!(!Osv.supports("pkg:npm/app@1.2.3?repository_url=test"));
        assert!(!Osv.supports("pkg:golang/github.com/org/library@v1.2.3#internal"));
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
    fn extracts_advisory_summary_aliases_and_supported_severity() -> Result<()> {
        let vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N";
        let record = serde_json::to_vec(&serde_json::json!({
            "id": "TEST-1",
            "modified": "2026-07-02T00:00:00Z",
            "summary": "  Publisher advisory for café package  ",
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
        let advisory = enriched_advisory("TEST-1", &record)?;
        assert_eq!(
            advisory.summary.as_deref(),
            Some("Publisher advisory for café package")
        );
        assert!(advisory.published_fixes.is_empty());
        assert_eq!(advisory.modified, "2026-07-02T00:00:00Z");
        assert_eq!(advisory.withdrawn.as_deref(), Some("2026-07-01T00:00:00Z"));
        assert_eq!(advisory.aliases, ["CVE-2026-1000", "GHSA-1234-abcd-5678"]);
        assert_eq!(advisory.severity.len(), 3);
        assert_eq!(advisory.severity[0].vector, vector);
        assert_eq!(advisory.severity[0].score, Some(6.1));
        assert_eq!(advisory.severity[1].score, None);
        assert_eq!(advisory.severity[2].score, None);
        let mut invalid = serde_json::from_slice::<serde_json::Value>(&record)?;
        for summary in [
            serde_json::json!(512),
            serde_json::json!("Line\nBreak"),
            serde_json::json!("a".repeat(crate::providers::MAX_ADVISORY_SUMMARY_BYTES + 1)),
        ] {
            invalid["summary"] = summary;
            let advisory = enriched_advisory("TEST-1", &serde_json::to_vec(&invalid)?)?;
            assert!(advisory.summary.is_none());
        }
        Ok(())
    }

    #[test]
    fn rejects_mismatched_identity_and_unsafe_aliases() -> Result<()> {
        let valid = br#"{"id":"TEST-1","modified":"2026-07-01T00:00:00Z"}"#;
        assert!(parse_advisory("TEST-2", valid).is_err());
        assert!(parse_advisory("TEST-1", valid)?.0.aliases.is_empty());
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
        assert!(Osv.enrich(&unsafe_id).await.is_err());
        let excessive_ids = (0..=MAX_ADVISORY_LOOKUPS)
            .map(|index| finding(format!("TEST-{index}")))
            .collect::<Vec<_>>();
        assert!(Osv.enrich(&excessive_ids).await.is_err());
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
        let advisories = Osv.enrich(&findings).await?;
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
            .collect::<BTreeSet<_>>();
        let report = Osv.scan(&purls).await?;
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
