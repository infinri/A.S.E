//! Bounded enrichment using the public CISA KEV catalog and FIRST EPSS API.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use reqwest::{Client, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const KEV_MIRROR_URL: &str = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
const MAX_CVES: usize = 20_000;
const MAX_KEV_BYTES: usize = 8 * 1024 * 1024;
const MAX_KEV_ENTRIES: usize = 20_000;
const MAX_EPSS_BYTES: usize = 128 * 1024;
const EPSS_BATCH_SIZE: usize = 50;
const MAX_EPSS_CVES: usize = 200;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct CveSignals {
    pub epss: Option<f64>,
    pub in_kev: Option<bool>,
    pub ransomware: Option<bool>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    #[default]
    NotRequested,
    Available,
    Partial,
    Unavailable,
}

#[derive(Debug, Default, Serialize)]
pub struct SourceStatus {
    pub state: SourceState,
    pub endpoint: Option<&'static str>,
    pub requested_cves: usize,
    pub covered_cves: usize,
    pub matched_cves: usize,
    pub checked_at_unix_seconds: Option<u64>,
    pub published_dates: Vec<String>,
    pub dataset_version: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Intelligence {
    pub cisa_kev: SourceStatus,
    pub first_epss: SourceStatus,
    signals: BTreeMap<String, CveSignals>,
}

impl Intelligence {
    pub fn for_cve(&self, cve: &str) -> CveSignals {
        self.signals.get(cve).copied().unwrap_or_default()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KevCatalog {
    catalog_version: String,
    date_released: String,
    count: usize,
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve: String,
    #[serde(rename = "knownRansomwareCampaignUse")]
    ransomware: Option<String>,
}

#[derive(Deserialize)]
struct EpssReply {
    #[serde(rename = "status-code")]
    status_code: u16,
    offset: usize,
    total: usize,
    data: Vec<EpssEntry>,
}

#[derive(Deserialize)]
struct EpssEntry {
    cve: String,
    epss: String,
    date: String,
}

/// Call only after the caller authorizes disclosure of these CVE identifiers
/// to FIRST. At most 200 distinct identifiers are sent in input order. CISA
/// KEV supplies a complete catalog without receiving any identifiers.
pub async fn fetch_signals(cves: &[String]) -> Result<Intelligence> {
    let cves = unique_cves(cves)?;
    if cves.is_empty() {
        return Ok(Intelligence::default());
    }

    let client = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15))
        .build()
        .context("could not initialize the intelligence HTTPS client")?;
    let ((kev, kev_checked_at), (first_epss, epss)) = tokio::join!(
        async {
            let catalog = fetch_kev(&client).await;
            (catalog, unix_seconds())
        },
        fetch_epss(&client, &cves)
    );
    Ok(merge_signals(&cves, kev, kev_checked_at, first_epss, epss))
}

fn unique_cves(cves: &[String]) -> Result<Vec<&str>> {
    ensure!(
        cves.len() <= MAX_CVES,
        "intelligence lookup exceeds {MAX_CVES} CVE IDs"
    );
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for (index, cve) in cves.iter().map(String::as_str).enumerate() {
        ensure!(is_cve(cve), "invalid CVE ID at position {}", index + 1);
        if seen.insert(cve) {
            unique.push(cve);
        }
    }
    Ok(unique)
}

pub(crate) fn is_cve(cve: &str) -> bool {
    cve.strip_prefix("CVE-")
        .and_then(|remainder| remainder.split_once('-'))
        .is_some_and(|(year, sequence)| {
            year.len() == 4
                && (4..=19).contains(&sequence.len())
                && year
                    .bytes()
                    .chain(sequence.bytes())
                    .all(|b| b.is_ascii_digit())
        })
}

fn unix_seconds() -> Option<u64> {
    UNIX_EPOCH.elapsed().ok().map(|elapsed| elapsed.as_secs())
}

async fn read_json<T: DeserializeOwned>(request: RequestBuilder, limit: usize) -> Result<T> {
    let mut response = request
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("intelligence request failed")?;
    ensure!(
        response.status() == StatusCode::OK,
        "intelligence source returned HTTP {}",
        response.status().as_u16()
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= limit as u64),
        "intelligence response exceeds its size limit"
    );

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)
        .context("could not read intelligence response")?
    {
        ensure!(
            chunk.len() <= limit - body.len(),
            "intelligence response exceeds its size limit"
        );
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).context("invalid intelligence response JSON")
}

struct CheckedKev {
    endpoint: &'static str,
    version: String,
    released: String,
    entries: BTreeMap<String, Option<bool>>,
    issues: Vec<String>,
}

async fn fetch_kev(client: &Client) -> Result<CheckedKev> {
    let portal: Result<KevCatalog> = read_json(client.get(KEV_URL), MAX_KEV_BYTES).await;
    let primary_error = match portal.and_then(|catalog| check_kev(catalog, KEV_URL)) {
        Ok(checked) => return Ok(checked),
        Err(error) => error,
    };
    // CISA publishes this mirror whenever the primary catalog updates.
    let mirror: Result<KevCatalog> = read_json(client.get(KEV_MIRROR_URL), MAX_KEV_BYTES).await;
    let mut checked = mirror
        .and_then(|catalog| check_kev(catalog, KEV_MIRROR_URL))
        .map_err(|mirror_error| {
            anyhow::anyhow!("CISA primary: {primary_error}; CISA mirror: {mirror_error}")
        })?;
    checked
        .issues
        .push(format!("CISA primary: {primary_error}"));
    Ok(checked)
}

fn check_kev(catalog: KevCatalog, endpoint: &'static str) -> Result<CheckedKev> {
    ensure!(
        !catalog.catalog_version.is_empty()
            && catalog.catalog_version.len() <= 32
            && catalog
                .catalog_version
                .bytes()
                .all(|b| b.is_ascii_graphic())
            && catalog.date_released.len() <= 32
            && catalog
                .date_released
                .split_once('T')
                .is_some_and(|(date, time)| {
                    is_date(date)
                        && time.strip_suffix('Z').is_some_and(|value| {
                            !value.is_empty()
                                && value
                                    .bytes()
                                    .all(|b| b.is_ascii_digit() || matches!(b, b':' | b'.'))
                        })
                }),
        "CISA KEV release metadata is invalid"
    );
    ensure!(
        (1..=MAX_KEV_ENTRIES).contains(&catalog.count)
            && catalog.count == catalog.vulnerabilities.len(),
        "CISA KEV catalog count is invalid"
    );
    let mut entries = BTreeMap::new();
    for entry in catalog.vulnerabilities {
        ensure!(is_cve(&entry.cve), "CISA KEV contains an invalid CVE ID");
        let ransomware = (entry.ransomware.as_deref() == Some("Known")).then_some(true);
        ensure!(
            entries.insert(entry.cve, ransomware).is_none(),
            "CISA KEV contains a duplicate CVE ID"
        );
    }
    Ok(CheckedKev {
        endpoint,
        version: catalog.catalog_version,
        released: catalog.date_released,
        entries,
        issues: Vec::new(),
    })
}

struct EpssScore {
    score: f64,
    date: String,
}

async fn fetch_epss(client: &Client, cves: &[&str]) -> (SourceStatus, BTreeMap<String, EpssScore>) {
    let mut status = SourceStatus {
        endpoint: Some(EPSS_URL),
        requested_cves: cves.len(),
        ..SourceStatus::default()
    };
    let mut scores = BTreeMap::new();
    let lookup_count = cves.len().min(MAX_EPSS_CVES);
    if lookup_count < cves.len() {
        status.issues.push(format!(
            "FIRST EPSS lookup limit is {MAX_EPSS_CVES} CVE IDs"
        ));
    }
    let limit = EPSS_BATCH_SIZE.to_string();
    for batch in cves[..lookup_count].chunks(EPSS_BATCH_SIZE) {
        let query = batch.join(",");
        let request = client
            .get(EPSS_URL)
            .query(&[("cve", query.as_str()), ("limit", limit.as_str())]);
        let reply: Result<EpssReply> = read_json(request, MAX_EPSS_BYTES).await;
        match reply.and_then(|reply| check_epss(reply, batch)) {
            Ok(batch_scores) => {
                status.covered_cves += batch.len();
                scores.extend(batch_scores);
            }
            Err(error) => status.issues.push(error.to_string()),
        }
    }
    status.checked_at_unix_seconds = unix_seconds();
    status.matched_cves = scores.len();
    status.published_dates = scores
        .values()
        .map(|entry| entry.date.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    status.state = match status.covered_cves {
        0 => SourceState::Unavailable,
        covered if covered == status.requested_cves => SourceState::Available,
        _ => SourceState::Partial,
    };
    (status, scores)
}

fn check_epss(reply: EpssReply, requested: &[&str]) -> Result<BTreeMap<String, EpssScore>> {
    ensure!(
        reply.status_code == 200
            && reply.offset == 0
            && reply.total == reply.data.len()
            && reply.total <= requested.len(),
        "FIRST EPSS response is incomplete or invalid"
    );
    let mut scores = BTreeMap::new();
    for entry in reply.data {
        ensure!(
            requested.contains(&entry.cve.as_str()),
            "FIRST EPSS returned an unexpected CVE ID"
        );
        let score = entry
            .epss
            .parse::<f64>()
            .context("FIRST EPSS returned an invalid score")?;
        ensure!(
            (0.0..=1.0).contains(&score) && is_date(&entry.date),
            "FIRST EPSS returned an invalid score or date"
        );
        ensure!(
            scores
                .insert(
                    entry.cve,
                    EpssScore {
                        score,
                        date: entry.date
                    }
                )
                .is_none(),
            "FIRST EPSS returned a duplicate CVE ID"
        );
    }
    Ok(scores)
}

fn is_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4]
            .iter()
            .chain(&bytes[5..7])
            .chain(&bytes[8..])
            .all(u8::is_ascii_digit)
        && (&b"01"[..]..=&b"12"[..]).contains(&&bytes[5..7])
        && (&b"01"[..]..=&b"31"[..]).contains(&&bytes[8..])
}

fn merge_signals(
    cves: &[&str],
    kev: Result<CheckedKev>,
    kev_checked_at: Option<u64>,
    first_epss: SourceStatus,
    epss: BTreeMap<String, EpssScore>,
) -> Intelligence {
    let cisa_kev = match &kev {
        Ok(catalog) => SourceStatus {
            state: SourceState::Available,
            endpoint: Some(catalog.endpoint),
            requested_cves: cves.len(),
            covered_cves: cves.len(),
            matched_cves: cves
                .iter()
                .filter(|&&cve| catalog.entries.contains_key(cve))
                .count(),
            checked_at_unix_seconds: kev_checked_at,
            published_dates: vec![catalog.released.clone()],
            dataset_version: Some(catalog.version.clone()),
            issues: catalog.issues.clone(),
        },
        Err(error) => SourceStatus {
            state: SourceState::Unavailable,
            requested_cves: cves.len(),
            checked_at_unix_seconds: kev_checked_at,
            issues: vec![error.to_string()],
            ..SourceStatus::default()
        },
    };
    let signals = cves
        .iter()
        .map(|&cve| {
            let kev_entry = kev
                .as_ref()
                .ok()
                .and_then(|catalog| catalog.entries.get(cve));
            (
                cve.to_owned(),
                CveSignals {
                    epss: epss.get(cve).map(|entry| entry.score),
                    in_kev: kev.as_ref().ok().map(|_| kev_entry.is_some()),
                    ransomware: kev_entry.copied().flatten(),
                },
            )
        })
        .collect();
    Intelligence {
        cisa_kev,
        first_epss,
        signals,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KNOWN: &str = "CVE-2020-0001";
    const UNKNOWN: &str = "CVE-2020-0002";
    const ABSENT: &str = "CVE-2020-0003";

    fn catalog() -> KevCatalog {
        serde_json::from_value(json!({
            "catalogVersion": "2026.12.03",
            "dateReleased": "2026-12-03T10:00:00.000Z",
            "count": 2,
            "vulnerabilities": [
                {"cveID": KNOWN, "knownRansomwareCampaignUse": "Known"},
                {"cveID": UNKNOWN, "knownRansomwareCampaignUse": "Unknown"}
            ]
        }))
        .unwrap()
    }

    fn epss_reply(score: &str) -> EpssReply {
        serde_json::from_value(json!({
            "status": "OK",
            "status-code": 200,
            "offset": 0,
            "total": 1,
            "data": [{"cve": ABSENT, "epss": score, "percentile": "0.9", "date": "2026-12-03"}],
        }))
        .unwrap()
    }

    #[test]
    fn keeps_kev_membership_and_ransomware_evidence_distinct() -> Result<()> {
        let cves = [KNOWN, UNKNOWN, ABSENT];
        let checked = check_kev(catalog(), KEV_URL)?;
        let signals = merge_signals(
            &cves,
            Ok(checked),
            Some(46),
            SourceStatus::default(),
            BTreeMap::new(),
        );
        assert_eq!(
            signals.for_cve(KNOWN),
            CveSignals {
                epss: None,
                in_kev: Some(true),
                ransomware: Some(true),
            }
        );
        assert_eq!(signals.for_cve(UNKNOWN).in_kev, Some(true));
        assert_eq!(signals.for_cve(UNKNOWN).ransomware, None);
        assert_eq!(signals.for_cve(ABSENT).in_kev, Some(false));
        assert_eq!(signals.for_cve(ABSENT).ransomware, None);
        assert_eq!(signals.for_cve("CVE-2020-0004"), CveSignals::default());
        assert_eq!(signals.cisa_kev.state, SourceState::Available);
        assert_eq!(signals.cisa_kev.matched_cves, 2);
        Ok(())
    }

    #[test]
    fn does_not_convert_unavailable_kev_to_negative_evidence() -> Result<()> {
        let mut truncated = catalog();
        truncated.count += 1;
        let scores = check_epss(epss_reply("0.25"), &[ABSENT])?;
        let status = SourceStatus {
            state: SourceState::Available,
            ..SourceStatus::default()
        };
        let signals = merge_signals(
            &[ABSENT],
            check_kev(truncated, KEV_URL),
            Some(47),
            status,
            scores,
        );
        assert_eq!(signals.cisa_kev.state, SourceState::Unavailable);
        assert_eq!(signals.first_epss.state, SourceState::Available);
        assert_eq!(
            signals.for_cve(ABSENT),
            CveSignals {
                epss: Some(0.25),
                in_kev: None,
                ransomware: None,
            }
        );
        Ok(())
    }

    #[test]
    fn validates_epss_bounds_and_reply_association() {
        assert!(check_epss(epss_reply("NaN"), &[ABSENT]).is_err());
        assert!(check_epss(epss_reply("1.1"), &[ABSENT]).is_err());
        assert!(check_epss(epss_reply("0.25"), &[KNOWN]).is_err());
        let mut paginated = epss_reply("0.25");
        paginated.total += 1;
        assert!(check_epss(paginated, &[KNOWN, ABSENT]).is_err());
    }

    #[test]
    fn bounds_and_deduplicates_provider_input_in_order() -> Result<()> {
        let input = vec![ABSENT.to_owned(), KNOWN.to_owned(), ABSENT.to_owned()];
        assert_eq!(unique_cves(&input)?, [ABSENT, KNOWN]);
        assert!(unique_cves(&[format!("{KNOWN},other")]).is_err());
        assert!(unique_cves(&["CVE-2026-123".into()]).is_err());
        assert!(MAX_EPSS_CVES.is_multiple_of(EPSS_BATCH_SIZE));
        Ok(())
    }

    #[tokio::test]
    async fn empty_lookup_skips_networking() -> Result<()> {
        let signals = fetch_signals(&[]).await?;
        assert_eq!(signals.cisa_kev.state, SourceState::NotRequested);
        assert_eq!(signals.first_epss.state, SourceState::NotRequested);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "contacts the official CISA KEV and FIRST EPSS public endpoints"]
    async fn live_intelligence_uses_official_sources() -> Result<()> {
        let cve = "CVE-2021-44228";
        let signals = fetch_signals(&[cve.to_owned()]).await?;
        assert_eq!(
            signals.cisa_kev.state,
            SourceState::Available,
            "{:?}",
            signals.cisa_kev.issues
        );
        assert_eq!(
            signals.first_epss.state,
            SourceState::Available,
            "{:?}",
            signals.first_epss.issues
        );
        let signals = signals.for_cve(cve);
        assert_eq!(signals.in_kev, Some(true));
        assert!(signals.epss.is_some());
        Ok(())
    }
}
