//! Bounded enrichment using the public CISA KEV catalog and FIRST EPSS API.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, UNIX_EPOCH},
};

use crate::{input::read_json, providers::is_cve};
use anyhow::{Context, Result, ensure};
use reqwest::Client;
use serde::{Deserialize, Serialize};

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
enum SourceState {
    #[default]
    NotRequested,
    Available,
    Partial,
    Unavailable,
}

#[derive(Debug, Default, Serialize)]
struct SourceStatus {
    state: SourceState,
    endpoint: Option<&'static str>,
    requested_cves: usize,
    covered_cves: usize,
    matched_cves: usize,
    checked_at_unix_seconds: Option<u64>,
    published_dates: Vec<String>,
    dataset_version: Option<String>,
    issues: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Intelligence {
    cisa_kev: SourceStatus,
    first_epss: SourceStatus,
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
/// to FIRST. At most 200 distinct identifiers are sent in lexical order. CISA
/// KEV supplies a complete catalog without receiving any identifiers.
pub async fn fetch_signals(cves: BTreeSet<&str>) -> Result<Intelligence> {
    let cves = validated_cves(cves)?;
    if cves.is_empty() {
        return Ok(Intelligence::default());
    }

    let client = crate::input::https_client(Duration::from_secs(15))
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

fn validated_cves(cves: BTreeSet<&str>) -> Result<Vec<&str>> {
    ensure!(
        cves.len() <= MAX_CVES,
        "intelligence lookup exceeds {MAX_CVES} CVE IDs"
    );
    for (index, cve) in cves.iter().enumerate() {
        ensure!(is_cve(cve), "invalid CVE ID at position {}", index + 1);
    }
    Ok(cves.into_iter().collect())
}

fn unix_seconds() -> Option<u64> {
    UNIX_EPOCH.elapsed().ok().map(|elapsed| elapsed.as_secs())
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
                .is_some_and(|(date, time)| is_date(date) && time.ends_with('Z'))
            && chrono::DateTime::parse_from_rfc3339(&catalog.date_released).is_ok(),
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
    let mut validated_batches = 0;
    for batch in cves[..lookup_count].chunks(EPSS_BATCH_SIZE) {
        let query = batch.join(",");
        let request = client
            .get(EPSS_URL)
            .query(&[("cve", query.as_str()), ("limit", limit.as_str())]);
        let reply: Result<EpssReply> = read_json(request, MAX_EPSS_BYTES).await;
        match reply.and_then(|reply| check_epss(reply, batch)) {
            Ok(batch_scores) => {
                validated_batches += 1;
                if batch_scores.len() < batch.len() {
                    status.issues.push(format!(
                        "FIRST EPSS did not publish scores for {} requested CVEs in a batch",
                        batch.len() - batch_scores.len()
                    ));
                }
                scores.extend(batch_scores);
            }
            Err(error) => status.issues.push(error.to_string()),
        }
    }
    finish_epss(&mut status, validated_batches, &scores);
    (status, scores)
}

fn finish_epss(
    status: &mut SourceStatus,
    validated_batches: usize,
    scores: &BTreeMap<String, EpssScore>,
) {
    status.checked_at_unix_seconds = unix_seconds();
    status.covered_cves = scores.len();
    status.matched_cves = scores.len();
    status.published_dates = scores
        .values()
        .map(|entry| entry.date.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    status.state = if validated_batches == 0 {
        SourceState::Unavailable
    } else if status.covered_cves == status.requested_cves {
        SourceState::Available
    } else {
        SourceState::Partial
    };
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
        && chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").is_ok()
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
    fn missing_epss_scores_remain_partial_and_missing_batches_remain_unavailable() -> Result<()> {
        let scores = check_epss(epss_reply("0.25"), &[KNOWN, ABSENT])?;
        let mut status = SourceStatus {
            requested_cves: 2,
            ..SourceStatus::default()
        };
        finish_epss(&mut status, 1, &scores);
        assert_eq!(status.covered_cves, 1);
        assert_eq!(status.state, SourceState::Partial);
        let signals = merge_signals(
            &[KNOWN, ABSENT],
            Ok(check_kev(catalog(), KEV_URL)?),
            Some(48),
            status,
            scores,
        );
        assert_eq!(signals.for_cve(KNOWN).epss, None);
        assert_eq!(signals.for_cve(ABSENT).epss, Some(0.25));
        let mut status = SourceStatus {
            requested_cves: 2,
            ..SourceStatus::default()
        };
        finish_epss(&mut status, 1, &BTreeMap::new());
        assert_eq!(status.state, SourceState::Partial);
        finish_epss(&mut status, 0, &BTreeMap::new());
        assert_eq!(status.state, SourceState::Unavailable);
        Ok(())
    }

    #[test]
    fn rejects_impossible_provider_dates() {
        let mut kev = catalog();
        kev.date_released = "2026-12-03T25:00:00Z".into();
        assert!(check_kev(kev, KEV_URL).is_err());

        let mut epss = epss_reply("0.25");
        epss.data[0].date = "2026-02-29".into();
        assert!(check_epss(epss, &[ABSENT]).is_err());
        assert!(is_date("2024-02-29"));
    }

    #[test]
    fn validates_sorted_provider_input() -> Result<()> {
        let input = BTreeSet::from([KNOWN, ABSENT, KNOWN]);
        assert_eq!(validated_cves(input)?, [KNOWN, ABSENT]);
        assert!(validated_cves(BTreeSet::from([format!("{KNOWN},other").as_str()])).is_err());
        assert!(validated_cves(BTreeSet::from(["CVE-2026-123"])).is_err());
        assert!(MAX_EPSS_CVES.is_multiple_of(EPSS_BATCH_SIZE));
        Ok(())
    }

    #[tokio::test]
    async fn empty_lookup_skips_networking() -> Result<()> {
        let signals = fetch_signals(BTreeSet::new()).await?;
        assert_eq!(signals.cisa_kev.state, SourceState::NotRequested);
        assert_eq!(signals.first_epss.state, SourceState::NotRequested);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "contacts the official CISA KEV and FIRST EPSS public endpoints"]
    async fn live_intelligence_uses_official_sources() -> Result<()> {
        let cve = "CVE-2021-44228";
        let signals = fetch_signals(BTreeSet::from([cve])).await?;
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
