use anyhow::Result;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub provider: &'static str,
    pub observed_at_unix_seconds: u64,
    pub queried_packages: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Finding {
    pub purl: String,
    pub id: String,
    pub modified: String,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Advisory {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub aliases: Vec<String>,
    pub modified: String,
    pub published: Option<String>,
    pub withdrawn: Option<String>,
    pub severity: Vec<AdvisorySeverity>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub package_severity: std::collections::BTreeMap<String, Vec<AdvisorySeverity>>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub published_fixes: std::collections::BTreeMap<String, String>,
}

impl Advisory {
    pub(crate) fn identifiers(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.id.as_str()).chain(self.aliases.iter().map(String::as_str))
    }

    pub(crate) fn identifies(&self, id: &str) -> bool {
        self.identifiers().any(|identifier| identifier == id)
    }
}

pub(crate) const MAX_ADVISORY_SUMMARY_BYTES: usize = 512;

pub(crate) fn advisory_summary(value: &str) -> Option<&str> {
    let value = value.trim();
    ((1..=MAX_ADVISORY_SUMMARY_BYTES).contains(&value.len())
        && !value.chars().any(char::is_control))
    .then_some(value)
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

pub(crate) fn is_ghsa(id: &str) -> bool {
    const ALPHABET: &[u8] = b"23456789cfghjmpqrvwx";
    id.strip_prefix("GHSA-").is_some_and(|suffix| {
        let groups = suffix.split('-');
        groups.clone().count() == 3
            && groups
                .into_iter()
                .all(|part| part.len() == 4 && part.bytes().all(|byte| ALPHABET.contains(&byte)))
    })
}

pub(crate) fn is_cross_provider_id(id: &str) -> bool {
    is_cve(id) || is_ghsa(id)
}

pub(crate) fn single_advisory_identity<'a>(
    id: &'a str,
    aliases: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let ids = std::iter::once(id).chain(aliases).collect::<BTreeSet<_>>();
    let mut cves = ids.iter().copied().filter(|id| is_cve(id));
    if let Some(cve) = cves.next() {
        return cves.next().is_none().then_some(cve);
    }
    let mut ghsas = ids.into_iter().filter(|id| is_ghsa(id));
    let ghsa = ghsas.next()?;
    ghsas.next().is_none().then_some(ghsa)
}

#[derive(Debug, PartialEq, Serialize)]
pub struct AdvisorySeverity {
    pub kind: String,
    pub vector: String,
    pub score: Option<f64>,
}

/// Matching and advisory lookup are separate operations with separate consent.
/// The caller owns persistence, lifecycle and prioritization.
pub(crate) trait AdvisoryProvider {
    fn name(&self) -> &'static str;

    fn supports(&self, purl: &str) -> bool;

    async fn scan(&self, purls: &BTreeSet<String>) -> Result<ScanReport>;

    async fn enrich(&self, findings: &[Finding]) -> Result<Vec<Advisory>>;

    async fn enrich_reviewed(&self, findings: &[Finding]) -> Result<Vec<Advisory>> {
        self.enrich(findings).await
    }
}
