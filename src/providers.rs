use anyhow::Result;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::osv;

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
    pub aliases: Vec<String>,
    pub modified: String,
    pub withdrawn: Option<String>,
    pub severity: Vec<AdvisorySeverity>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub published_fixes: std::collections::BTreeMap<String, String>,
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
}

pub struct Osv;

impl AdvisoryProvider for Osv {
    fn name(&self) -> &'static str {
        "OSV"
    }

    fn supports(&self, purl: &str) -> bool {
        osv::supports_purl(purl)
    }

    async fn scan(&self, purls: &BTreeSet<String>) -> Result<ScanReport> {
        osv::scan(purls).await
    }

    async fn enrich(&self, findings: &[Finding]) -> Result<Vec<Advisory>> {
        osv::enrich(findings).await
    }
}
