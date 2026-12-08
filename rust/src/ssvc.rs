use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLE: &str = include_str!("../data/cisa-coordinator-2.0.3.tsv");
const CISA: &str = "134c704f-9b21-4f2e-91b3-4a467353bcc0";

#[derive(Args)]
pub struct Options {
    /// Owner-verified CVE 5.x JSON file with a CISA ADP container.
    #[arg(long)]
    record: PathBuf,
    /// Expected CVE identifier.
    #[arg(long)]
    cve: String,
    /// Local mission and well-being impact.
    #[arg(long, value_parser = ["low", "medium", "high"])]
    mission: Option<String>,
    /// Fail CI on an unknown outcome or a decision at or above this level.
    #[arg(long, requires = "mission", value_parser = ["Track", "Track*", "Attend", "Act"])]
    fail_on: Option<String>,
}

#[derive(Deserialize)]
struct Assessment {
    id: String,
    role: String,
    version: String,
    timestamp: String,
    options: Vec<BTreeMap<String, String>>,
}

fn evaluate(path: &Path, cve: &str, mission: Option<&str>) -> Result<Value> {
    let bytes = crate::input::read_limited(path, crate::MAX_SBOM_BYTES)?;
    evaluate_bytes(&bytes, cve, mission)
}

pub(crate) fn evaluate_bytes(bytes: &[u8], cve: &str, mission: Option<&str>) -> Result<Value> {
    let record: Value = serde_json::from_slice(bytes)?;
    ensure!(
        crate::intelligence::is_cve(cve)
            && record["cveMetadata"]["cveId"] == cve
            && record["dataType"] == "CVE_RECORD"
            && record["dataVersion"]
                .as_str()
                .is_some_and(|v| v.starts_with("5.")),
        "expected a matching CVE 5.x record"
    );
    let mut report = json!({"cve":cve,"model":"CISA Coordinator 2.0.3",
        "record_sha256":format!("{:x}", Sha256::digest(bytes)),
        "mission":mission, "decision":null, "scenarios":{}, "coverage":"missing_cisa_assessment"});
    if record["cveMetadata"]["state"] != "PUBLISHED" {
        report["coverage"] = json!("unpublished_record");
        return Ok(report);
    }
    let metrics = record["containers"]["adp"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|adp| adp["providerMetadata"]["orgId"] == CISA)
        .flat_map(|adp| adp["metrics"].as_array().into_iter().flatten())
        .filter(|metric| metric["other"]["type"] == "ssvc")
        .collect::<Vec<_>>();
    let [metric] = metrics.as_slice() else {
        if !metrics.is_empty() {
            report["coverage"] = json!("ambiguous_cisa_assessment");
        }
        return Ok(report);
    };
    let content: Assessment = serde_json::from_value(metric["other"]["content"].clone())
        .context("invalid CISA SSVC assessment")?;
    ensure!(content.id == cve, "SSVC assessment identifies another CVE");
    chrono::DateTime::parse_from_rfc3339(&content.timestamp)
        .context("invalid SSVC evidence timestamp")?;
    report["assessed_at"] = json!(content.timestamp);
    if content.version != "2.0.3" || content.role != "CISA Coordinator" {
        report["coverage"] = json!("unsupported_ssvc_model");
        return Ok(report);
    }
    let mut signals = BTreeMap::new();
    for entry in content.options {
        ensure!(
            entry.len() == 1,
            "expected one SSVC decision point per entry"
        );
        for (key, value) in entry {
            ensure!(
                signals.insert(key, value).is_none(),
                "duplicate SSVC decision point"
            );
        }
    }
    report["decision_points"] = json!(signals);
    let mut scenarios = BTreeMap::new();
    for row in TABLE.lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [exploitation, automatable, impact, mission, decision] = fields.as_slice() else {
            anyhow::bail!("invalid embedded SSVC table");
        };
        if signals.len() == 3
            && signals.get("Exploitation").map(String::as_str) == Some(exploitation)
            && signals.get("Automatable").map(String::as_str) == Some(automatable)
            && signals.get("Technical Impact").map(String::as_str) == Some(impact)
        {
            scenarios.insert(*mission, *decision);
        }
    }
    report["coverage"] = json!(if scenarios.is_empty() {
        "incomplete_or_unknown_decision_points"
    } else if mission.is_none() {
        "mission_unspecified"
    } else {
        "assessed"
    });
    report["decision"] = json!(mission.and_then(|m| scenarios.get(m)));
    report["scenarios"] = json!(scenarios);
    Ok(report)
}

pub fn run(options: Options) -> Result<()> {
    let report = evaluate(&options.record, &options.cve, options.mission.as_deref())?;
    crate::print_json(&report)?;
    if let Some(threshold) = options.fail_on {
        let order = ["Track", "Track*", "Attend", "Act"];
        let observed = report["decision"]
            .as_str()
            .and_then(|v| order.iter().position(|d| *d == v))
            .context("SSVC gate requires a known decision")?;
        let limit = order
            .iter()
            .position(|d| *d == threshold)
            .context("invalid SSVC threshold")?;
        ensure!(observed < limit, "SSVC policy threshold reached");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assesses_cisa_metrics_and_keeps_missing_evidence_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.json");
        let cve = "CVE-2024-12345";
        let mut record = json!({"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":cve,"state":"PUBLISHED"},
            "containers":{"adp":[{"providerMetadata":{"orgId":CISA},"metrics":[{"other":{"type":"ssvc",
            "content":{"id":cve,"role":"CISA Coordinator","version":"2.0.3","timestamp":"2024-08-01T00:00:00Z",
            "options":[{"Exploitation":"none"},{"Automatable":"no"},{"Technical Impact":"total"}]}}}]}]}});
        let run = |record: &Value| {
            std::fs::write(&path, record.to_string()).unwrap();
            evaluate(&path, cve, Some("high")).unwrap()
        };
        let result = run(&record);
        assert_eq!(result["decision"], "Track*");
        assert_eq!(result["scenarios"]["low"], "Track");
        assert!(evaluate(&path, "CVE-2024-54321", None).is_err());
        record["containers"]["adp"][0]["providerMetadata"]["orgId"] = json!("other");
        assert!(run(&record)["decision"].is_null());
        assert_eq!(TABLE.lines().count(), 36);
        assert_eq!(
            TABLE
                .lines()
                .map(|r| r.rsplit_once('\t').unwrap().0)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            36
        );
    }
}
