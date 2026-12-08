use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::Args;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::inventory::{Component, Inventory};

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    pub target: i64,
    /// Locally supplied CycloneDX VEX document.
    #[arg(long)]
    pub document: PathBuf,
    /// Exact advisory identifier from the VEX document.
    #[arg(long)]
    pub advisory: String,
    /// Trusted publisher's raw Ed25519 public key (64 hex digits).
    #[arg(long, requires = "signature")]
    pub trusted_key: Option<String>,
    /// Raw detached Ed25519 signature over the exact document bytes.
    #[arg(long, requires = "trusted_key")]
    pub signature: Option<PathBuf>,
}

pub fn authenticate(document: &[u8], trusted_key: &str, signature: &[u8]) -> Result<String> {
    ensure!(
        trusted_key.len() == 64 && trusted_key.bytes().all(|b| b.is_ascii_hexdigit()),
        "trusted Ed25519 public key must contain 64 hex digits"
    );
    let mut key = [0u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&trusted_key[index * 2..index * 2 + 2], 16)?;
    }
    UnparsedPublicKey::new(&ED25519, key)
        .verify(document, signature)
        .ok()
        .context("VEX document signature verification failed")?;
    Ok(format!("{:x}", Sha256::digest(key)))
}

#[derive(Deserialize)]
struct Statements {
    #[serde(default)]
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Deserialize)]
struct Vulnerability {
    id: Option<String>,
    analysis: Option<Analysis>,
    rejected: Option<String>,
    #[serde(default)]
    affects: Vec<Affected>,
}

#[derive(Deserialize)]
struct Analysis {
    state: Option<String>,
    justification: Option<String>,
    detail: Option<String>,
    #[serde(rename = "lastUpdated")]
    last_updated: Option<String>,
}

#[derive(Deserialize)]
struct Affected {
    #[serde(rename = "ref")]
    reference: String,
    versions: Option<Vec<Value>>,
}

fn identities(inventory: &Inventory) -> impl Iterator<Item = &Component> {
    inventory.subject.iter().chain(&inventory.components)
}

pub fn evaluate(inventory: &Inventory, raw: &[u8], advisory: &str) -> Result<Value> {
    ensure!(!advisory.trim().is_empty(), "select an advisory identifier");
    let declared = crate::inventory::parse_cyclonedx(raw)?;
    let statements: Statements = serde_json::from_slice(raw)?;
    let targets = identities(inventory)
        .filter_map(|c| c.purl.as_deref())
        .collect::<BTreeSet<_>>();
    let references = identities(&declared)
        .filter_map(|c| Some((c.bom_ref.as_deref()?, c.purl.as_deref()?)))
        .collect::<BTreeMap<_, _>>();
    let subject = inventory.subject.as_ref().and_then(|c| c.purl.as_deref());
    let claimed_subject = declared.subject.as_ref().and_then(|c| c.purl.as_deref());
    let context_matches =
        declared.subject.is_none() || (subject.is_some() && subject == claimed_subject);
    let mut evidence = Vec::new();
    for statement in statements
        .vulnerabilities
        .iter()
        .filter(|v| v.id.as_deref() == Some(advisory))
    {
        let Some(analysis) = &statement.analysis else {
            continue;
        };
        let known_state = matches!(
            analysis.state.as_deref(),
            Some(
                "resolved"
                    | "resolved_with_pedigree"
                    | "exploitable"
                    | "in_triage"
                    | "false_positive"
                    | "not_affected"
            )
        );
        let mut affected_packages = Vec::new();
        for affected in &statement.affects {
            let purl = references.get(affected.reference.as_str()).copied();
            let matching = if statement.rejected.is_some() {
                "rejected_statement"
            } else if !context_matches {
                "product_context_unconfirmed"
            } else if affected.versions.is_some() {
                "unassessed_version_constraint"
            } else if let Some(package) = purl {
                if !targets.contains(package) {
                    "package_not_in_selection"
                } else if known_state {
                    "package_identity_match"
                } else {
                    "unknown_state"
                }
            } else {
                "unknown_target"
            };
            affected_packages.push(json!({"match":matching,"ref":affected.reference}));
        }
        evidence.push(json!({"affects":affected_packages, "target_specified":!statement.affects.is_empty(),
            "rejected":statement.rejected, "state":analysis.state, "justification":analysis.justification,
            "detail":analysis.detail, "last_updated":analysis.last_updated}));
    }
    Ok(
        json!({"advisory":advisory,"document_sha256":format!("{:x}",Sha256::digest(raw)),
        "serial_number":declared.serial_number, "document_version":declared.document_version,
        "timestamp":declared.timestamp,"document_subject":claimed_subject,"selected_subject":subject,
        "authority":"operator_supplied_unverified","package_references":references,"statements":evidence}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_is_bound_to_document_and_trust_anchor() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[17; 32]).unwrap();
        let public_key = signer
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let sig = signer.sign(b"document");
        assert!(authenticate(b"document", &public_key, sig.as_ref()).is_ok());
        assert!(authenticate(b"altered", &public_key, sig.as_ref()).is_err());
        assert!(authenticate(b"document", &"01".repeat(32), sig.as_ref()).is_err());
        assert!(authenticate(b"document", &"é".repeat(32), sig.as_ref()).is_err());
    }

    #[test]
    fn requires_exact_component_identity_and_product_context() {
        let mut bom = json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "metadata":{"component":{"type":"application","name":"app","bom-ref":"app","purl":"pkg:cargo/app@1"}},
            "components":[{"type":"library","name":"dep","bom-ref":"dep","purl":"pkg:cargo/dep@1"}],
            "vulnerabilities":[{"id":"ADV-1","analysis":{"state":"not_affected","justification":"code_not_reachable"},"affects":[{"ref":"dep"}]}]});
        let selected = crate::inventory::parse_cyclonedx(bom.to_string().as_bytes()).unwrap();
        let classify = |b: &Value| {
            evaluate(&selected, b.to_string().as_bytes(), "ADV-1").unwrap()["statements"][0]["affects"][0]["match"].clone()
        };
        assert_eq!(classify(&bom), "package_identity_match");
        let mut constrained = bom.clone();
        constrained["vulnerabilities"][0]["affects"][0]["versions"] =
            json!([{"version":"1","status":"affected"}]);
        assert_eq!(classify(&constrained), "unassessed_version_constraint");
        constrained["vulnerabilities"][0]["rejected"] = json!("2026-12-01T00:00:00Z");
        assert_eq!(classify(&constrained), "rejected_statement");
        bom["components"][0]["purl"] = json!("pkg:cargo/dep@2");
        assert_eq!(classify(&bom), "package_not_in_selection");
        bom["metadata"]["component"]["purl"] = json!("pkg:cargo/another@1");
        assert_eq!(classify(&bom), "product_context_unconfirmed");
    }
}
