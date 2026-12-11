//! Supplemental, artifact-scoped binary signatures. These never supply package selectors.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use cyclonedx_bom::models::component::Component;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::discovery::{isolated_command, run_bounded, stage_verified_provider};

pub const PROVIDER: &str = "cve-binary-tool";
const VERSION: &str = "3.4";
const PROPERTY: &str = "ase:binary-identification:v1";
const MAX_CANDIDATES: usize = 4096;
const MAX_SIGNATURE_INPUT_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    CandidatesReported,
    NoSignaturesReported,
    UnsupportedFormat,
    InputLimitExceeded,
    ProviderUnavailable,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    provider: String,
    expected_provider_version: String,
    provider_version: Option<String>,
    launcher_sha256: String,
    artifact_sha256: String,
    status: Status,
    covered_checkers: Option<usize>,
    unavailable_checkers: Vec<String>,
    candidates: Vec<Candidate>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Confidence {
    SignatureCandidate,
    AmbiguousSignature,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    signature: Signature,
    confidence: Confidence,
}

#[derive(Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    checker: String,
    vendor: String,
    product: String,
    version: Option<String>,
    basis: Basis,
}

#[derive(Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Basis {
    FilenameHint,
    EmbeddedSignature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderOutput {
    version: String,
    covered_checkers: usize,
    unavailable_checkers: Vec<String>,
    signatures: Vec<Signature>,
}

fn bounded_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 180 && !label.chars().any(char::is_control)
}

impl Signature {
    fn valid(&self) -> bool {
        [&self.checker, &self.vendor, &self.product]
            .into_iter()
            .all(|label| bounded_label(label))
            && self.version.as_deref().is_none_or(|version| {
                bounded_label(version) && !matches!(version, "UNKNOWN" | "NOASSERTION" | "NONE")
            })
    }
}

fn valid_checkers(covered: usize, unavailable: &[String]) -> bool {
    (1..=2048).contains(&covered)
        && unavailable.len() <= 2048 - covered
        && unavailable.iter().all(|name| bounded_label(name))
        && unavailable.iter().collect::<BTreeSet<_>>().len() == unavailable.len()
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn normalize(signatures: Vec<Signature>) -> Vec<Candidate> {
    let signatures: BTreeSet<_> = signatures.into_iter().collect();
    let mut checker_labels = BTreeMap::<_, BTreeSet<_>>::new();
    let mut versions = BTreeMap::<_, BTreeSet<_>>::new();
    for candidate in &signatures {
        checker_labels
            .entry(candidate.checker.as_str())
            .or_default()
            .insert((candidate.vendor.as_str(), candidate.product.as_str()));
        if let Some(version) = candidate.version.as_deref() {
            versions
                .entry((candidate.vendor.as_str(), candidate.product.as_str()))
                .or_default()
                .insert(version);
        }
    }
    // A checker can suggest alternative vendor/product labels. Multiple
    // versions for one label are also ambiguous at the enclosing file scope.
    let ambiguous: Vec<_> = signatures
        .iter()
        .map(|candidate| {
            checker_labels[candidate.checker.as_str()].len() > 1
                || versions
                    .get(&(candidate.vendor.as_str(), candidate.product.as_str()))
                    .is_some_and(|versions| versions.len() > 1)
        })
        .collect();
    signatures
        .into_iter()
        .zip(ambiguous)
        .map(|(signature, ambiguous)| Candidate {
            signature,
            confidence: if ambiguous {
                Confidence::AmbiguousSignature
            } else {
                Confidence::SignatureCandidate
            },
        })
        .collect()
}

pub fn from_subject(component: &Component) -> Option<Report> {
    if component.component_type.to_string() != "file" {
        return None;
    }
    let mut properties = component
        .properties
        .as_ref()?
        .0
        .iter()
        .filter(|property| property.name == PROPERTY);
    let report: Report = serde_json::from_str(properties.next()?.value.as_ref()).ok()?;
    let version = component.version.as_ref()?.to_string();
    if properties.next().is_some()
        || report.provider != PROVIDER
        || report.expected_provider_version != VERSION
        || report.candidates.len() > MAX_CANDIDATES
        || !report
            .candidates
            .iter()
            .all(|candidate| candidate.signature.valid())
        || !valid_digest(&report.launcher_sha256)
        || !valid_digest(&report.artifact_sha256)
        || version.strip_prefix("sha256:")? != report.artifact_sha256
    {
        return None;
    }
    let valid_coverage = report.provider_version.as_deref() == Some(VERSION)
        && report
            .covered_checkers
            .is_some_and(|count| valid_checkers(count, &report.unavailable_checkers));
    let valid_status = match report.status {
        Status::CandidatesReported => valid_coverage && !report.candidates.is_empty(),
        Status::NoSignaturesReported => valid_coverage && report.candidates.is_empty(),
        Status::UnsupportedFormat | Status::InputLimitExceeded | Status::ProviderUnavailable => {
            report.provider_version.is_none()
                && report.covered_checkers.is_none()
                && report.unavailable_checkers.is_empty()
                && report.candidates.is_empty()
        }
    };
    valid_status.then(|| Report {
        candidates: normalize(
            report
                .candidates
                .into_iter()
                .map(|candidate| candidate.signature)
                .collect(),
        ),
        ..report
    })
}

async fn run_signatures(
    artifact: &Path,
    working: &Path,
    launcher: &Path,
    expected: &str,
) -> Result<ProviderOutput> {
    let executable = stage_verified_provider(launcher, expected, working, PROVIDER)?;
    let mut command = isolated_command(&executable, working);
    command.arg(artifact);
    let output = run_bounded(&mut command, Duration::from_secs(120), PROVIDER).await?;
    let result: ProviderOutput =
        serde_json::from_slice(&output).context("invalid binary checker result")?;
    ensure!(
        result.version == VERSION
            && valid_checkers(result.covered_checkers, &result.unavailable_checkers)
            && result.signatures.len() <= MAX_CANDIDATES
            && result.signatures.iter().all(Signature::valid),
        "unexpected binary checker result"
    );
    Ok(result)
}

pub async fn supplement(
    raw: Vec<u8>,
    artifact: &Path,
    working: &Path,
    launcher: &Path,
    launcher_sha256: &str,
) -> Result<Vec<u8>> {
    ensure!(
        valid_digest(launcher_sha256),
        "invalid binary checker launcher SHA-256"
    );
    let mut document: Value = serde_json::from_slice(&raw).context("invalid Syft report")?;
    let subject = document
        .pointer_mut("/metadata/component")
        .and_then(Value::as_object_mut)
        .context("Syft file report is missing its subject")?;
    let artifact = artifact.to_owned();
    let input = artifact.clone();
    let (artifact_sha256, is_elf, size) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut file = File::open(input)?;
        let mut head = [0; 4];
        let length = file.read(&mut head)?;
        let mut hash = Sha256::new();
        hash.update(&head[..length]);
        let size = length as u64 + io::copy(&mut file, &mut hash)?;
        Ok((
            format!("{:x}", hash.finalize()),
            length == 4 && head == *b"\x7fELF",
            size,
        ))
    })
    .await??;
    let binding = format!("sha256:{artifact_sha256}");
    ensure!(
        subject.get("type").and_then(Value::as_str) == Some("file")
            && subject.get("version").and_then(Value::as_str) == Some(binding.as_str()),
        "Syft file report does not bind to the staged artifact SHA-256"
    );
    let mut report = Report {
        provider: PROVIDER.into(),
        expected_provider_version: VERSION.into(),
        provider_version: None,
        launcher_sha256: launcher_sha256.to_ascii_lowercase(),
        artifact_sha256,
        status: Status::UnsupportedFormat,
        covered_checkers: None,
        unavailable_checkers: Vec::new(),
        candidates: Vec::new(),
    };
    if is_elf && size > MAX_SIGNATURE_INPUT_BYTES {
        report.status = Status::InputLimitExceeded;
    } else if is_elf {
        // Reject an incorrect executable pin before launch even when the other
        // provider recognizes the artifact.
        match run_signatures(&artifact, working, launcher, launcher_sha256).await {
            Ok(output) => {
                report.provider_version = Some(output.version);
                report.covered_checkers = Some(output.covered_checkers);
                report.unavailable_checkers = output.unavailable_checkers;
                report.candidates = normalize(output.signatures);
                report.status = if report.candidates.is_empty() {
                    Status::NoSignaturesReported
                } else {
                    Status::CandidatesReported
                };
            }
            Err(_) => report.status = Status::ProviderUnavailable,
        }
    }
    let properties = subject
        .entry("properties")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .context("invalid Syft file report properties")?;
    ensure!(
        properties
            .iter()
            .all(|property| property["name"] != PROPERTY),
        "Syft file report included a reserved binary evidence property"
    );
    properties.push(json!({"name": PROPERTY, "value": serde_json::to_string(&report)?}));
    let output = serde_json::to_vec(&document)?;
    ensure!(
        output.len() <= crate::MAX_SBOM_BYTES,
        "enriched file report is too large"
    );
    Ok(output)
}
