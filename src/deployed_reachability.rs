//! Shared identity and deployment checks for signed reachability evidence.
use crate::inventory::{Component, Inventory};
use crate::store::{Snapshot, advisory::AdvisoryStore, java_reachability as storage};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Args, Deserialize)]
pub struct Selector {
    #[arg(long)]
    pub(crate) advisory: String,
    #[arg(long)]
    pub(crate) purl: String,
}

impl Selector {
    pub(crate) fn validate_advisory(&self) -> Result<()> {
        ensure!(
            (1..=128).contains(&self.advisory.len())
                && self
                    .advisory
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
            "expected an exact advisory identifier"
        );
        Ok(())
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        selector_digest(&self.advisory, &self.purl)
    }
}

pub(crate) fn selector_digest(advisory: &str, purl: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(advisory);
    hash.update([0]);
    hash.update(purl);
    hash.finalize().into()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Artifact {
    pub(crate) purl: String,
    pub(crate) sha256: String,
}

pub(crate) fn digest_valid(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn read_signed<T: serde::de::DeserializeOwned>(
    document: &Path,
    signature: &Path,
    pinned_key: &str,
) -> Result<(T, Value)> {
    let bytes = crate::input::read_limited(document, 128 * 1024)?;
    let signature = crate::input::read_limited(signature, 64)?;
    let signer = crate::vex::authenticate(&bytes, pinned_key, &signature)
        .context("could not verify signed reachability evidence")?;
    Ok((
        serde_json::from_slice(&bytes)?,
        json!({
            "signer_sha256":signer,
            "public_key":pinned_key.to_ascii_lowercase(),
            "signature_hex":signature.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "document_sha256":format!("{:x}", Sha256::digest(&bytes)),
            "document":std::str::from_utf8(&bytes)?,

        }),
    ))
}

fn inventory_identifies(component: &Component, artifact: &Artifact) -> bool {
    if component.purl.as_deref() != Some(artifact.purl.as_str()) {
        return false;
    }
    let mut sha256 = component
        .hashes
        .iter()
        .filter(|h| h.algorithm.eq_ignore_ascii_case("SHA-256"));
    sha256
        .next()
        .is_some_and(|h| h.value.eq_ignore_ascii_case(&artifact.sha256))
        && sha256.next().is_none()
}

pub(crate) async fn selected(store: AdvisoryStore<'_>, target: i64) -> Result<Option<Snapshot>> {
    ensure!(target > 0, "expected a positive target ID");
    Ok(store
        .current_snapshot(target)
        .await?
        .filter(|snapshot| snapshot.provenance.context == "deployed"))
}

pub(crate) fn verify_inventory(
    inventory: &Inventory,
    application: &Artifact,
    libraries: &[Artifact],
) -> Result<()> {
    ensure!(
        inventory
            .subject
            .as_ref()
            .is_some_and(|subject| inventory_identifies(subject, application)),
        "signed application artifact does not match the selected deployed inventory subject"
    );
    for library in libraries {
        let mut candidates = inventory
            .components
            .iter()
            .filter(|component| component.purl.as_ref() == Some(&library.purl));
        ensure!(
            candidates
                .next()
                .is_some_and(|component| inventory_identifies(component, library))
                && candidates.next().is_none(),
            "signed runtime library does not match an unambiguous deployed inventory component"
        );
    }

    Ok(())
}

pub(crate) async fn show_selected(
    store: AdvisoryStore<'_>,
    target: i64,
    selector: &Selector,
) -> Result<Value> {
    let snapshot = selected(store, target).await?;
    let persisted = if let Some(snapshot) = &snapshot {
        storage::latest(store, snapshot.provenance.id, selector).await?
    } else {
        None
    };
    Ok(persisted.unwrap_or_else(|| {
        json!({
            "target":target, "advisory":selector.advisory, "purl":selector.purl,
            "observation":snapshot.map(|current| current.provenance.id),
            "function_reachability":{"status":"unknown","reason":"no_matching_deployed_evidence"}
        })
    }))
}
