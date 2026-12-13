use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::java_reachability::{
    Artifact, Selector, digest_valid, inventory_identifies, read_signed, selected,
};
use crate::store::{advisory::AdvisoryStore, java_reachability as storage};

#[derive(Subcommand)]
pub enum Command {
    /// Import an analysis signed by the trusted deployment observer and mapped by the publisher.
    Record(Box<Record>),
    Show {
        #[arg(long)]
        target: i64,
        #[command(flatten)]
        selector: Selector,
    },
}

#[derive(Args)]
pub struct Record {
    #[arg(long)]
    target: i64,
    #[arg(long)]
    observation: i64,
    #[arg(long)]
    attestation: PathBuf,
    #[arg(long)]
    attestation_signature: PathBuf,
    #[arg(long)]
    observer_key: String,
    #[arg(long)]
    mapping: PathBuf,
    #[arg(long)]
    mapping_signature: PathBuf,
    #[arg(long)]
    publisher_key: String,
    #[arg(long)]
    application: PathBuf,
    #[arg(long)]
    library: PathBuf,
    #[arg(long)]
    report: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Analysis {
    provider: String,
    provider_version: String,
    invocation: Vec<String>,
    entrypoint: String,
    symbol: String,
    status: String,
    path: Vec<String>,
    scope: String,
    report_sha256: String,
    application_sha256: String,
    library_sha256: String,
    purl: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    schema: String,
    application_purl: String,
    source_repository: String,
    source_revision: String,
    target: i64,
    observation: i64,
    inventory_sha256: String,
    analysis: Analysis,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    schema: String,
    authority: String,
    release_role: String,
    advisory: String,
    advisory_reference: String,
    purl: String,
    library_sha256: String,
    symbol: String,
}

const ECOSYSTEMS: &[&str] = &["golang", "cargo", "npm", "pypi", "composer", "nuget", "gem"];

fn canonical_purl(value: &str, library: bool) -> Result<packageurl::PackageUrl<'static>> {
    let parsed =
        crate::inventory::usable_purl(Some(value), None, false).map_err(anyhow::Error::msg)?;
    ensure!(
        value.len() <= 2048
            && parsed.to_string() == value
            && parsed.qualifiers().is_empty()
            && parsed.subpath().is_none()
            && (!library || ECOSYSTEMS.contains(&parsed.ty())),
        "expected an exact canonical package URL in the supported scope"
    );
    if library {
        let version = parsed.version().context("missing release version")?;
        let exact = match parsed.ty() {
            "cargo" | "npm" => semver::Version::parse(version).is_ok(),
            "golang" => version
                .strip_prefix('v')
                .is_some_and(|v| semver::Version::parse(v).is_ok()),
            "pypi" => version.parse::<pep440_rs::Version>().is_ok(),
            _ => {
                let v = version.strip_prefix('v').unwrap_or(version);
                v.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
                    && !v.split('.').any(|part| part.eq_ignore_ascii_case("x"))
            }
        };
        ensure!(exact, "expected an exact released library version");
    }
    Ok(parsed)
}

fn label(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
}

fn verify_bytes(path: &Path, expected: &str) -> Result<()> {
    let bytes = crate::input::read_limited(path, 256 * 1024 * 1024)?;
    ensure!(
        !bytes.is_empty() && format!("{:x}", Sha256::digest(&bytes)) == expected,
        "staged bytes differ from the signed digest"
    );
    Ok(())
}

impl Analysis {
    fn validate(&self) -> Result<&'static str> {
        let package = canonical_purl(&self.purl, true)?;
        let expected_provider = match package.ty() {
            "golang" | "cargo" => "callgrind",
            "nuget" => "mono-trace",
            "npm" => "node-v8-cpu-profiler",
            "pypi" => "cpython-sys.setprofile",
            "composer" => "phpdbg",
            "gem" => "ruby-tracepoint",
            _ => anyhow::bail!("unsupported function analysis ecosystem"),
        };
        ensure!(
            self.provider == expected_provider,
            "provider does not analyze this ecosystem"
        );
        ensure!(
            [
                &self.provider,
                &self.provider_version,
                &self.entrypoint,
                &self.symbol,
                &self.scope
            ]
            .into_iter()
            .all(|v| label(v))
                && (1..=128).contains(&self.invocation.len())
                && self.invocation.iter().all(|v| label(v))
                && [
                    &self.report_sha256,
                    &self.application_sha256,
                    &self.library_sha256
                ]
                .into_iter()
                .all(|v| digest_valid(v)),
            "incomplete provider or artifact identity"
        );
        match self.status.as_str() {
            "observed" => {
                ensure!(
                    (2..=256).contains(&self.path.len())
                        && self.path.iter().all(|v| label(v))
                        && self.path.first() == Some(&self.entrypoint)
                        && self.path.last() == Some(&self.symbol),
                    "function path must connect the selected entrypoint to the mapped symbol"
                );
                Ok("reachable")
            }
            "unknown" | "unsupported" if self.path.is_empty() => Ok(if self.status == "unknown" {
                "unknown"
            } else {
                "unsupported"
            }),
            _ => anyhow::bail!("unsupported function analysis outcome"),
        }
    }
}

async fn record(store: AdvisoryStore<'_>, input: Record) -> Result<Value> {
    let snapshot = selected(store, input.target)
        .await?
        .context("current inventory is not deployed")?;
    let (att, observation_proof): (Attestation, _) = read_signed(
        &input.attestation,
        &input.attestation_signature,
        &input.observer_key,
    )
    .context("observer signature or attestation invalid")?;
    let (mapping, mapping_proof): (Mapping, _) = read_signed(
        &input.mapping,
        &input.mapping_signature,
        &input.publisher_key,
    )
    .context("publisher signature or mapping invalid")?;
    ensure!(
        observation_proof["signer_sha256"] != mapping_proof["signer_sha256"],
        "observer and attribution require distinct pinned keys"
    );
    let a = &att.analysis;
    let status = a.validate()?;
    let selector = Selector {
        advisory: mapping.advisory,
        purl: mapping.purl,
    };
    selector.validate_advisory()?;
    canonical_purl(&att.application_purl, false)?;
    ensure!(
        att.schema == "ase.function-observation.v1"
            && att.target == input.target
            && att.observation == input.observation
            && att.observation == snapshot.provenance.id
            && att.inventory_sha256 == snapshot.digest,
        "attestation does not identify the selected deployment"
    );
    ensure!(
        mapping.schema == "ase.advisory-function.v1"
            && matches!(mapping.release_role.as_str(), "affected" | "patched")
            && matches!(
                mapping.authority.as_str(),
                "development_review" | "publisher"
            )
            && label(&mapping.advisory_reference)
            && mapping.library_sha256 == a.library_sha256
            && selector.purl == a.purl
            && mapping.symbol == a.symbol,
        "attribution does not identify the analyzed function and artifact"
    );
    ensure!(
        label(&att.source_repository)
            && reqwest::Url::parse(&att.source_repository).is_ok_and(|url| ((url.scheme()
                == "https"
                && url.host().is_some())
                || (url.scheme() == "file" && url.host().is_none() && url.to_file_path().is_ok()))
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none())
            && [40, 64].contains(&att.source_revision.len())
            && att.source_revision.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid source lineage"
    );
    let app = Artifact {
        purl: att.application_purl,
        sha256: a.application_sha256.clone(),
    };
    let lib = Artifact {
        purl: a.purl.clone(),
        sha256: a.library_sha256.clone(),
    };
    ensure!(
        app.purl != lib.purl,
        "application and library identities coincide"
    );
    let inventory = crate::parse_inventory(&store.inventory_for_snapshot(snapshot.id).await?)?;
    let mut components = inventory
        .components
        .iter()
        .filter(|c| c.purl.as_ref() == Some(&lib.purl));
    ensure!(
        inventory
            .subject
            .as_ref()
            .is_some_and(|c| inventory_identifies(c, &app))
            && components
                .next()
                .is_some_and(|c| inventory_identifies(c, &lib))
            && components.next().is_none(),
        "artifacts do not identify the selected deployed inventory subject and component"
    );
    verify_bytes(&input.application, &app.sha256)?;
    verify_bytes(&input.library, &lib.sha256)?;
    verify_bytes(&input.report, &a.report_sha256)?;
    let report = json!({
        "target":input.target,"observation":att.observation,"snapshot":snapshot.id,"inventory_sha256":snapshot.digest,
        "advisory":selector.advisory,"purl":selector.purl,"advisory_reference":mapping.advisory_reference,
        "applicability":"signed_function_mapping","mapping_authority":mapping.authority,"release_role":mapping.release_role,"analysis":a,"application":app,"library":lib,
        "observer_signature":observation_proof,"mapping_signature":mapping_proof,
        "function_reachability":{"status":status,"provider_outcome":a.status,"scope":a.scope,"path":a.path}
    });
    let id = storage::record(store, &snapshot, &selector, &report).await?;
    Ok(json!({"evidence_id":id,"report":report}))
}

pub async fn show(store: AdvisoryStore<'_>, target: i64, selector: &Selector) -> Result<Value> {
    selector.validate_advisory()?;
    let package = canonical_purl(&selector.purl, false)?;
    if package.ty() == "maven" {
        return crate::java_reachability::show(store, target, selector).await;
    }
    if !ECOSYSTEMS.contains(&package.ty()) {
        ensure!(target > 0, "expected a positive target ID");
        return Ok(
            json!({"target":target,"advisory":selector.advisory,"purl":selector.purl,
            "function_reachability":{"status":"unsupported","reason":"no_function_provider_for_ecosystem"}}),
        );
    }
    canonical_purl(&selector.purl, true)?;
    let snapshot = selected(store, target).await?;
    if let Some(snapshot) = &snapshot
        && let Some(receipt) =
            storage::selected(store, snapshot.provenance.id, selector, None).await?
    {
        return Ok(receipt);
    }
    Ok(
        json!({"target":target,"advisory":selector.advisory,"purl":selector.purl,
        "observation":snapshot.map(|s| s.provenance.id),"function_reachability":{"status":"unknown","reason":"no_matching_deployed_evidence"}}),
    )
}

pub(crate) async fn for_policy<'a>(
    store: AdvisoryStore<'_>,
    observation: i64,
    id: i64,
    advisory_ids: impl IntoIterator<Item = &'a str>,
    purl: &str,
) -> Result<Option<Value>> {
    if canonical_purl(purl, true).is_ok() {
        for advisory in advisory_ids {
            let selector = Selector {
                advisory: advisory.to_owned(),
                purl: purl.to_owned(),
            };
            if let Some(receipt) =
                storage::selected(store, observation, &selector, Some(id)).await?
                && receipt["report"]["applicability"] == "signed_function_mapping"
                && receipt["report"]["release_role"] == "affected"
            {
                return Ok(Some(receipt));
            }
        }
    }
    Ok(None)
}

pub async fn execute(store: AdvisoryStore<'_>, command: Command) -> Result<Value> {
    match command {
        Command::Record(input) => record(store, *input).await,
        Command::Show { target, selector } => show(store, target, &selector).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_named_provider_and_a_complete_observed_path_can_promote_reachability() {
        let mut analysis = Analysis {
            provider: "callgrind".into(),
            provider_version: "3.22.0".into(),
            invocation: vec!["valgrind".into()],
            entrypoint: "app::main".into(),
            symbol: "lib::called".into(),
            status: "observed".into(),
            path: vec!["app::main".into(), "lib::called".into()],
            scope: "controlled run".into(),
            report_sha256: "1".repeat(64),
            application_sha256: "2".repeat(64),
            library_sha256: "3".repeat(64),
            purl: "pkg:cargo/lib@1.0.0".into(),
        };
        assert_eq!(analysis.validate().unwrap(), "reachable");
        analysis.path.reverse();
        assert!(analysis.validate().is_err());
        analysis.path.clear();
        assert!(analysis.validate().is_err());
        for status in ["unknown", "unsupported"] {
            analysis.status = status.into();
            assert_eq!(analysis.validate().unwrap(), status);
        }
        analysis.provider = "osv-scanner".into();
        assert!(analysis.validate().is_err());
    }

    #[test]
    fn package_selectors_require_exact_release_coordinates() {
        for purl in [
            "pkg:npm/lib@latest",
            "pkg:nuget/lib@1.x",
            "pkg:npm/lib",
            "pkg:golang/example.org/lib@main",
        ] {
            assert!(canonical_purl(purl, true).is_err());
        }
        assert!(canonical_purl("pkg:pypi/lib@1.0rc1", true).is_ok());
    }
}
