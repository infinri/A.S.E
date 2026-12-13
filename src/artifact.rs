use std::fs;
use std::io::{Read, copy};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Args;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::discovery::{isolated_command, stage_verified_provider};
use crate::input::read_limited;

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    artifact: PathBuf,
    #[arg(long)]
    checksum_manifest: PathBuf,
    #[command(flatten)]
    trust: Trust,
}

#[derive(Args)]
pub struct ProvenanceOptions {
    #[arg(long)]
    artifact: PathBuf,
    #[arg(long)]
    builder: String,
    #[arg(long)]
    source_repository: String,
    #[arg(long)]
    revision: String,
    #[command(flatten)]
    trust: Trust,
}

#[derive(Args)]
pub(crate) struct Trust {
    #[arg(long)]
    bundle: PathBuf,
    /// Independently authenticated Sigstore trusted_root.json.
    #[arg(long)]
    trusted_root: PathBuf,
    #[arg(long)]
    certificate_identity: String,
    #[arg(long)]
    certificate_issuer: String,
    /// Optional exact GitHub Actions workflow commit claim.
    #[arg(long)]
    workflow_commit: Option<String>,
    /// Absolute path to the trusted Cosign executable.
    #[arg(long)]
    cosign: PathBuf,
    #[arg(long)]
    cosign_sha256: String,
}

fn checksum<'a>(manifest: &'a [u8], filename: &str) -> Result<&'a str> {
    let mut expected = None;
    for row in std::str::from_utf8(manifest)?.lines() {
        let (hash, entry) = row.split_once(' ').context("invalid checksum entry")?;
        ensure!(
            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid SHA-256 entry"
        );
        let name = entry
            .strip_prefix(' ')
            .or_else(|| entry.strip_prefix('*'))
            .context("expected a sha256sum manifest")?;
        if name == filename {
            ensure!(
                expected.is_none(),
                "duplicate artifact name in checksum manifest"
            );
            expected = Some(hash);
        }
    }
    expected.context("artifact basename absent from signed checksum manifest")
}

pub(crate) async fn verify(
    options: &Trust,
    dir: &Path,
    command: &str,
    arguments: &[&str],
) -> Result<(Vec<u8>, Value)> {
    ensure!(
        !options.certificate_identity.trim().is_empty()
            && !options.certificate_issuer.trim().is_empty(),
        "supply exact certificate identity and issuer"
    );
    if let Some(commit) = &options.workflow_commit {
        ensure!(
            commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected full workflow commit SHA-1"
        );
    }
    let executable =
        stage_verified_provider(&options.cosign, &options.cosign_sha256, dir, "cosign")?;
    let bundle = read_limited(&options.bundle, 4 * 1024 * 1024)?;
    let root = read_limited(&options.trusted_root, 1024 * 1024)?;
    fs::write(dir.join("bundle.json"), &bundle)?;
    fs::write(dir.join("root.json"), &root)?;
    let mut cmd = isolated_command(&executable, dir);
    cmd.args([
        command,
        "--trusted-root",
        "root.json",
        "--bundle",
        "bundle.json",
        "--certificate-identity",
        &options.certificate_identity,
        "--certificate-oidc-issuer",
        &options.certificate_issuer,
    ]);
    if let Some(commit) = &options.workflow_commit {
        cmd.args(["--certificate-github-workflow-sha", commit]);
    }
    cmd.args(arguments)
        .stderr(Stdio::null())
        .stdout(Stdio::null());
    let status = tokio::time::timeout(Duration::from_secs(60), cmd.status())
        .await
        .context("Cosign verification timed out")??;
    ensure!(
        status.success(),
        "Cosign rejected the signature, trust material or signer policy"
    );

    let receipt = json!({"certificate_identity":options.certificate_identity,"certificate_issuer":options.certificate_issuer,
        "workflow_commit":options.workflow_commit,"cosign_sha256":options.cosign_sha256,
        "bundle_sha256":format!("{:x}",Sha256::digest(&bundle)),
        "trusted_root_sha256":format!("{:x}",Sha256::digest(&root))});
    Ok((bundle, receipt))
}

fn artifact_digest(path: &Path) -> Result<String> {
    let limit = 1u64 << 30;
    ensure!(path.is_file(), "expected regular artifact file");
    let artifact = fs::File::open(path)?;
    let metadata = artifact.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "expected regular artifact up to 1 GiB"
    );
    let mut hash = Sha256::new();
    ensure!(
        copy(&mut artifact.take(limit + 1), &mut hash)? <= limit,
        "artifact exceeds 1 GiB"
    );
    Ok(format!("{:x}", hash.finalize()))
}

pub async fn run(options: Options) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let manifest = read_limited(&options.checksum_manifest, 4 * 1024 * 1024)?;
    fs::write(dir.join("checksums.txt"), &manifest)?;
    let (_, mut receipt) = verify(&options.trust, dir, "verify-blob", &["checksums.txt"]).await?;
    let filename = options
        .artifact
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid artifact basename")?;
    let expected = checksum(&manifest, filename)?;
    let actual = artifact_digest(&options.artifact)?;
    ensure!(
        actual.eq_ignore_ascii_case(expected),
        "artifact bytes differ from the signed checksum"
    );
    receipt["status"] = json!("verified");
    receipt["artifact"] = json!(filename);
    receipt["artifact_sha256"] = json!(actual);
    receipt["manifest_sha256"] = json!(format!("{:x}", Sha256::digest(&manifest)));
    crate::print_json(&receipt)
}

fn workflow_source(
    statement: &Value,
    builder: &str,
    repository: &str,
    revision: &str,
) -> (&'static str, &'static str) {
    let predicate = &statement["predicate"];
    let def = &predicate["buildDefinition"];
    if statement["_type"] != "https://in-toto.io/Statement/v1"
        || statement["predicateType"] != "https://slsa.dev/provenance/v1"
        || def["buildType"] != "https://actions.github.io/buildtypes/workflow/v1"
    {
        return ("unknown", "unsupported_statement_or_build_type");
    }
    let workflow = &def["externalParameters"]["workflow"];
    let (Some(observed_builder), Some(observed_repo), Some(reference)) = (
        predicate["runDetails"]["builder"]["id"]
            .as_str()
            .filter(|s| !s.is_empty()),
        workflow["repository"].as_str().filter(|s| !s.is_empty()),
        workflow["ref"].as_str().filter(|s| !s.is_empty()),
    ) else {
        return ("unknown", "incomplete_workflow_claims");
    };
    if observed_builder != builder || observed_repo != repository {
        return ("mismatch", "builder_or_workflow_repository_mismatch");
    }
    let uri = format!("git+{repository}@{reference}");
    let mut sources = def["resolvedDependencies"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| d["uri"] == uri);
    let Some(source) = sources.next() else {
        return ("unknown", "workflow_dependency_absent");
    };
    let Some(commit) = source["digest"]["gitCommit"]
        .as_str()
        .filter(|s| !s.is_empty())
    else {
        return ("unknown", "workflow_revision_absent");
    };
    if sources.next().is_some() {
        return ("unknown", "ambiguous_workflow_dependency");
    }
    if commit != revision {
        return ("mismatch", "workflow_revision_mismatch");
    }
    ("verified", "builder_and_workflow_source_match")
}

pub async fn provenance(options: ProvenanceOptions) -> Result<()> {
    ensure!(
        !options.builder.trim().is_empty()
            && !options.source_repository.trim().is_empty()
            && [40, 64].contains(&options.revision.len())
            && options.revision.bytes().all(|c| c.is_ascii_hexdigit()),
        "supply the builder ID, repository URI and full Git revision"
    );
    let actual = artifact_digest(&options.artifact)?;
    let temp = tempfile::tempdir()?;
    let (bundle, mut receipt) = verify(
        &options.trust,
        temp.path(),
        "verify-blob-attestation",
        &[
            "--type",
            "slsaprovenance1",
            "--digestAlg",
            "sha256",
            "--digest",
            &actual,
        ],
    )
    .await?;
    let bundle: Value = serde_json::from_slice(&bundle)?;
    let dsse = &bundle["dsseEnvelope"];
    ensure!(
        bundle["mediaType"] == "application/vnd.dev.sigstore.bundle.v0.3+json"
            && dsse["payloadType"] == "application/vnd.in-toto+json",
        "expected a Sigstore v0.3 in-toto attestation bundle"
    );
    let payload = STANDARD.decode(dsse["payload"].as_str().context("missing DSSE payload")?)?;
    let statement: Value = serde_json::from_slice(&payload)?;
    let (status, reason) = workflow_source(
        &statement,
        &options.builder,
        &options.source_repository,
        &options.revision,
    );
    receipt["status"] = json!(status);
    receipt["reason"] = json!(reason);
    receipt["artifact_sha256"] = json!(actual);
    receipt["expected_builder"] = json!(options.builder);
    receipt["expected_workflow_repository"] = json!(options.source_repository);
    receipt["expected_workflow_revision"] = json!(options.revision);
    receipt["reproducibility"] = json!("unknown");
    receipt["application_source_revision"] = json!("unknown");
    crate::print_json(&receipt)?;
    ensure!(
        status == "verified",
        "build provenance policy was not satisfied"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_claims_require_the_exact_source_and_a_unique_revision() {
        let repo = "https://github.com/example/project";
        let dependency =
            json!({"uri":format!("git+{repo}@refs/heads/main"),"digest":{"gitCommit":"commit"}});
        let mut statement = json!({"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1",
            "predicate":{"buildDefinition":{"buildType":"https://actions.github.io/buildtypes/workflow/v1",
              "externalParameters":{"workflow":{"repository":repo,"ref":"refs/heads/main"}},
              "resolvedDependencies":[dependency]},"runDetails":{"builder":{"id":"signed builder"}}}});
        let assess = |s: &Value| workflow_source(s, "signed builder", repo, "commit").0;
        assert_eq!(assess(&statement), "verified");
        assert_eq!(
            workflow_source(&statement, "different", repo, "commit").0,
            "mismatch"
        );
        assert_eq!(
            workflow_source(&statement, "signed builder", repo, "other").0,
            "mismatch"
        );
        let inputs = &mut statement["predicate"]["buildDefinition"]["resolvedDependencies"];
        *inputs = json!([dependency, dependency]);
        assert_eq!(assess(&statement), "unknown");
        statement["predicate"]["buildDefinition"]["resolvedDependencies"] = json!([]);
        assert_eq!(assess(&statement), "unknown");
        statement["predicate"]["runDetails"]["builder"]["id"] = json!("");
        assert_eq!(assess(&statement), "unknown");
    }

    #[test]
    fn selects_only_an_unambiguous_exact_basename_and_sha256() {
        let digest = "a".repeat(64);
        let row = format!("{digest}  test file");
        assert_eq!(checksum(row.as_bytes(), "test file").unwrap(), digest);
        assert_eq!(
            checksum(row.replace("  ", " *").as_bytes(), "test file").unwrap(),
            digest
        );
        assert!(checksum(format!("{row}\n{row}").as_bytes(), "test file").is_err());
        assert!(checksum(row.as_bytes(), "file").is_err());
        assert!(checksum(b"1234  test file", "test file").is_err());
    }
}
