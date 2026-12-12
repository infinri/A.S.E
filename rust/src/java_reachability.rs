use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::inventory::{Component, usable_purl};
use crate::store::{Snapshot, advisory::AdvisoryStore, java_reachability as storage};

const WALA_LIBRARIES: &[(&str, &str)] = &[
    (
        "com.ibm.wala.core-1.6.12.jar",
        "7c66618d907755a789412a75d639e3ebb69723201a902591c0cdc63bbea0b90f",
    ),
    (
        "com.ibm.wala.util-1.6.12.jar",
        "d0e9446102f5d4085a26bf1716c0465c30e3c583183d4fe36f0b3106a7097c34",
    ),
    (
        "com.ibm.wala.shrike-1.6.12.jar",
        "7d713d6a91e6203c9ba892d6b3ba57485dd48f4088d450da60ae79764592b425",
    ),
    (
        "assertj-core-3.27.3.jar",
        "5b8a26205f6d5ea60ad9ce65ce4a40a2afe4c48abeec61bd0740a088c24e89f5",
    ),
    (
        "jspecify-1.0.0.jar",
        "1fad6e6be7557781e4d33729d49ae1cdc8fdda6fe477bb0cc68ce351eafdfbab",
    ),
];

#[derive(Subcommand)]
pub enum Command {
    /// Analyze signed, locally staged Java build artifacts against deployed inventory.
    Record(Box<Record>),
    /// Analyze Java artifacts using independently attested upstream attribution.
    RecordIndependent(Box<IndependentRecord>),
    /// Show method reachability for the currently selected deployed inventory.
    Show {
        #[arg(long)]
        target: i64,
        #[command(flatten)]
        selector: Selector,
    },
}

#[derive(Args)]
pub struct Record {
    #[command(flatten)]
    deployment: Deployment,
    #[arg(long)]
    mapping: PathBuf,
    #[arg(long)]
    mapping_signature: PathBuf,
    #[arg(long)]
    publisher_key: String,
}

#[derive(Args)]
pub struct IndependentRecord {
    #[command(flatten)]
    deployment: Deployment,
    /// JSON attribution and reproduction record from a trusted independent verifier.
    #[arg(long)]
    attribution: PathBuf,
    /// SHA-256-bound evidence index of the independent verifier's review evidence.
    #[arg(long)]
    review_index: Option<PathBuf>,
    /// Directory containing the archived advisory, method review, and build records.
    #[arg(long, requires = "review_index")]
    review_evidence: Option<PathBuf>,
    #[command(flatten)]
    trust: crate::artifact::Trust,
    /// Original affected release artifact.
    #[arg(long)]
    affected_archive: PathBuf,
    /// Original patched release artifact.
    #[arg(long)]
    patched_archive: PathBuf,
    /// Independently rebuilt affected release artifact.
    #[arg(long)]
    affected_rebuild: PathBuf,
    /// Independently rebuilt patched release artifact.
    #[arg(long)]
    patched_rebuild: PathBuf,
}

#[derive(Args)]
struct Deployment {
    #[arg(long)]
    target: i64,
    #[arg(long)]
    observation: i64,
    /// Pinned, full JDK 21 java executable, supplied by the operator.
    #[arg(long)]
    java: PathBuf,
    #[arg(long)]
    wala_libs: PathBuf,
    #[arg(long)]
    application: PathBuf,
    /// Runtime library JARs supplied in signed classpath order.
    #[arg(long)]
    library: Vec<PathBuf>,
    #[arg(long)]
    build_manifest: PathBuf,
    #[arg(long)]
    build_signature: PathBuf,
    #[arg(long)]
    builder_key: String,
}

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

    fn validate(&self) -> Result<()> {
        self.validate_advisory()?;
        exact_maven(&self.purl)
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(&self.advisory);
        hash.update([0]);
        hash.update(&self.purl);
        hash.finalize().into()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Method {
    owner: String,
    name: String,
    descriptor: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    schema: String,
    advisory: String,
    purl: String,
    library_sha256: String,
    advisory_reference: String,
    methods: Vec<Method>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Artifact {
    pub(crate) purl: String,
    pub(crate) sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BuildManifest {
    schema: String,
    source_repository: String,
    source_revision: String,
    entrypoint_class: String,
    application: Artifact,
    libraries: Vec<Artifact>,
}

fn exact_maven(purl: &str) -> Result<()> {
    ensure!(purl.len() <= 2048, "package selector too long");
    let parsed = usable_purl(Some(purl), None, false).map_err(anyhow::Error::msg)?;
    ensure!(
        parsed.ty() == "maven"
            && parsed.namespace().is_some()
            && parsed.qualifiers().is_empty()
            && parsed.subpath().is_none()
            && parsed.to_string() == purl,
        "expected a canonical, exact unqualified Maven package URL"
    );
    Ok(())
}

fn class_name(value: &str) -> bool {
    (1..=512).contains(&value.len())
        && value.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"$_".contains(&b))
        })
}

pub(crate) fn digest_valid(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn method_valid(method: &Method) -> bool {
    class_name(&method.owner)
        && (1..=128).contains(&method.name.len())
        && method
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"$_<>".contains(&b))
        && (3..=512).contains(&method.descriptor.len())
        && method.descriptor.starts_with('(')
        && method.descriptor.contains(')')
        && method
            .descriptor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"()[]/$;_".contains(&b))
}

pub(crate) fn read_signed<T: serde::de::DeserializeOwned>(
    document: &Path,
    signature: &Path,
    pinned_key: &str,
) -> Result<(T, Value)> {
    let bytes = crate::input::read_limited(document, 128 * 1024)?;
    let signature = crate::input::read_limited(signature, 64)?;
    let signer = crate::vex::authenticate(&bytes, pinned_key, &signature)
        .context("could not verify signed Java reachability evidence")?;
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

pub(crate) fn inventory_identifies(component: &Component, artifact: &Artifact) -> bool {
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

fn stage(path: &Path, dest: &Path, expected: &str, limit: usize) -> Result<()> {
    let bytes = crate::input::read_limited(path, limit)?;
    ensure!(
        format!("{:x}", Sha256::digest(&bytes)).eq_ignore_ascii_case(expected),
        "artifact bytes differ from their verified SHA-256"
    );
    std::fs::write(dest, bytes)?;
    Ok(())
}

async fn analyze(
    input: &Deployment,
    build: &BuildManifest,
    mapping: &Mapping,
    match_index: usize,
) -> Result<Value> {
    ensure!(
        input.java.is_absolute(),
        "supply an absolute path to a trusted full JDK 21"
    );
    let scratch = tempfile::tempdir()?;
    let dir = scratch.path();
    let mut jars = Vec::new();
    for (filename, digest) in WALA_LIBRARIES {
        let dest = dir.join(filename);
        stage(
            &input.wala_libs.join(filename),
            &dest,
            digest,
            8 * 1024 * 1024,
        )
        .with_context(|| format!("could not verify pinned WALA dependency {filename}"))?;
        jars.push(dest);
    }
    let wrapper = dir.join("AseWala.java");
    std::fs::write(&wrapper, include_str!("../providers/AseWala.java"))?;
    let mut command = crate::discovery::isolated_command(&input.java, dir);
    command
        .args(["-Xmx768m", "-XX:ActiveProcessorCount=2", "--class-path"])
        .arg(std::env::join_paths(jars)?)
        .arg(wrapper)
        .arg(&build.entrypoint_class)
        .arg((match_index + 1).to_string())
        .arg(mapping.methods.len().to_string());
    for method in &mapping.methods {
        command.args([&method.owner, &method.name, &method.descriptor]);
    }
    let artifacts = std::iter::once((&input.application, &build.application))
        .chain(input.library.iter().zip(&build.libraries));
    for (index, (path, signed)) in artifacts.enumerate() {
        let dest = dir.join(format!("artifact-{index}.jar"));
        stage(path, &dest, &signed.sha256, 128 * 1024 * 1024)?;
        command.arg(dest).arg(std::path::absolute(path)?);
    }
    let Ok(bytes) =
        crate::discovery::run_bounded(&mut command, Duration::from_secs(90), "WALA").await
    else {
        return Ok(json!({"status":"unknown", "reason":"wala_did_not_complete"}));
    };
    let mut lines = std::str::from_utf8(&bytes)?.lines();
    let mut result = lines.next().context("missing WALA result")?;
    let runtime_views = if let Some(header) = result.strip_prefix("runtime_views\t") {
        let (layout, digests) = header
            .split_once('\t')
            .context("invalid WALA runtime view")?;
        ensure!(
            matches!(
                layout,
                "spring_boot_jar" | "manifest_classpath" | "ordered_jar_classpath"
            ),
            "unknown WALA runtime layout"
        );
        let digests = digests.split(',').collect::<Vec<_>>();
        ensure!(
            digests.len() == build.libraries.len() + 1
                && digests.iter().all(|digest| {
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                }),
            "invalid WALA runtime class digest list"
        );
        result = lines.next().context("missing WALA graph result")?;
        Some(json!({
            "java_feature":21,
            "layout":layout,
            "digest_format":"sha256_class_name_length_u32_size_u64_name_and_bytes_v1",
            "artifacts":std::iter::once(&build.application)
                .chain(&build.libraries)
                .zip(digests)
                .map(|(artifact, digest)| json!({
                    "artifact_sha256":artifact.sha256,
                    "selected_classes_sha256":digest,
                }))
                .collect::<Vec<_>>(),
        }))
    } else {
        None
    };
    let (status, detail) = result.split_once('\t').context("invalid WALA result")?;
    let mut evidence = match status {
        "reachable" => {
            let method = mapping
                .methods
                .get(detail.parse::<usize>()?)
                .context("invalid WALA method index")?;
            let path = lines.take(513).collect::<Vec<_>>();
            ensure!(
                !path.is_empty()
                    && path.len() <= 512
                    && path
                        .iter()
                        .all(|frame| !frame.is_empty() && frame.len() <= 2048),
                "invalid or oversized WALA path"
            );
            json!({"status":status, "method":method, "call_path":path})
        }
        "scoped_negative" | "unknown" | "unsupported" => {
            ensure!(
                lines.next().is_none() && detail.len() <= 128,
                "invalid WALA status"
            );
            json!({"status":status, "reason":detail})
        }
        _ => anyhow::bail!("unknown WALA status"),
    };
    if let Some(runtime_views) = runtime_views {
        evidence["runtime_classpath"] = runtime_views;
    }
    Ok(evidence)
}

pub(crate) async fn selected(store: AdvisoryStore<'_>, target: i64) -> Result<Option<Snapshot>> {
    ensure!(target > 0, "expected a positive target ID");
    Ok(store
        .current_snapshot(target)
        .await?
        .filter(|snapshot| snapshot.provenance.context == "deployed"))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UpstreamRelease {
    revision: String,
    artifact: Artifact,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndependentAttribution {
    schema: String,
    advisory: String,
    advisory_reference: String,
    source_repository: String,
    fix_revision: String,
    method_evidence_reference: String,
    reproduction_reference: String,
    review_index_sha256: Option<String>,
    affected: UpstreamRelease,
    patched: UpstreamRelease,
    methods: Vec<Method>,
}

fn upstream_url(value: &str) -> bool {
    value.len() <= 1024
        && !value.chars().any(char::is_whitespace)
        && reqwest::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
        })
}

fn revision_valid(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl IndependentAttribution {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == "ase.maven-independent-attribution.v1"
                && [
                    &self.advisory_reference,
                    &self.source_repository,
                    &self.method_evidence_reference,
                    &self.reproduction_reference,
                ]
                .into_iter()
                .all(|reference| upstream_url(reference))
                && [
                    &self.affected.revision,
                    &self.patched.revision,
                    &self.fix_revision,
                ]
                .into_iter()
                .all(|revision| revision_valid(revision))
                && self.affected.revision != self.patched.revision,
            "invalid independent upstream attribution or source revisions"
        );
        let affected = &self.affected.artifact;
        let patched = &self.patched.artifact;
        exact_maven(&affected.purl)?;
        exact_maven(&patched.purl)?;
        ensure!(
            affected.purl != patched.purl
                && affected.purl.rsplit_once('@').map(|(package, _)| package)
                    == patched.purl.rsplit_once('@').map(|(package, _)| package)
                && digest_valid(&affected.sha256)
                && digest_valid(&patched.sha256)
                && !affected.sha256.eq_ignore_ascii_case(&patched.sha256),
            "independent attribution requires two distinct releases of the same Maven package"
        );
        Ok(())
    }

    fn selected_release(&self, build: &BuildManifest) -> Result<(&'static str, &UpstreamRelease)> {
        let contains = |release: &UpstreamRelease| {
            build
                .libraries
                .iter()
                .any(|artifact| artifact.purl == release.artifact.purl)
        };
        match (contains(&self.affected), contains(&self.patched)) {
            (true, false) => Ok(("affected", &self.affected)),
            (false, true) => Ok(("patched", &self.patched)),
            _ => anyhow::bail!(
                "signed build must contain exactly one independently attributed release"
            ),
        }
    }
}

enum AttributionProof {
    Publisher(Value),
    Independent(Value),
}

async fn record_publisher(store: AdvisoryStore<'_>, input: Record) -> Result<Value> {
    let (mapping, proof): (Mapping, _) = read_signed(
        &input.mapping,
        &input.mapping_signature,
        &input.publisher_key,
    )?;
    ensure!(
        mapping.schema == "ase.maven-advisory-methods.v1",
        "invalid signed Maven advisory-to-method mapping schema"
    );
    let build = read_build(&input.deployment)?;
    record(
        store,
        input.deployment,
        mapping,
        AttributionProof::Publisher(proof),
        build,
    )
    .await
}

fn verify_indexed_record(
    records: &mut BTreeMap<String, String>,
    name: &str,
    path: &Path,
    limit: usize,
) -> Result<()> {
    let bytes = crate::input::read_limited(path, limit)?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    ensure!(
        !bytes.is_empty() && records.remove(name).as_deref() == Some(&actual),
        "{name} differs from the signed review index"
    );
    Ok(())
}

async fn record_independent(store: AdvisoryStore<'_>, input: IndependentRecord) -> Result<Value> {
    let dir = tempfile::tempdir()?;
    let bytes = crate::input::read_limited(&input.attribution, 128 * 1024)?;
    std::fs::write(dir.path().join("attribution.json"), &bytes)?;
    let (_, proof) = crate::artifact::verify(
        &input.trust,
        dir.path(),
        "verify-blob",
        &["attribution.json"],
    )
    .await?;
    let attribution: IndependentAttribution = serde_json::from_slice(&bytes)?;
    attribution.validate()?;
    let indexed_evidence = match (
        &attribution.review_index_sha256,
        &input.review_index,
        &input.review_evidence,
    ) {
        (Some(expected), Some(path), Some(evidence)) => {
            let index = crate::input::read_limited(path, 128 * 1024)?;
            ensure!(
                format!("{:x}", Sha256::digest(&index)) == *expected,
                "review evidence index differs from the independently attested SHA-256"
            );
            let mut records: BTreeMap<String, String> = serde_json::from_slice(&index)?;
            for name in [
                "advisory.json",
                "publisher-advisory.json",
                "method-review.md",
                "reproduction-commands.txt",
                "affected-build.log",
                "patched-build.log",
            ] {
                verify_indexed_record(&mut records, name, &evidence.join(name), 32 * 1024 * 1024)?;
            }
            Some(records)
        }
        (None, None, None) => None,
        _ => anyhow::bail!(
            "review evidence directory, index and its signed SHA-256 must be supplied together"
        ),
    };
    let mut indexed_evidence = indexed_evidence;
    for (name, path, release) in [
        (
            "affected-original.jar",
            &input.affected_archive,
            &attribution.affected,
        ),
        (
            "patched-original.jar",
            &input.patched_archive,
            &attribution.patched,
        ),
        (
            "affected-rebuild.jar",
            &input.affected_rebuild,
            &attribution.affected,
        ),
        (
            "patched-rebuild.jar",
            &input.patched_rebuild,
            &attribution.patched,
        ),
    ] {
        let bytes = crate::input::read_limited(path, 128 * 1024 * 1024)?;
        let actual = format!("{:x}", Sha256::digest(&bytes));
        ensure!(
            actual.eq_ignore_ascii_case(&release.artifact.sha256),
            "release or rebuild bytes differ from the independently attested SHA-256"
        );
        if let Some(records) = &mut indexed_evidence {
            ensure!(
                records.remove(name).as_deref() == Some(&actual),
                "{name} differs from the signed review index"
            );
        }
    }
    ensure!(
        indexed_evidence.as_ref().is_none_or(BTreeMap::is_empty),
        "review index contains unexpected evidence records"
    );
    let review_evidence_verified = indexed_evidence.is_some();
    let (build, build_proof) = read_build(&input.deployment)?;
    let (role, release) = attribution.selected_release(&build)?;
    let purl = release.artifact.purl.clone();
    let library_sha256 = release.artifact.sha256.clone();
    let mapping = Mapping {
        schema: attribution.schema,
        advisory: attribution.advisory,
        purl,
        library_sha256,
        advisory_reference: attribution.advisory_reference,
        methods: attribution.methods,
    };
    record(
        store,
        input.deployment,
        mapping,
        AttributionProof::Independent(json!({
            "release_role":role,
            "document":std::str::from_utf8(&bytes)?,
            "document_sha256":format!("{:x}", Sha256::digest(&bytes)),
            "verification":proof,
            "review_index_sha256":attribution.review_index_sha256,
            "review_evidence_verified":review_evidence_verified,
            "release_bytes":"both_rebuild_sha256_match",
        })),
        (build, build_proof),
    )
    .await
}

fn read_build(input: &Deployment) -> Result<(BuildManifest, Value)> {
    read_signed(
        &input.build_manifest,
        &input.build_signature,
        &input.builder_key,
    )
}

async fn record(
    store: AdvisoryStore<'_>,
    input: Deployment,
    mapping: Mapping,
    attribution: AttributionProof,
    (build, build_proof): (BuildManifest, Value),
) -> Result<Value> {
    let snapshot = selected(store, input.target)
        .await?
        .context("current inventory is not deployed")?;
    ensure!(
        snapshot.provenance.id == input.observation,
        "deployed observation changed"
    );
    let selector = Selector {
        advisory: mapping.advisory.clone(),
        purl: mapping.purl.clone(),
    };
    selector.validate()?;
    ensure!(
        (1..=64).contains(&mapping.methods.len())
            && mapping.methods.iter().all(method_valid)
            && digest_valid(&mapping.library_sha256)
            && (1..=1024).contains(&mapping.advisory_reference.len())
            && !mapping.advisory_reference.chars().any(char::is_control),
        "invalid Maven advisory-to-method attribution"
    );
    let repository = reqwest::Url::parse(&build.source_repository).ok();
    ensure!(
        build.schema == "ase.java-build.v1"
            && repository.is_some_and(|url| url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none())
            && build.source_repository.len() <= 1024
            && !build.source_repository.chars().any(char::is_whitespace)
            && [40, 64].contains(&build.source_revision.len())
            && build
                .source_revision
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            && class_name(&build.entrypoint_class)
            && (1..=8).contains(&build.libraries.len())
            && build.libraries.len() == input.library.len(),
        "invalid signed Java build manifest or incomplete runtime classpath"
    );
    let mut coordinates = std::collections::BTreeSet::new();
    for artifact in std::iter::once(&build.application).chain(&build.libraries) {
        exact_maven(&artifact.purl)?;
        ensure!(
            digest_valid(&artifact.sha256) && coordinates.insert(&artifact.purl),
            "ambiguous or invalid signed Java artifact identity"
        );
    }
    let match_index = build
        .libraries
        .iter()
        .position(|library| {
            library.purl == mapping.purl
                && library.sha256.eq_ignore_ascii_case(&mapping.library_sha256)
        })
        .context("verified attribution does not identify a library in the signed build")?;
    let raw = store.inventory_for_snapshot(snapshot.id).await?;
    let inventory = crate::parse_inventory(&raw)?;
    ensure!(
        inventory
            .subject
            .as_ref()
            .is_some_and(|subject| inventory_identifies(subject, &build.application)),
        "signed application artifact does not match the selected deployed inventory subject"
    );
    for library in &build.libraries {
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

    let analysis = analyze(&input, &build, &mapping, match_index).await?;
    let mut report = json!({
        "provider":"wala",
        "provider_version":"1.6.12",
        "analysis":"java_bytecode_zero_cfa",
        "scope":"signed_classpath_main_and_entry_class_initialization_static_model",
        "advisory":selector.advisory, "purl":selector.purl,
        "advisory_reference":mapping.advisory_reference,
        "mapped_methods":mapping.methods,
        "source_to_artifact":"builder_signature_verified",
        "build_signature":build_proof,
        "build":build,
        "target":snapshot.target_id,
        "snapshot":snapshot.id,
        "inventory_sha256":snapshot.digest,
        "observation":snapshot.provenance.id,
        "function_reachability":analysis,
    });
    match attribution {
        AttributionProof::Publisher(proof) => {
            report["applicability"] = json!("publisher_mapped_exact_artifact");
            report["mapping_signature"] = proof;
        }
        AttributionProof::Independent(proof) => {
            report["applicability"] = json!("independently_attested_exact_artifact");
            report["independent_attribution"] = proof;
        }
    }
    let id = storage::record(store, &snapshot, &selector, &report).await?;
    Ok(json!({"evidence_id":id, "report":report}))
}

pub async fn show(store: AdvisoryStore<'_>, target: i64, selector: &Selector) -> Result<Value> {
    selector.validate()?;
    let snapshot = selected(store, target).await?;
    let persisted = if let Some(snapshot) = &snapshot {
        storage::selected(store, snapshot.provenance.id, selector, None).await?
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

pub(crate) async fn for_policy<'a>(
    store: AdvisoryStore<'_>,
    observation: i64,
    evidence_id: i64,
    advisory_ids: impl IntoIterator<Item = &'a str>,
    purl: &str,
) -> Result<Option<Value>> {
    if exact_maven(purl).is_err() {
        return Ok(None);
    }
    for advisory in advisory_ids {
        let selector = Selector {
            advisory: advisory.to_owned(),
            purl: purl.to_owned(),
        };
        if let Some(report) =
            storage::selected(store, observation, &selector, Some(evidence_id)).await?
        {
            let evidence = &report["report"];
            match evidence["applicability"].as_str() {
                Some("publisher_mapped_exact_artifact") => return Ok(Some(report)),
                Some("independently_attested_exact_artifact")
                    if evidence["independent_attribution"]["release_role"] == "affected"
                        && evidence["independent_attribution"]["review_evidence_verified"]
                            == true
                        && evidence["function_reachability"]["runtime_classpath"].is_object() =>
                {
                    return Ok(Some(report));
                }
                _ => {}
            }
        }
    }
    Ok(None)
}

pub async fn execute(store: AdvisoryStore<'_>, command: Command) -> Result<Value> {
    match command {
        Command::Record(input) => record_publisher(store, *input).await,
        Command::RecordIndependent(input) => record_independent(store, *input).await,
        Command::Show { target, selector } => show(store, target, &selector).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_review_record_rejects_tampering() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let name = "advisory.json";
        let original = b"archived advisory";
        let digest = format!("{:x}", Sha256::digest(original));
        let mut records = BTreeMap::from([(name.into(), digest)]);
        std::fs::write(file.path(), b"modified advisory").unwrap();
        assert!(verify_indexed_record(&mut records.clone(), name, file.path(), 1024).is_err());
        std::fs::write(file.path(), original).unwrap();
        verify_indexed_record(&mut records, name, file.path(), 1024).unwrap();
        assert!(records.is_empty());
    }

    fn release(version: u8, hash: &str) -> UpstreamRelease {
        UpstreamRelease {
            revision: hash.repeat(40),
            artifact: Artifact {
                purl: format!("pkg:maven/example/library@{version}"),
                sha256: hash.repeat(64),
            },
        }
    }

    #[test]
    fn independent_attribution_requires_distinct_releases_of_one_package() {
        let mut attribution = IndependentAttribution {
            schema: "ase.maven-independent-attribution.v1".into(),
            advisory: "ASE-EXAMPLE".into(),
            advisory_reference: "https://example.invalid/advisory".into(),
            source_repository: "https://example.invalid/source".into(),
            fix_revision: "c".repeat(40),
            method_evidence_reference: "https://example.invalid/evidence".into(),
            reproduction_reference: "https://example.invalid/reproduction".into(),
            review_index_sha256: None,
            affected: release(1, "a"),
            patched: release(2, "b"),
            methods: vec![],
        };
        assert!(attribution.validate().is_ok());
        attribution.patched.artifact.purl = "pkg:maven/example/other@2".into();
        assert!(attribution.validate().is_err());
        attribution.patched = release(2, "a");
        assert!(attribution.validate().is_err());
    }

    #[test]
    fn independent_attribution_rejects_a_mixed_release_classpath() {
        let attribution = IndependentAttribution {
            schema: String::new(),
            advisory: String::new(),
            advisory_reference: String::new(),
            source_repository: String::new(),
            fix_revision: String::new(),
            method_evidence_reference: String::new(),
            reproduction_reference: String::new(),
            review_index_sha256: None,
            affected: release(1, "a"),
            patched: release(2, "b"),
            methods: vec![],
        };
        let mut build = BuildManifest {
            schema: String::new(),
            source_repository: String::new(),
            source_revision: String::new(),
            entrypoint_class: String::new(),
            application: release(3, "c").artifact,
            libraries: vec![release(1, "a").artifact],
        };
        assert_eq!(attribution.selected_release(&build).unwrap().0, "affected");
        build.libraries.push(release(2, "c").artifact);
        assert!(attribution.selected_release(&build).is_err());
        build.libraries.remove(0);
        assert_eq!(attribution.selected_release(&build).unwrap().0, "patched");
        build.libraries.clear();
        assert!(attribution.selected_release(&build).is_err());
    }
}
