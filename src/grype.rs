use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::discovery::{
    bounded_provider_output, isolated_command, run_bounded, stage_verified_provider,
};
use crate::inventory::{Inventory, parse_inventory};

mod maintenance;

pub(crate) use maintenance::{initialize_catalog, renew_catalog};

pub const NAME: &str = "grype";

const INPUT_LIMIT: usize = 16 * 1024 * 1024;
const MAX_MATCHES: usize = 4_096;
const MAX_EVIDENCE_PER_MATCH: usize = 64;
const MAX_LABEL: usize = 256;
const MAX_LOCATION: usize = 4_096;
const SCAN_TIMEOUT: Duration = Duration::from_secs(120);
const CATALOG_DIAGNOSTIC_TIMEOUT: Duration = Duration::from_secs(10);

const CONFIG: &str = r#"
check-for-app-update: false
db:
  auto-update: false
  require-update-check: false
  validate-by-hash-on-start: true
  validate-age: true
external-sources:
  enable: false
"#;

#[derive(Debug, Deserialize, Serialize)]
pub struct GrypeReport {
    pub provider: String,
    pub provider_version: String,
    pub database: Database,
    pub distro: Option<Distro>,
    pub coverage: Coverage,
    pub findings: Vec<Finding>,
}

impl GrypeReport {
    pub(crate) fn unique_finding(&self, advisory: &str, purl: &str) -> Option<&Finding> {
        let mut matches = self.findings.iter().filter(|finding| {
            finding.vulnerability.id == advisory && finding.artifact.purl.as_deref() == Some(purl)
        });
        let finding = matches.next()?;
        matches.next().is_none().then_some(finding)
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Database {
    pub schema_version: String,
    pub built: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Distro {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Coverage {
    pub inventory_components: usize,
    pub provider_matches: usize,
    pub provider_ignored_matches: usize,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Finding {
    pub vulnerability: Vulnerability,
    pub artifact: Artifact,
    pub match_types: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_version_constraint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_package_name: Option<String>,
}

impl Finding {
    pub(crate) fn is_exact_direct_match(&self) -> bool {
        self.match_types.len() == 1 && self.match_types.contains("exact-direct-match")
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Vulnerability {
    pub id: String,
    pub namespace: String,
    pub severity: String,
    pub fix: Fix,
    #[serde(default, alias = "dataSource", skip_serializing_if = "Option::is_none")]
    pub data_source: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Fix {
    pub state: String,
    pub versions: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Artifact {
    pub name: String,
    pub version: String,
    #[serde(rename = "type")]
    pub package_type: String,
    pub purl: Option<String>,
    pub locations: Option<Vec<Location>>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Location {
    pub path: String,
    #[serde(alias = "layerID")]
    pub layer_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Output {
    matches: Vec<OutputMatch>,
    ignored_matches: Option<Vec<IgnoredAny>>,
    distro: Option<Distro>,
    descriptor: Descriptor,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OutputMatch {
    vulnerability: Vulnerability,
    artifact: Artifact,
    match_details: Vec<MatchDetail>,
}

#[derive(Deserialize)]
struct MatchDetail {
    #[serde(rename = "type")]
    match_type: String,
    found: Option<serde_json::Value>,
    #[serde(rename = "searchedBy")]
    searched_by: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Descriptor {
    name: String,
    version: String,
    configuration: Configuration,
    db: OutputDatabase,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Configuration {
    check_for_app_update: bool,
    #[serde(rename = "externalSources")]
    external_sources: ExternalSources,
    db: DatabaseConfiguration,
}

#[derive(Deserialize)]
struct ExternalSources {
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct DatabaseConfiguration {
    auto_update: bool,
    require_update_check: bool,
    validate_by_hash_on_start: bool,
    validate_age: bool,
}

#[derive(Deserialize)]
struct OutputDatabase {
    status: DatabaseStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DatabaseStatus {
    schema_version: String,
    built: String,
    path: PathBuf,
    valid: bool,
}

pub(crate) fn inventory_packages(
    inventory: &Inventory,
) -> impl Iterator<Item = &crate::inventory::Component> {
    inventory.components.iter().chain(
        inventory
            .subject
            .iter()
            .filter(|_| inventory.format == "spdx"),
    )
}

/// Scan an approved inventory against a trusted, preseeded Grype
/// cache. This process uses the caller's OS permissions. Grype is configured
/// for local operation and validates database integrity and freshness.
pub async fn scan_sbom(
    raw: Vec<u8>,
    provider: &Path,
    sha256: &str,
    db_cache: &Path,
) -> Result<GrypeReport> {
    ensure!(
        raw.len() <= INPUT_LIMIT,
        "SBOM input exceeds the Grype scan size limit"
    );
    let provider = provider.to_path_buf();
    let sha256 = sha256.to_owned();
    let db_cache = db_cache.to_path_buf();
    let (_temp, working, executable, inventory_components, cache, filename) =
        tokio::task::spawn_blocking(move || {
            let inventory = parse_inventory(&raw).context("Grype requires a supported SBOM")?;
            let inventory_components = inventory_packages(&inventory).count();
            let filename = if inventory.format == "spdx" {
                "inventory.spdx.json"
            } else {
                "inventory.cdx.json"
            };
            let cache = resolve_cache(&db_cache)?;
            let temp = tempfile::Builder::new()
                .prefix("ase-grype-")
                .tempdir()
                .context("creating Grype working directory")?;
            let working = temp
                .path()
                .canonicalize()
                .context("resolving Grype working directory")?;
            let executable = stage_verified_provider(&provider, &sha256, &working, "grype")?;
            fs::write(working.join(filename), raw).context("staging Grype inventory")?;
            fs::write(working.join("grype.yaml"), CONFIG).context("staging Grype configuration")?;
            Ok::<_, anyhow::Error>((
                temp,
                working,
                executable,
                inventory_components,
                cache,
                filename,
            ))
        })
        .await
        .context("preparing Grype scan")??;

    let mut source = OsString::from("sbom:");
    source.push(working.join(filename));
    let mut command = isolated_command(&executable, &working);
    command
        .arg(source)
        .args(["--output", "json", "--quiet", "--config"])
        .arg(working.join("grype.yaml"))
        .env("GRYPE_DB_CACHE_DIR", cache_argument(&cache)?);
    let output = match run_bounded(&mut command, SCAN_TIMEOUT, "grype").await {
        Ok(output) => output,
        Err(error) => {
            if let Ok((raw, _, _)) = bounded_provider_output(
                &mut catalog_status_command(&executable, &working, &cache)?,
                CATALOG_DIAGNOSTIC_TIMEOUT,
                "grype db status",
            )
            .await
                && let Ok(status) = serde_json::from_slice::<DatabaseStatus>(&raw)
                && !status.valid
            {
                let diagnosis = require_current_catalog_build(&status.built, Utc::now())
                    .err()
                    .unwrap_or_else(|| anyhow!("the Grype database is invalid; restore a verified catalog and scan again"));
                return Err(error.context(diagnosis));
            }
            return Err(error);
        }
    };
    parse_report(&output, &cache, inventory_components)
}

pub(crate) async fn catalog_matches(
    provider: &Path,
    digest: &str,
    cache: &Path,
    expected: &Database,
) -> Result<bool> {
    let provider = provider.to_owned();
    let digest = digest.to_owned();
    let cache = resolve_cache(cache)?;
    let (temp, executable) = tokio::task::spawn_blocking(move || {
        let temp = tempfile::Builder::new()
            .prefix("ase-grype-status-")
            .tempdir()?;
        let executable = stage_verified_provider(&provider, &digest, temp.path(), "grype")?;
        fs::write(temp.path().join("grype.yaml"), CONFIG)?;
        Ok::<_, anyhow::Error>((temp, executable))
    })
    .await??;
    let mut command = catalog_status_command(&executable, temp.path(), &cache)?;
    let raw = run_bounded(&mut command, SCAN_TIMEOUT, "grype db status").await?;
    let status: DatabaseStatus =
        serde_json::from_slice(&raw).context("invalid Grype catalog status")?;
    Ok(status.valid
        && status.built == expected.built
        && status.schema_version == expected.schema_version
        && status.path.canonicalize()? == cache.join("6/vulnerability.db").canonicalize()?)
}

fn catalog_status_command(
    executable: &Path,
    working: &Path,
    cache: &Path,
) -> Result<tokio::process::Command> {
    let mut command = isolated_command(executable, working);
    command
        .args(["db", "status", "-o", "json", "--config"])
        .arg(working.join("grype.yaml"))
        .env("GRYPE_DB_CACHE_DIR", cache_argument(cache)?);
    Ok(command)
}

pub(crate) fn catalog_expires_at(built: DateTime<Utc>) -> Option<DateTime<Utc>> {
    built.checked_add_signed(TimeDelta::days(5))
}

pub(crate) fn require_current_catalog_build(built: &str, now: DateTime<Utc>) -> Result<()> {
    let built = DateTime::parse_from_rfc3339(built)
        .context("invalid Grype database build timestamp")?
        .to_utc();
    ensure!(
        now >= built && catalog_expires_at(built).is_some_and(|expires| now <= expires),
        "the Grype database build is not current; refresh it and scan again"
    );
    Ok(())
}

pub(crate) fn cache_argument(cache: &Path) -> Result<&Path> {
    // Grype interpolates this filesystem path into a SQLite file URI.
    #[cfg(windows)]
    let cache = dunce::simplified(cache);
    ensure!(
        !cache.as_os_str().as_encoded_bytes().contains(&b'?'),
        "Grype requires a cache path representable without a question mark; select a short local cache directory"
    );
    Ok(cache)
}

pub(crate) fn resolve_cache(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "Grype database cache path must be absolute"
    );
    let cache = path
        .canonicalize()
        .context("resolving Grype database cache")?;
    ensure!(
        cache.is_dir(),
        "Grype database cache must be a local directory"
    );
    let database = cache
        .join("6/vulnerability.db")
        .canonicalize()
        .context("preseed Grype's schema 6 database cache before scanning")?;
    ensure!(
        database.starts_with(&cache) && database.is_file(),
        "Grype database must be a regular file inside the approved cache"
    );
    Ok(cache)
}

fn parse_report(raw: &[u8], cache: &Path, inventory_components: usize) -> Result<GrypeReport> {
    let output: Output = serde_json::from_slice(raw).map_err(|error| {
        anyhow!(
            "invalid Grype result JSON at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    let Descriptor {
        name,
        version,
        configuration,
        db,
    } = output.descriptor;
    ensure!(
        name == "grype" && label(&version),
        "invalid Grype provider identity"
    );
    ensure!(
        !configuration.check_for_app_update
            && !configuration.external_sources.enable
            && !configuration.db.auto_update
            && !configuration.db.require_update_check
            && configuration.db.validate_by_hash_on_start
            && configuration.db.validate_age,
        "Grype did not apply the required offline and database validation configuration"
    );
    let status = db.status;
    ensure!(
        status.valid
            && label(&status.schema_version)
            && label(&status.built)
            && status.path.is_absolute()
            && status
                .path
                .canonicalize()
                .is_ok_and(|path| path.is_file() && path.starts_with(cache)),
        "Grype did not report a valid database inside the approved cache"
    );
    let distro = output.distro.filter(|distro| !distro.name.is_empty());
    ensure!(
        distro
            .as_ref()
            .is_none_or(|distro| { label(&distro.name) && bounded(&distro.version, MAX_LABEL) }),
        "invalid Grype distribution metadata"
    );
    let ignored = output.ignored_matches.map_or(0, |matches| matches.len());
    ensure!(
        output.matches.len().saturating_add(ignored) <= MAX_MATCHES,
        "Grype result exceeded the match count limit"
    );
    let findings = output
        .matches
        .into_iter()
        .map(normalize_match)
        .collect::<Result<Vec<_>>>()?;
    Ok(GrypeReport {
        provider: NAME.into(),
        provider_version: version,
        database: Database {
            schema_version: status.schema_version,
            built: status.built,
        },
        distro,
        coverage: Coverage {
            inventory_components,
            provider_matches: findings.len(),
            provider_ignored_matches: ignored,
        },
        findings,
    })
}

fn normalize_match(output: OutputMatch) -> Result<Finding> {
    let OutputMatch {
        mut vulnerability,
        mut artifact,
        match_details,
    } = output;
    if vulnerability.fix.state.is_empty() {
        vulnerability.fix.state.push_str("unknown");
    }
    ensure!(
        label(&vulnerability.id)
            && label(&vulnerability.namespace)
            && label(&vulnerability.severity)
            && label(&vulnerability.fix.state)
            && vulnerability
                .fix
                .versions
                .as_deref()
                .is_none_or(|versions| {
                    versions.len() <= MAX_EVIDENCE_PER_MATCH
                        && versions.iter().all(|version| label(version))
                }),
        "invalid Grype vulnerability metadata"
    );
    ensure!(
        label(&artifact.name)
            && label(&artifact.package_type)
            && bounded(&artifact.version, MAX_LABEL)
            && artifact
                .purl
                .as_deref()
                .is_none_or(|value| bounded(value, MAX_LOCATION))
            && artifact.locations.as_deref().is_none_or(|locations| {
                locations.len() <= MAX_EVIDENCE_PER_MATCH
                    && locations.iter().all(|location| {
                        bounded(&location.path, MAX_LOCATION)
                            && location
                                .layer_id
                                .as_deref()
                                .is_none_or(|id| bounded(id, MAX_LABEL))
                    })
            }),
        "invalid Grype artifact metadata"
    );
    ensure!(
        match_details.len() <= MAX_EVIDENCE_PER_MATCH
            && match_details.iter().all(|detail| label(&detail.match_type)),
        "invalid Grype match evidence"
    );
    artifact.purl = artifact.purl.filter(|purl| !purl.is_empty());
    let direct = match match_details.as_slice() {
        [detail]
            if detail.match_type == "exact-direct-match"
                && detail
                    .found
                    .as_ref()
                    .and_then(|found| found["vulnerabilityID"].as_str())
                    == Some(&vulnerability.id) =>
        {
            Some(detail)
        }
        _ => None,
    };
    let direct_version_constraint = direct
        .and_then(|detail| detail.found.as_ref())
        .and_then(|found| found["versionConstraint"].as_str())
        .filter(|value| label(value))
        .map(str::to_owned);
    let direct_package_name = direct
        .and_then(|detail| detail.searched_by.as_ref())
        .filter(|search| {
            search["namespace"].as_str() == Some(&vulnerability.namespace)
                && search["package"]["version"].as_str() == Some(&artifact.version)
        })
        .and_then(|search| search["package"]["name"].as_str())
        .filter(|value| label(value))
        .map(str::to_owned);
    let match_types = match_details
        .into_iter()
        .map(|detail| detail.match_type)
        .collect();
    Ok(Finding {
        vulnerability: Vulnerability {
            data_source: vulnerability
                .data_source
                .as_deref()
                .and_then(safe_data_source),
            ..vulnerability
        },
        artifact,
        match_types,
        direct_version_constraint,
        direct_package_name,
    })
}

pub(crate) fn safe_data_source(value: &str) -> Option<String> {
    if value.len() > 512 || value.contains(['|', '<', '>']) || value.chars().any(char::is_control) {
        return None;
    }
    let url = reqwest::Url::parse(value).ok()?;
    (url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none())
    .then(|| url.to_string())
}

fn label(value: &str) -> bool {
    !value.trim().is_empty() && bounded(value, MAX_LABEL)
}

fn bounded(value: &str, max: usize) -> bool {
    value.len() <= max && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn output(path: &Path) -> Value {
        json!({
            "matches": [{
                "vulnerability": {
                    "id": "CVE-TEST",
                    "namespace": "debian:distro:debian:12",
                    "severity": "High",
                    "fix": {"state": "fixed", "versions": ["2.0~deb12u1"]},
                    "description": "unused advisory text",
                    "urls": ["https://example.com/advisory"]
                },
                "artifact": {
                    "name": "fixture",
                    "version": "1.0",
                    "type": "deb",
                    "purl": "pkg:deb/debian/fixture@1.0?distro=debian-12",
                    "locations": [{"path": "/var/lib/dpkg/status", "layerID": "sha256:abc"}]
                },
                "matchDetails": [{"type": "exact-direct-match", "found": {
                    "vulnerabilityID": "CVE-TEST", "versionConstraint": "< 2.0~deb12u1 (deb)"
                }}]
            }],
            "ignoredMatches": [{}],
            "distro": {"name": "debian", "version": "12"},
            "descriptor": {
                "name": "grype",
                "version": "0.122.0",
                "configuration": {
                    "check-for-app-update": false,
                    "db": {
                        "auto-update": false,
                        "require-update-check": false,
                        "validate-age": true,
                        "validate-by-hash-on-start": true
                    },
                    "externalSources": {"enable": false}
                },
                "db": {
                    "status": {
                        "schemaVersion": "v6.1.10",
                        "built": "2026-12-03T06:27:31Z",
                        "path": path,
                        "valid": true
                    }
                }
            }
        })
    }

    #[cfg(windows)]
    #[test]
    fn uses_the_same_drive_directory_without_sqlite_uri_metacharacters() {
        let canonical = Path::new(r"\\?\C:\ase\catalog");
        assert_eq!(
            cache_argument(canonical).unwrap(),
            Path::new(r"C:\ase\catalog")
        );
    }

    #[test]
    fn retains_match_evidence_without_advisory_text_or_local_cache_path() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let path = cache.path().join("db");
        fs::write(&path, [])?;
        let report = parse_report(
            &serde_json::to_vec(&output(&path))?,
            &cache.path().canonicalize()?,
            2,
        )?;
        assert_eq!(report.database.schema_version, "v6.1.10");
        assert_eq!(report.coverage.inventory_components, 2);
        assert_eq!(report.coverage.provider_matches, 1);
        assert_eq!(report.coverage.provider_ignored_matches, 1);
        assert!(
            report.findings[0]
                .match_types
                .contains("exact-direct-match")
        );
        assert_eq!(
            report.findings[0].direct_version_constraint.as_deref(),
            Some("< 2.0~deb12u1 (deb)")
        );
        let serialized = serde_json::to_string(&report)?;
        assert!(serialized.contains("CVE-TEST"));
        assert!(serialized.contains("/var/lib/dpkg/status"));
        assert!(!serialized.contains("unused advisory text"));
        assert!(!serialized.contains("example.com"));
        assert!(!serialized.contains(&path.display().to_string()));
        Ok(())
    }

    #[test]
    fn treats_empty_fix_state_as_unknown_without_rejecting_the_scan() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let path = cache.path().join("db");
        fs::write(&path, [])?;
        let cache = cache.path().canonicalize()?;
        let mut response = output(&path);
        response["matches"][0]["vulnerability"]["fix"] = json!({"state": "", "versions": null});
        let report = parse_report(&serde_json::to_vec(&response)?, &cache, 2)?;
        assert_eq!(report.coverage.provider_matches, 1);
        assert_eq!(report.findings[0].vulnerability.fix.state, "unknown");
        assert!(report.findings[0].vulnerability.fix.versions.is_none());
        response["matches"][0]["vulnerability"]["fix"]["state"] = json!("invalid\n");
        assert!(parse_report(&serde_json::to_vec(&response)?, &cache, 2).is_err());
        Ok(())
    }

    #[test]
    fn rejects_invalid_validation_state_and_missing_or_large_results() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let path = cache.path().join("db");
        fs::write(&path, [])?;
        let cache = cache.path().canonicalize()?;
        let mut unsafe_config = output(&path);
        unsafe_config["descriptor"]["configuration"]["db"]["validate-age"] = json!(false);
        assert!(parse_report(&serde_json::to_vec(&unsafe_config)?, &cache, 2).is_err());
        let mut invalid_db = output(&path);
        invalid_db["descriptor"]["db"]["status"]["valid"] = json!(false);
        assert!(parse_report(&serde_json::to_vec(&invalid_db)?, &cache, 2).is_err());
        let mut wrong_cache = output(&path);
        wrong_cache["descriptor"]["db"]["status"]["path"] = json!(cache.parent());
        assert!(parse_report(&serde_json::to_vec(&wrong_cache)?, &cache, 2).is_err());
        let mut large_result = output(&path);
        large_result["ignoredMatches"] = json!(vec![json!({}); MAX_MATCHES]);
        assert!(parse_report(&serde_json::to_vec(&large_result)?, &cache, 2).is_err());
        assert!(parse_report(b"{}", &cache, 2).is_err());
        assert!(resolve_cache(Path::new("relative-cache")).is_err());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a verified Grype binary, preseeded cache, and Debian OCI inventory"]
    async fn scans_a_saved_cyclonedx_document_with_real_grype() -> Result<()> {
        let executable = std::env::var("ASE_TEST_GRYPE_EXE")?;
        let sha = std::env::var("ASE_TEST_GRYPE_SHA256")?;
        let cache = std::env::var("ASE_TEST_GRYPE_CACHE")?;
        let fixture = std::env::var("ASE_TEST_GRYPE_SBOM")?;
        let report = scan_sbom(
            fs::read(fixture)?,
            Path::new(&executable),
            &sha,
            Path::new(&cache),
        )
        .await?;
        assert!(
            report
                .distro
                .as_ref()
                .is_some_and(|distro| distro.name == "debian" && distro.version == "12")
        );
        assert!(report.findings.iter().any(|finding| {
            finding.artifact.name == "openssl"
                && finding.artifact.version == "3.0.9-1"
                && finding.vulnerability.namespace == "debian:distro:debian:12"
                && finding.match_types.contains("exact-direct-match")
        }));
        let clean = scan_sbom(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[]}"#
                .to_vec(),
            Path::new(&executable),
            &sha,
            Path::new(&cache),
        )
        .await?;
        assert!(clean.findings.is_empty());
        assert!(clean.distro.is_none());
        Ok(())
    }
}
