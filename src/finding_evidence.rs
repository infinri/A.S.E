use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{priority::Priority, store::advisory::AdvisoryStore};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Severity {
    Unknown,
    Negligible,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub(crate) const LEVELS: [(Self, &'static str); 6] = [
        (Self::Critical, "critical"),
        (Self::High, "high"),
        (Self::Medium, "medium"),
        (Self::Low, "low"),
        (Self::Negligible, "negligible"),
        (Self::Unknown, "unknown"),
    ];

    fn grype(value: &str) -> Self {
        Self::LEVELS
            .into_iter()
            .find(|(_, name)| name.eq_ignore_ascii_case(value))
            .map_or(Self::Unknown, |(level, _)| level)
    }

    fn cvss(score: Option<f64>) -> Self {
        match score {
            Some(score) if score >= 9.0 => Self::Critical,
            Some(score) if score >= 7.0 => Self::High,
            Some(score) if score >= 4.0 => Self::Medium,
            Some(score) if score > 0.0 => Self::Low,
            Some(_) => Self::Negligible,
            None => Self::Unknown,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Finding {
    pub index: usize,
    pub advisory: String,
    pub namespace: String,
    pub advisory_url: Option<String>,
    pub package: String,
    pub version: String,
    pub purl: Option<String>,
    pub source: Option<String>,
    pub severity: Severity,
    pub priority: Option<i64>,
    pub direct: bool,
    pub fix: Option<String>,
    pub reported: Value,
    #[serde(skip)]
    assessment_index: Option<usize>,
}

impl Finding {
    pub(crate) fn group_key(&self) -> Option<(&str, &str, &str)> {
        let purl = self.purl.as_deref()?;
        let parsed = purl.parse::<PackageUrl>().ok()?;
        (parsed.version() == Some(self.version.as_str())).then_some((
            purl,
            self.version.as_str(),
            self.source.as_deref()?,
        ))
    }
}

pub(crate) struct Evidence {
    pub project: String,
    pub scan: i64,
    pub counts: BTreeMap<Severity, usize>,
    pub findings: Vec<Finding>,
    advisory_evidence: Vec<Value>,
    has_finding_data: bool,
}

impl Evidence {
    pub(crate) fn advisory_ids(&self) -> Option<BTreeSet<(&str, &str)>> {
        if !self.has_finding_data {
            return None;
        }
        self.findings
            .iter()
            .map(|row| {
                (!row.advisory.is_empty() && !row.namespace.is_empty())
                    .then_some((row.namespace.as_str(), row.advisory.as_str()))
            })
            .collect()
    }

    pub(crate) fn match_json(&self, finding: &Finding) -> Value {
        let mut row = serde_json::json!(finding);
        row["assessment"] = finding
            .assessment_index
            .and_then(|index| self.advisory_evidence.get(index))
            .cloned()
            .unwrap_or(Value::Null);
        row
    }
}

pub(crate) async fn load(
    store: AdvisoryStore<'_>,
    target: i64,
    evaluation: i64,
) -> Result<Option<Evidence>> {
    let Some(saved) = store.saved_evaluation(target, evaluation).await? else {
        return Ok(None);
    };
    let scan: Value = serde_json::from_slice(&saved.scan_report)?;
    let mut report: Value = serde_json::from_slice(&saved.evaluation_report)?;
    let advisory_evidence = match report["advisories"].take() {
        Value::Array(entries) => entries,
        _ => Vec::new(),
    };
    let rows = scan
        .pointer("/provider_report/findings")
        .and_then(Value::as_array);
    let mut findings = Vec::with_capacity(rows.map_or(0, Vec::len));
    let mut counts = BTreeMap::new();
    if saved.provider == crate::grype::NAME && rows.is_some_and(|rows| !rows.is_empty()) {
        let grype = crate::grype_remediation::read_report(&saved.scan_report)?;
        let priorities = store
            .prior_osv_assessment(saved.observation_id, evaluation)
            .await?
            .map(|(scan, report)| -> Result<_> {
                Ok(osv_priorities(
                    &serde_json::from_slice(&scan)?,
                    &serde_json::from_slice(&report)?,
                ))
            })
            .transpose()?
            .unwrap_or_default();
        let inventory = if matches!(
            crate::discovery::registered_source(&saved.source),
            Some((crate::discovery::SourceKind::Directory, _))
        ) {
            Some(crate::inventory::parse_inventory(
                &store.inventory_for_snapshot(saved.snapshot_id).await?,
            )?)
        } else {
            None
        };
        let directory_locations = inventory
            .as_ref()
            .filter(|inventory| {
                inventory.subject.as_ref().is_some_and(|subject| {
                    saved.source.strip_prefix("ase-directory:") == Some(subject.name.as_str())
                })
            })
            .into_iter()
            .flat_map(|inventory| inventory.components_including_subject())
            .filter_map(|component| Some((component.purl.as_deref()?, &component.syft_evidence)))
            .flat_map(|(purl, properties)| {
                properties
                    .iter()
                    .filter(|property| {
                        property.name.starts_with("syft:location:")
                            && property.name.ends_with(":path")
                    })
                    .map(move |property| (purl, property.value.as_str()))
            })
            .collect();
        for ((index, raw), matched) in rows.into_iter().flatten().enumerate().zip(&grype.findings) {
            let artifact = &matched.artifact;
            let vulnerability = &matched.vulnerability;
            let priority = artifact
                .purl
                .as_ref()
                .and_then(|purl| priorities.get(&(vulnerability.id.clone(), purl.clone())))
                .copied();
            let fix = crate::grype_remediation::verified_fixed_version(&grype, matched)
                .map(str::to_owned);
            findings.push(Finding {
                index: index + 1,
                advisory: vulnerability.id.clone(),
                namespace: vulnerability.namespace.clone(),
                advisory_url: advisory_url(&vulnerability.id, &saved.provider).or_else(|| {
                    vulnerability
                        .data_source
                        .as_deref()
                        .and_then(crate::grype::safe_data_source)
                }),
                package: package_name(artifact.purl.as_deref())
                    .unwrap_or_else(|| artifact.name.clone()),
                version: artifact.version.clone(),
                purl: artifact.purl.clone(),
                source: repository_path(
                    artifact.locations.as_deref(),
                    &saved.source,
                    artifact.purl.as_deref(),
                    &directory_locations,
                ),
                severity: Severity::grype(&vulnerability.severity),
                priority,
                direct: matched.is_exact_direct_match(),
                fix,
                reported: raw.clone(),
                assessment_index: None,
            });
        }
    } else if saved.provider == "OSV" {
        let advisories = osv_advisories(&advisory_evidence);
        for (index, raw) in rows.into_iter().flatten().enumerate() {
            let id = raw["id"].as_str().unwrap_or_default();
            let purl = raw["purl"].as_str();
            let assessment_index = advisories
                .get(&(Some(id), raw["modified"].as_str()))
                .copied();
            let entry = assessment_index.map(|index| &advisory_evidence[index]);
            let package = purl.and_then(|value| value.parse::<PackageUrl>().ok());
            let version = package
                .as_ref()
                .and_then(PackageUrl::version)
                .unwrap_or_default()
                .to_owned();
            let fix = package.and_then(|mut value| {
                value.without_version();
                entry?["advisory"]["published_fixes"][value.to_string()]
                    .as_str()
                    .map(str::to_owned)
            });
            let assessment = entry.and_then(|entry| assessment(entry, purl.unwrap_or_default()));
            findings.push(Finding {
                index: index + 1,
                advisory: id.to_owned(),
                namespace: saved.provider.clone(),
                advisory_url: advisory_url(id, &saved.provider),
                package: package_name(purl)
                    .unwrap_or_else(|| purl.unwrap_or("Unknown package").to_owned()),
                version,
                purl: purl.map(str::to_owned),
                source: None,
                severity: Severity::cvss(assessment.and_then(|item| item["cvss"].as_f64())),
                priority: urgent(assessment),
                direct: false,
                fix,
                reported: raw.clone(),
                assessment_index,
            });
        }
    }
    for row in &findings {
        *counts.entry(row.severity).or_default() += 1;
    }
    let project = project_name(&saved.project).to_owned();
    Ok(Some(Evidence {
        project,
        scan: saved.scan_id,
        counts,
        findings,
        advisory_evidence,
        has_finding_data: rows.is_some_and(|rows| {
            saved.provider == "OSV"
                || (saved.provider == crate::grype::NAME
                    && (!rows.is_empty()
                        || crate::grype_remediation::read_report(&saved.scan_report).is_ok()))
        }),
    }))
}

pub(crate) fn project_name(value: &str) -> &str {
    let path = std::path::Path::new(value);
    if path.is_absolute() {
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("Project")
    } else {
        value
    }
}

fn repository_path(
    locations: Option<&[crate::grype::Location]>,
    source: &str,
    purl: Option<&str>,
    directory_locations: &BTreeSet<(&str, &str)>,
) -> Option<String> {
    if source.starts_with("container:") {
        return None;
    }
    let git = crate::discovery_sources::registered_remote(source)
        .ok()
        .flatten()
        .is_some();
    let locations = locations?;
    let paths = locations
        .iter()
        .map(|location| {
            if location.layer_id.is_some() {
                return None;
            }
            let path = &location.path;
            let path = source
                .strip_prefix("ase-directory:")
                .and_then(|root| {
                    path.strip_prefix(root.trim_end_matches('/'))?
                        .strip_prefix('/')
                })
                .or_else(|| {
                    (git || purl.is_some_and(|purl| directory_locations.contains(&(purl, path))))
                        .then(|| path.strip_prefix('/').unwrap_or(path))
                })
                .unwrap_or(path);
            (!path.contains(['\\', ':'])
                && !path.chars().any(char::is_control)
                && path.split('/').all(|part| !matches!(part, "" | "." | "..")))
            .then_some(path)
        })
        .collect::<Option<BTreeSet<_>>>()?;
    (paths.len() == 1).then(|| paths.first().unwrap().to_string())
}

fn package_name(purl: Option<&str>) -> Option<String> {
    let purl = purl?.parse::<PackageUrl>().ok()?;
    Some(match purl.namespace() {
        Some(namespace) => format!("{namespace}/{}", purl.name()),
        None => purl.name().to_owned(),
    })
}

fn osv_advisories(entries: &[Value]) -> BTreeMap<(Option<&str>, Option<&str>), usize> {
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            (
                (
                    entry["advisory"]["id"].as_str(),
                    entry["advisory"]["modified"].as_str(),
                ),
                index,
            )
        })
        .collect()
}

fn assessment<'a>(entry: &'a Value, purl: &str) -> Option<&'a Value> {
    entry["package_policies"][purl]
        .get("assessment")
        .or_else(|| entry.get("assessment"))
}

fn urgent(assessment: Option<&Value>) -> Option<i64> {
    Priority::deserialize(assessment?.get("priority")?)
        .ok()?
        .urgent_rank()
}

fn osv_priorities(scan: &Value, report: &Value) -> BTreeMap<(String, String), i64> {
    let entries = report["advisories"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let advisories = osv_advisories(entries);
    let mut ranks = BTreeMap::new();
    for row in scan["provider_report"]["findings"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let (Some(id), Some(purl)) = (row["id"].as_str(), row["purl"].as_str()) else {
            continue;
        };
        let Some(index) = advisories.get(&(Some(id), row["modified"].as_str())) else {
            continue;
        };
        let entry = &entries[*index];
        if !entry["advisory"]["withdrawn"].is_null() {
            continue;
        }
        let Some(rank) = urgent(assessment(entry, purl)) else {
            continue;
        };
        for alias in std::iter::once(id).chain(
            entry["advisory"]["aliases"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        ) {
            let current = ranks
                .entry((alias.to_owned(), purl.to_owned()))
                .or_insert(rank);
            *current = (*current).max(rank);
        }
    }
    ranks
}

pub(crate) fn advisory_url(id: &str, provider: &str) -> Option<String> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    if id.starts_with("GHSA-") {
        Some(format!("https://github.com/advisories/{id}"))
    } else if provider == "OSV" && !matches!(id, "." | "..") {
        Some(format!("https://osv.dev/vulnerability/{id}"))
    } else if id.starts_with("CVE-") {
        Some(format!("https://www.cve.org/CVERecord?id={id}"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_syft_paths_require_matching_inventory_evidence() {
        let location = |path: &str, layer_id: Option<&str>| crate::grype::Location {
            path: path.into(),
            layer_id: layer_id.map(str::to_owned),
        };
        let purl = "pkg:npm/example@1.0.0";
        let paths = BTreeSet::from([(purl, "/package-lock.json")]);
        let resolve = |locations: &[crate::grype::Location], package| {
            repository_path(
                Some(locations),
                "ase-directory:/workspace/app",
                package,
                &paths,
            )
        };
        let lockfile = [location("/package-lock.json", None)];
        assert_eq!(
            resolve(&lockfile, Some(purl)).as_deref(),
            Some("package-lock.json")
        );
        assert!(resolve(&lockfile, Some("pkg:npm/example@2.0.0")).is_none());
        assert!(
            resolve(
                &[location("/package-lock.json", Some("sha256:layer"))],
                Some(purl)
            )
            .is_none()
        );
        assert!(
            resolve(
                &[
                    location("/package-lock.json", None),
                    location("/other.lock", None)
                ],
                Some(purl)
            )
            .is_none()
        );
        assert_eq!(
            resolve(&[location("/workspace/app/other.lock", None)], Some(purl)).as_deref(),
            Some("other.lock")
        );
    }
}
