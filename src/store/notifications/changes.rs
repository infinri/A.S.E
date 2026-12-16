use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    correlation::versioned_purl,
    grype_remediation::{
        direct_application_selector, direct_dpkg_selector, read_report, verified_fixed_version,
    },
    grype_triage::Severity,
    inventory::{Applicability, DependencyScope, Inventory, classify_dependency_use},
};

#[derive(Clone, Copy, Deserialize, Ord, PartialOrd, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    Discovered,
    SeverityChanged,
    FixAvailable,
    PriorityEscalated,
    Reopened,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Change {
    pub(crate) advisory: String,
    pub(crate) purl: Option<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty", default)]
    pub(crate) related_advisories: BTreeSet<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub(crate) finding_ids: Vec<usize>,
    pub(crate) reasons: BTreeSet<Reason>,
}

#[derive(Clone, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(in crate::store) struct Material {
    severity: Option<String>,
    fixes: BTreeSet<String>,
}

impl Material {
    fn compare(&self, previous: &Self) -> BTreeSet<Reason> {
        let mut reasons = BTreeSet::new();
        if self.severity.is_some() && self.severity != previous.severity {
            reasons.insert(Reason::SeverityChanged);
        }
        if self.fixes.difference(&previous.fixes).next().is_some() {
            reasons.insert(Reason::FixAvailable);
        }
        reasons
    }
}

#[derive(Clone)]
pub(in crate::store) struct Candidate {
    pub(in crate::store) change: Change,
    pub(in crate::store) material: Material,
    exact_occurrence: bool,
}

impl Candidate {
    pub(in crate::store) fn occurrence_purl(&self) -> Option<&str> {
        self.change
            .purl
            .as_deref()
            .filter(|_| self.exact_occurrence)
    }
}

pub(in crate::store) type Candidates = BTreeMap<[u8; 32], Candidate>;

fn selector(value: impl Serialize) -> Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(&value)?).into())
}

pub(in crate::store) fn grype_candidates(
    raw: &[u8],
    evidence: Option<(&Inventory, &str)>,
) -> Result<Candidates> {
    let report = read_report(raw)?;
    let locations = evidence
        .map(|(inventory, _)| inventory.dependency_locations())
        .unwrap_or_default();
    let graph = evidence.and_then(|(inventory, _)| crate::graph::dependency_report(inventory));
    let mut candidates = BTreeMap::new();
    for (index, finding) in report.findings.iter().enumerate() {
        let artifact = &finding.artifact;
        let advisory = &finding.vulnerability;
        if let (Some(inventory_purl), Some((_, source))) = (artifact.purl.as_deref(), evidence) {
            let paths = artifact
                .locations
                .iter()
                .flatten()
                .map(|location| location.path.as_str())
                .chain(locations.get(inventory_purl).into_iter().flatten().copied())
                .map(|path| crate::grype_triage::source_relative_location(path, source))
                .collect::<Vec<_>>();
            let corroborated = graph
                .as_ref()
                .is_some_and(|graph| graph.dependency_path(inventory_purl).is_some());
            if classify_dependency_use("unknown", DependencyScope::Unknown, &paths, corroborated)
                == Applicability::InactiveTestData
            {
                continue;
            }
        }
        let purl = artifact
            .purl
            .as_deref()
            .and_then(|purl| versioned_purl(purl, Some(&artifact.version)));
        let fallback = (&artifact.package_type, &artifact.name, &artifact.version);
        let digest = selector((
            crate::grype::NAME,
            &advisory.namespace,
            &advisory.id,
            &purl,
            purl.is_none().then_some(fallback),
        ))?;
        let candidate = candidates.entry(digest).or_insert_with(|| Candidate {
            change: Change {
                advisory: advisory.id.clone(),
                purl,
                related_advisories: BTreeSet::new(),
                finding_ids: Vec::new(),
                reasons: BTreeSet::new(),
            },
            material: Material::default(),
            exact_occurrence: false,
        });
        candidate.exact_occurrence |= direct_application_selector(finding).is_some()
            || direct_dpkg_selector(&report, finding).is_some();
        candidate.change.finding_ids.push(index + 1);
        let severity = Severity::from_report(&advisory.severity);
        if severity != Severity::Unknown
            && candidate
                .material
                .severity
                .as_deref()
                .is_none_or(|recorded| severity < Severity::from_report(recorded))
        {
            candidate.material.severity = Some(severity.label().to_owned());
        }
        if let Some(fix) = verified_fixed_version(&report, finding) {
            candidate.material.fixes.insert(fix.to_owned());
        }
    }
    Ok(candidates)
}

pub(in crate::store) fn osv_candidate(
    entry: Option<&serde_json::Value>,
    matched_revision: Option<&str>,
    advisory: String,
    purl: String,
) -> Result<([u8; 32], Candidate)> {
    let digest = selector(("OSV", &advisory, &purl))?;
    let mut material = Material::default();
    if let Some(entry) = entry
        && let Ok(package) = purl.parse::<packageurl::PackageUrl>()
    {
        let key = crate::osv::package_selector_key(&package);
        material.severity = [
            &entry["package_policies"][&purl]["assessment"],
            &entry["package_assessments"][&key],
            &entry["assessment"],
        ]
        .into_iter()
        .find(|assessment| assessment.is_object())
        .and_then(|assessment| assessment["cvss"].as_f64())
        .map(|score| score.to_string());
        if matched_revision
            .is_some_and(|revision| entry["advisory"]["modified"].as_str() == Some(revision))
            && let Some(fix) = crate::osv::saved_published_fix(&entry["advisory"], &package)
        {
            material.fixes.insert(fix.to_owned());
        }
    }
    Ok((
        digest,
        Candidate {
            change: Change {
                advisory,
                purl: Some(purl),
                related_advisories: BTreeSet::new(),
                finding_ids: Vec::new(),
                reasons: BTreeSet::new(),
            },
            material,
            exact_occurrence: true,
        },
    ))
}

pub(in crate::store) fn merge_osv_changes(
    changes: Vec<(Change, Material)>,
    advisories: &BTreeMap<&str, &Value>,
    revisions: &BTreeMap<(&str, &str), &str>,
) -> Vec<Change> {
    let mut distinct = BTreeMap::<_, Change>::new();
    let mut unmatched = Vec::new();
    for (change, material) in changes {
        let Some(purl) = change.purl.as_deref() else {
            unmatched.push(change);
            continue;
        };
        let Some(advisory) = advisories
            .get(change.advisory.as_str())
            .map(|entry| &entry["advisory"])
            .filter(|advisory| {
                revisions
                    .get(&(change.advisory.as_str(), purl))
                    .is_some_and(|revision| advisory["modified"].as_str() == Some(*revision))
            })
        else {
            unmatched.push(change);
            continue;
        };
        let identity = crate::providers::single_advisory_identity(
            advisory["id"].as_str().unwrap_or_default(),
            advisory["aliases"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        );
        let Some(identity) = identity else {
            unmatched.push(change);
            continue;
        };
        distinct
            .entry((purl.to_owned(), identity, material))
            .and_modify(|previous| {
                previous.related_advisories.insert(change.advisory.clone());
                previous.reasons.extend(&change.reasons);
            })
            .or_insert(change);
    }
    unmatched.extend(distinct.into_values());
    unmatched
}

pub(in crate::store) fn prepare_change(
    candidate: &mut Candidate,
    previous: Option<Material>,
    legacy: Option<&Material>,
) -> Result<(bool, Vec<u8>)> {
    if let Some(previous) = previous.as_ref().or(legacy) {
        candidate
            .change
            .reasons
            .extend(candidate.material.compare(previous));
        // Unknown severity and omitted fix evidence do not erase a disclosure.
        if candidate.material.severity.is_none() {
            candidate.material.severity.clone_from(&previous.severity);
        }
        candidate
            .material
            .fixes
            .extend(previous.fixes.iter().cloned());
    } else if candidate.change.reasons.is_empty() {
        candidate.change.reasons.insert(Reason::Discovered);
    }
    let report = serde_json::to_vec(&candidate.material)?;
    Ok((!candidate.change.reasons.is_empty(), report))
}
