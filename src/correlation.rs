use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::grype;
use crate::osv::Osv;
use crate::providers::{
    AdvisoryProvider, Finding, is_cross_provider_id, is_cve, single_advisory_identity,
};
use crate::store::{Snapshot, StoredScan, advisory::AdvisoryStore};

#[derive(Deserialize)]
struct StoredGrypeReport {
    provider_report: GrypeReport,
}

#[derive(Deserialize)]
struct OsvReport {
    provider_report: ProviderReport<Finding>,
    coverage: Value,
    status: String,
    queried_purls: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct ProviderReport<T> {
    provider: String,
    findings: Vec<T>,
}

#[derive(Deserialize)]
struct GrypeReport {
    #[serde(flatten)]
    report: ProviderReport<Value>,
    coverage: Value,
}

#[derive(Deserialize)]
struct OsvEvaluation {
    provider: String,
    scan_id: i64,
    observed_at_unix_seconds: Option<i64>,
    advisories: Vec<EvaluatedAdvisory>,
}

#[derive(Deserialize)]
struct EvaluatedAdvisory {
    advisory: Advisory,
}

#[derive(Deserialize)]
struct Advisory {
    id: String,
    aliases: BTreeSet<String>,
    modified: Option<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    published_fixes: BTreeMap<String, String>,
}

impl Advisory {
    fn is_withdrawn(&self, assessed_at: Option<i64>) -> bool {
        assessed_at.map_or(self.withdrawn.is_some(), |at| {
            crate::evaluation::withdrawn_at(self.withdrawn.as_deref(), at).unwrap_or(true)
        })
    }
}

#[derive(Default, Serialize)]
struct FindingIndexes {
    osv: Vec<usize>,
    grype: Vec<usize>,
}

#[derive(Serialize)]
struct Correlation {
    purl: String,
    shared_advisory_id: String,
    finding_indexes: FindingIndexes,
}

#[derive(Serialize)]
struct Comparison {
    correlations: Vec<Correlation>,
    unmatched_finding_indexes: FindingIndexes,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    differences: Vec<Value>,
}

pub async fn correlate(store: AdvisoryStore<'_>, target: i64) -> Result<Value> {
    let snapshot = store.current_snapshot(target).await?;
    let osv_scan = store.latest_scan(target, Some(Osv.name())).await?;
    let grype_scan = store.latest_scan(target, Some(grype::NAME)).await?;
    let summarize = |scan: &Option<StoredScan>| {
        scan.as_ref().map(|scan| {
            json!({
                "scan_id": scan.id,
                "snapshot_id": scan.snapshot_id,
                "observation_id": scan.provenance.id,
                "completed_at": scan.completed_at,
                "current": is_current(scan, snapshot.as_ref()),
            })
        })
    };
    let sources = json!({ "osv": summarize(&osv_scan), "grype": summarize(&grype_scan) });
    let mut response = json!({
        "target": target,
        "snapshot_id": snapshot.as_ref().map(|snapshot| snapshot.id),
        "observation_id": snapshot.as_ref().map(|snapshot| snapshot.provenance.id),
        "scans": sources,
        "status": "insufficient_current_reports",
        "comparison": null,
    });

    let (Some(osv), Some(grype)) = (osv_scan.as_ref(), grype_scan.as_ref()) else {
        return Ok(response);
    };
    if !is_current(osv, snapshot.as_ref()) || !is_current(grype, snapshot.as_ref()) {
        return Ok(response);
    }

    let osv_report: OsvReport =
        serde_json::from_slice(&osv.report).context("invalid stored OSV report")?;
    let grype_report: StoredGrypeReport =
        serde_json::from_slice(&grype.report).context("invalid stored Grype report")?;
    let grype_report = grype_report.provider_report;
    ensure!(
        osv_report.provider_report.provider == Osv.name()
            && grype_report.report.provider == grype::NAME,
        "stored reports do not match their provider identities"
    );

    let evaluation = store.latest_evaluation_report(osv.id).await?;
    let evaluated: Option<OsvEvaluation> = evaluation
        .as_ref()
        .map(|(_, report)| serde_json::from_slice(report))
        .transpose()
        .context("invalid stored OSV evaluation report")?;
    // Refuse alias evidence that cannot be tied to this scan.
    let evaluated = evaluated
        .as_ref()
        .filter(|report| report.provider == Osv.name() && report.scan_id == osv.id);
    let comparison = compare(&osv_report, &grype_report, evaluated)?;
    let final_snapshot = store.current_snapshot(target).await?;
    ensure!(
        is_current(osv, final_snapshot.as_ref()) && is_current(grype, final_snapshot.as_ref()),
        "inventory selection changed during correlation; rerun correlate"
    );

    response["status"] = json!("compared");
    response["comparison"] = json!(comparison);
    response["coverage"] = json!({
        "osv": {
            "status": osv_report.status,
            "exact_selectors_recorded": osv_report.queried_purls.is_some(),
            "report": osv_report.coverage,
        },
        "grype": grype_report.coverage,
    });
    response["osv_alias_evaluation_id"] =
        json!(evaluated.and_then(|_| evaluation.map(|(id, _)| id)));
    response["findings"] = json!({
        "osv": osv_report.provider_report.findings,
        "grype": grype_report.report.findings,
    });
    Ok(response)
}

pub(crate) async fn remediation_conflict(
    store: AdvisoryStore<'_>,
    target: i64,
    grype_scan: i64,
    purl: &str,
    advisory: &str,
) -> Result<Option<Value>> {
    let report = correlate(store, target).await?;
    if !report["comparison"]["differences"].is_array() {
        return Ok(None);
    }
    ensure!(
        report["scans"]["grype"]["scan_id"].as_i64() == Some(grype_scan),
        "Grype evidence changed while preparing the plan; rerun remediation-plan"
    );
    Ok(finding_conflict(&report, grype::NAME, purl, advisory))
}

pub(crate) const REVIEW_PROVIDER_CONFLICT: &str = "Verify the affected package and fixed version against publisher evidence before approving an update.";

pub(crate) fn finding_conflict(
    report: &Value,
    provider: &str,
    purl: &str,
    advisory: &str,
) -> Option<Value> {
    let purl = registry_selector(purl)?;
    let comparison = &report["comparison"];
    let differences = comparison["differences"].as_array()?;
    let source = if provider == Osv.name() {
        "osv"
    } else {
        "grype"
    };
    let shared_ids: BTreeSet<_> = comparison["correlations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|group| group["purl"] == purl)
        .filter(|group| {
            group["finding_indexes"][source]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_u64)
                .filter_map(|index| usize::try_from(index).ok())
                .any(|index| {
                    let finding = &report["findings"][source][index];
                    if source == "osv" {
                        finding["id"] == advisory
                    } else {
                        finding["vulnerability"]["id"] == advisory
                    }
                })
        })
        .filter_map(|group| group["shared_advisory_id"].as_str())
        .collect();
    let relevant: Vec<_> = differences
        .iter()
        .filter(|difference| {
            difference["purl"] == purl
                && difference["shared_advisory_id"]
                    .as_str()
                    .is_some_and(|id| shared_ids.contains(id))
                && matches!(
                    difference["field"].as_str(),
                    Some("published_fixed_versions" | "withdrawn")
                )
        })
        .collect();
    (!relevant.is_empty()).then(|| {
        json!({
            "observation_id": report["observation_id"],
            "scans": report["scans"],
            "osv_evaluation_id": report["osv_alias_evaluation_id"],
            "differences": relevant,
        })
    })
}

fn is_current(scan: &StoredScan, snapshot: Option<&Snapshot>) -> bool {
    scan.is_current()
        && snapshot.is_some_and(|snapshot| {
            scan.snapshot_id == snapshot.id && scan.provenance.id == snapshot.provenance.id
        })
}

pub(crate) fn affected_aliases(raw: &[u8], scan_id: i64) -> BTreeMap<String, BTreeSet<String>> {
    serde_json::from_slice::<OsvEvaluation>(raw)
        .ok()
        .filter(|report| report.provider == Osv.name() && report.scan_id == scan_id)
        .into_iter()
        .flat_map(|report| {
            let assessed_at = report.observed_at_unix_seconds;
            report
                .advisories
                .into_iter()
                .map(|entry| entry.advisory)
                .filter(move |advisory| !advisory.is_withdrawn(assessed_at))
        })
        .map(|advisory| (advisory.id, advisory.aliases))
        .collect()
}

fn compare(
    osv: &OsvReport,
    grype: &GrypeReport,
    evaluation: Option<&OsvEvaluation>,
) -> Result<Comparison> {
    let selectors = osv.queried_purls.as_deref().unwrap_or_default();
    ensure!(
        selectors.windows(2).all(|pair| pair[0] < pair[1]),
        "stored OSV scan selectors are out of order or duplicated"
    );
    let advisories: BTreeMap<_, _> = evaluation
        .into_iter()
        .flat_map(|report| &report.advisories)
        .map(|entry| (entry.advisory.id.as_str(), &entry.advisory))
        .collect();
    let assessed_at = evaluation.and_then(|report| report.observed_at_unix_seconds);
    let matched_advisory = |finding: &Finding| {
        advisories
            .get(finding.id.as_str())
            .copied()
            .filter(|advisory| advisory.modified.as_deref() == Some(&finding.modified))
    };
    let osv_packages: Vec<_> = osv
        .provider_report
        .findings
        .iter()
        .map(|finding| {
            (selectors.binary_search(&finding.purl).is_ok())
                .then(|| registry_selector(&finding.purl))
                .flatten()
        })
        .collect();
    // Identity claims from one package or version do not apply to another.
    let mut identities = BTreeMap::<&str, BTreeMap<&str, Option<&str>>>::new();
    for (finding, purl) in osv.provider_report.findings.iter().zip(&osv_packages) {
        let Some((purl, advisory)) = purl
            .as_deref()
            .zip(matched_advisory(finding))
            .filter(|(_, advisory)| !advisory.is_withdrawn(assessed_at))
        else {
            continue;
        };
        let aliases = advisory.aliases.iter().map(String::as_str);
        let identity = single_advisory_identity(&finding.id, aliases.clone());
        let claims = identities.entry(purl).or_default();
        for id in std::iter::once(finding.id.as_str())
            .chain(aliases.filter(|id| is_cross_provider_id(id)))
        {
            let identity = if is_cve(id) { Some(id) } else { identity };
            claims
                .entry(id)
                .and_modify(|known| {
                    if *known != identity {
                        *known = None;
                    }
                })
                .or_insert(identity);
        }
    }

    let identity = |purl: &str, id: &str| identities.get(purl)?.get(id).copied().flatten();
    let mut candidates = BTreeMap::<String, BTreeMap<&str, FindingIndexes>>::new();
    for (index, finding) in grype.report.findings.iter().enumerate() {
        if let Some((purl, id)) = grype_identity(finding) {
            let key = identity(&purl, id).unwrap_or(id);
            candidates
                .entry(purl)
                .or_default()
                .entry(key)
                .or_default()
                .grype
                .push(index);
        }
    }

    let mut unmatched_osv = Vec::new();
    let mut unmatched_grype = vec![true; grype.report.findings.len()];
    for (index, (finding, purl)) in osv
        .provider_report
        .findings
        .iter()
        .zip(&osv_packages)
        .enumerate()
    {
        if let Some(purl) = purl.as_deref()
            && let Some(groups) = candidates.get_mut(purl)
            && let Some(group) = groups.get_mut(identity(purl, &finding.id).unwrap_or(&finding.id))
        {
            group.osv.push(index);
        } else {
            unmatched_osv.push(index);
        }
    }

    let mut correlations = Vec::new();
    let mut differences = Vec::new();
    for (purl, groups) in candidates {
        for (identity, indexes) in groups {
            if !indexes.osv.is_empty() {
                for &index in &indexes.grype {
                    unmatched_grype[index] = false;
                }
                let grype_findings = indexes.grype.iter().map(|&i| &grype.report.findings[i]);
                let grype_ids = grype_findings
                    .clone()
                    .filter_map(grype_id)
                    .collect::<BTreeSet<_>>();
                let id = if grype_ids.contains(identity) {
                    identity
                } else {
                    grype_ids.first().copied().unwrap_or(identity)
                };
                let osv_advisories = indexes
                    .osv
                    .iter()
                    .filter_map(|&i| matched_advisory(&osv.provider_report.findings[i]));
                record_differences(
                    &mut differences,
                    &purl,
                    id,
                    assessed_at,
                    osv_advisories,
                    grype_findings,
                )?;
                correlations.push(Correlation {
                    purl: purl.clone(),
                    shared_advisory_id: id.to_owned(),
                    finding_indexes: indexes,
                });
            }
        }
    }
    Ok(Comparison {
        correlations,
        differences,
        unmatched_finding_indexes: FindingIndexes {
            osv: unmatched_osv,
            grype: unmatched_grype
                .into_iter()
                .enumerate()
                .filter_map(|(index, unmatched)| unmatched.then_some(index))
                .collect(),
        },
    })
}

fn record_differences<'a>(
    differences: &mut Vec<Value>,
    purl: &str,
    id: &str,
    assessed_at: Option<i64>,
    osv_advisories: impl Iterator<Item = &'a Advisory> + Clone,
    grype_findings: impl Iterator<Item = &'a Value>,
) -> Result<()> {
    let package = purl.parse::<PackageUrl>()?;
    let key = crate::osv::package_selector_key(&package);
    let osv_fixes = osv_advisories
        .clone()
        .filter(|advisory| !advisory.is_withdrawn(assessed_at))
        .filter_map(|advisory| advisory.published_fixes.get(&key).map(String::as_str))
        .collect::<BTreeSet<_>>();
    let grype_fixes = grype_findings
        .filter(|finding| finding["vulnerability"]["fix"]["state"] == "fixed")
        .flat_map(|finding| {
            finding["vulnerability"]["fix"]["versions"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .filter_map(Value::as_str)
        .collect::<BTreeSet<_>>();
    let versions = |fixes: &BTreeSet<&'a str>| {
        fixes
            .iter()
            .map(|fix| crate::inventory::comparison_version(package.ty(), fix))
            .collect::<BTreeSet<_>>()
    };
    let normalized_osv = versions(&osv_fixes);
    if normalized_osv.len() > 1
        || (!osv_fixes.is_empty()
            && !grype_fixes.is_empty()
            && normalized_osv != versions(&grype_fixes))
    {
        differences.push(json!({"purl": purl, "shared_advisory_id": id, "field": "published_fixed_versions", "osv": osv_fixes, "grype": grype_fixes}));
    }
    let withdrawals = osv_advisories
        .filter(|advisory| advisory.is_withdrawn(assessed_at))
        .filter_map(|advisory| advisory.withdrawn.as_deref())
        .collect::<BTreeSet<_>>();
    if !withdrawals.is_empty() {
        differences.push(json!({"purl": purl, "shared_advisory_id": id, "field": "withdrawn", "osv": withdrawals, "grype": "reported_match"}));
    }
    Ok(())
}

fn grype_identity(finding: &Value) -> Option<(String, &str)> {
    let report = grype::Finding::deserialize(finding).ok()?;
    let (purl, _) = crate::grype_remediation::direct_application_selector(&report)?;
    let searched_name = report.direct_package_name.as_deref()?;
    if purl.ty() != "maven" && !crate::inventory::matches_registry_name(&purl, searched_name) {
        return None;
    }
    Some((
        crate::inventory::canonical_registry_purl(purl).to_string(),
        grype_id(finding)?,
    ))
}

fn grype_id(finding: &Value) -> Option<&str> {
    finding["vulnerability"]["id"].as_str()
}

fn registry_selector(value: &str) -> Option<String> {
    let purl = value.parse::<PackageUrl>().ok()?;
    crate::osv::supports_package(&purl, value.len())
        .then(|| crate::inventory::canonical_registry_purl(purl).to_string())
}

pub(crate) fn versioned_purl(value: &str, declared_version: Option<&str>) -> Option<String> {
    let purl = value.parse::<PackageUrl>().ok()?;
    let version = purl.version()?;
    (!version.is_empty() && declared_version.is_none_or(|declared| declared == version))
        .then(|| purl.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        InventoryContext, InventoryOrigin, Store, lifecycle::EvaluationEvidence,
        mysql::MysqlInventory, postgres::PostgresInventory,
    };

    const PURL: &str = "pkg:npm/correlation-fixture@1.0.0";
    const OTHER_VERSION: &str = "pkg:npm/correlation-fixture@2.0.0";
    const CVE: &str = "CVE-2026-10000";
    const EXACT_ID: &str = "CVE-2026-10001";
    const UNSOURCED_ID: &str = "CVE-2026-10002";
    const GHSA: &str = "GHSA-35jh-r3h4-6jhm";
    const REVISION: &str = "2026-12-01T00:00:00Z";

    #[test]
    fn ambiguous_advisory_ids_cannot_establish_equivalence() {
        assert_eq!(single_advisory_identity(GHSA, [CVE]), Some(CVE));
        assert_eq!(single_advisory_identity(CVE, [CVE, GHSA]), Some(CVE));
        assert_eq!(single_advisory_identity(GHSA, [CVE, EXACT_ID]), None);
        assert_eq!(
            single_advisory_identity("RUSTSEC-2026-1000", [GHSA]),
            Some(GHSA)
        );
    }

    #[test]
    fn rollback_aliases_require_the_original_osv_evaluation() -> Result<()> {
        let mut evidence = json!({"provider":"OSV","scan_id":7,"advisories":[
            {"advisory":{"id":GHSA,"aliases":[CVE],"withdrawn":null}},
            {"advisory":{"id":EXACT_ID,"aliases":[UNSOURCED_ID],"withdrawn":"2026-12-01"}}
        ]});
        let report = serde_json::to_vec(&evidence)?;
        assert_eq!(
            affected_aliases(&report, 7),
            BTreeMap::from([(GHSA.to_owned(), BTreeSet::from([CVE.to_owned()]))])
        );
        assert!(affected_aliases(&report, 8).is_empty());
        evidence["advisories"][1]["advisory"]["withdrawn"] = json!(REVISION);
        evidence["observed_at_unix_seconds"] = json!(0);
        assert_eq!(
            affected_aliases(&serde_json::to_vec(&evidence)?, 7).len(),
            2
        );
        evidence["observed_at_unix_seconds"] = json!(2_000_000_000);
        assert_eq!(
            affected_aliases(&serde_json::to_vec(&evidence)?, 7).len(),
            1
        );
        evidence["provider"] = json!("grype");
        assert!(affected_aliases(&serde_json::to_vec(&evidence)?, 7).is_empty());
        assert!(affected_aliases(b"{}", 7).is_empty());
        Ok(())
    }

    fn osv_match(purl: &str, id: &str) -> Value {
        json!({"purl": purl, "id": id, "modified": REVISION})
    }

    fn grype_match(purl: &str, version: &str, id: &str) -> Value {
        json!({
            "artifact": {"name": "correlation-fixture", "type": "npm", "purl": purl, "version": version},
            "vulnerability": {"id": id, "namespace": "github:language:javascript", "severity": "High", "fix": {"state":"fixed", "versions":["1.2.0"]}},
            "match_types": ["exact-direct-match"],
            "direct_package_name": "correlation-fixture",
        })
    }

    async fn verify_correlations(store: AdvisoryStore<'_>, snapshot: &Snapshot) -> Result<()> {
        let target = snapshot.target_id;
        let osv_findings = [
            osv_match(PURL, GHSA),
            osv_match(PURL, EXACT_ID),
            osv_match(OTHER_VERSION, CVE),
            osv_match("pkg:npm/correlation-fixture@3.0.0", CVE),
        ];
        let osv = json!({
            "status": "partial",
            "coverage": {"package_queries": 2, "skipped": [{"name": "unsupported"}]},
            "queried_purls": [PURL, OTHER_VERSION],
            "provider_report": {"provider": "OSV", "findings": osv_findings},
        });
        let osv_id = store
            .record_osv_scan(snapshot, None, &serde_json::to_vec(&osv)?, None)
            .await?;
        let missing = correlate(store, target).await?;
        assert_eq!(missing["status"], "insufficient_current_reports");
        assert_eq!(missing["scans"]["osv"]["scan_id"], osv_id);
        assert!(missing["scans"]["grype"].is_null());
        assert!(missing["comparison"].is_null());

        let mut grype_findings = [
            grype_match(PURL, "1.0.0", CVE),
            grype_match(PURL, "1.0.0", EXACT_ID),
            grype_match(OTHER_VERSION, "2.0.0", CVE),
            grype_match(PURL, "1.0.0", UNSOURCED_ID),
            grype_match("pkg:npm/correlation-fixture@3.0.0", "3.0.0", CVE),
            grype_match(
                "pkg:npm/correlation-fixture@1.0.0?scope=private",
                "1.0.0",
                CVE,
            ),
            grype_match(PURL, "1.0.0", GHSA),
            grype_match(PURL, "1.0.0", CVE),
            grype_match(OTHER_VERSION, "2.0.0", GHSA),
            grype_match(PURL, "2.0.0", CVE),
        ];
        grype_findings[7]["match_types"] = json!(["cpe-match"]);
        let grype = json!({
            "provider_report": {
                "provider": grype::NAME,
                "coverage": {"inventory_components": 2, "provider_matches": 10, "provider_ignored_matches": 1},
                "findings": grype_findings,
            },
        });
        let grype_id = store
            .record_scan(snapshot, grype::NAME, &serde_json::to_vec(&grype)?)
            .await?;
        let direct = correlate(store, target).await?;
        assert_eq!(direct["status"], "compared");
        assert_eq!(
            direct["comparison"]["correlations"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            direct["comparison"]["correlations"][0]["shared_advisory_id"],
            EXACT_ID
        );
        assert!(direct["osv_alias_evaluation_id"].is_null());

        let osv_scan = store.latest_scan(target, Some(Osv.name())).await?.unwrap();
        let evidence = EvaluationEvidence {
            grype_rollbacks: &[],
            matches: &[],
            queried_purls: None,
            routing: None,
        };
        let with_aliases = json!({
            "provider": "OSV",
            "scan_id": osv_id,
            "advisories": [
                {"advisory": {"id": GHSA, "aliases": [CVE, "GHSA-invalid"], "modified": REVISION, "withdrawn": null, "published_fixes": {"pkg:npm/correlation-fixture":"1.1.0"}}},
                {"advisory": {"id": EXACT_ID, "aliases": [UNSOURCED_ID], "modified": REVISION, "withdrawn": REVISION}},
                {"advisory": {"id": CVE, "aliases": [GHSA], "modified": "2026-12-02T00:00:00Z", "withdrawn": null}},
            ],
        });
        let evaluation = store
            .record_evaluation(
                target,
                &osv_scan,
                0,
                &serde_json::to_vec(&with_aliases)?,
                evidence,
                None,
            )
            .await?;
        let report = correlate(store, target).await?;
        assert_eq!(report["osv_alias_evaluation_id"], evaluation);
        assert_eq!(report["scans"]["grype"]["scan_id"], grype_id);
        assert_eq!(report["snapshot_id"], snapshot.id);
        assert_eq!(report["observation_id"], snapshot.provenance.id);
        assert_eq!(report["coverage"]["osv"]["status"], "partial");
        assert_eq!(report["coverage"]["grype"]["provider_ignored_matches"], 1);
        assert_eq!(
            report["findings"],
            json!({"grype": grype_findings, "osv": osv_findings})
        );
        assert_eq!(
            report["comparison"],
            json!({
                "correlations": [
                    {"purl": PURL, "shared_advisory_id": CVE, "finding_indexes": {"osv":[0], "grype":[0, 6]}},
                    {"purl": PURL, "shared_advisory_id": EXACT_ID, "finding_indexes": {"osv":[1], "grype":[1]}},
                    {"purl": OTHER_VERSION, "shared_advisory_id": CVE, "finding_indexes": {"osv":[2], "grype":[2]}},
                ],
                "unmatched_finding_indexes": {"osv": [3], "grype": [3, 4, 5, 7, 8, 9]},
                "differences": [
                    {"purl": PURL, "shared_advisory_id": CVE, "field": "published_fixed_versions", "osv": ["1.1.0"], "grype": ["1.2.0"]},
                    {"purl": PURL, "shared_advisory_id": EXACT_ID, "field": "withdrawn", "osv": [REVISION], "grype": "reported_match"},
                ],
            })
        );
        assert_eq!(store.evaluation_generation(osv_id).await?, evaluation);
        assert_eq!(store.evaluation_generation(grype_id).await?, 0);

        // A new scan of the same observation must use its own alias evidence.
        let new_id = store
            .record_osv_scan(snapshot, Some(osv_id), &serde_json::to_vec(&osv)?, None)
            .await?;
        let exact_again = correlate(store, target).await?;
        assert_eq!(exact_again["scans"]["osv"]["scan_id"], new_id);
        assert!(exact_again["osv_alias_evaluation_id"].is_null());
        assert_eq!(exact_again["comparison"], direct["comparison"]);
        Ok(())
    }

    macro_rules! exercise {
        ($store:expr) => {{
            let backend = $store;
            let store = AdvisoryStore::from(&backend);
            let target = backend
                .add_target("correlation", "fixture:correlation", None)
                .await?
                .id;
            let initial = backend
                .import_inventory(
                    target,
                    b"fixture",
                    2,
                    InventoryOrigin::Import,
                    InventoryContext::Declared,
                )
                .await?;
            verify_correlations(store, &initial).await?;

            let replacement = backend
                .import_inventory(
                    target,
                    b"fixture",
                    2,
                    InventoryOrigin::Import,
                    InventoryContext::Deployed,
                )
                .await?;
            assert_eq!(replacement.id, initial.id);
            assert_ne!(replacement.provenance.id, initial.provenance.id);
            let stale = correlate(store, target).await?;
            assert_eq!(stale["status"], "insufficient_current_reports");
            assert_eq!(stale["scans"]["osv"]["current"], false);
            assert_eq!(stale["scans"]["grype"]["current"], false);
            assert!(stale["comparison"].is_null());
            Ok(())
        }};
    }

    #[tokio::test]
    async fn sqlite_provider_correlation_contract() -> Result<()> {
        let temp = tempfile::tempdir()?;
        exercise!(Store::open(&temp.path().join("test.db")).await?)
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS PostgreSQL test database and optional CA file"]
    async fn postgres_provider_correlation_contract() -> Result<()> {
        let ca = std::env::var_os("ASE_TEST_POSTGRES_CA_FILE").map(std::path::PathBuf::from);
        exercise!(PostgresInventory::open("ASE_TEST_POSTGRES_URL", ca.as_deref()).await?)
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MySQL test database and optional CA file"]
    async fn mysql_provider_correlation_contract() -> Result<()> {
        let ca = std::env::var_os("ASE_TEST_MYSQL_CA_FILE").map(std::path::PathBuf::from);
        exercise!(MysqlInventory::open("ASE_TEST_MYSQL_URL", ca.as_deref()).await?)
    }

    #[tokio::test]
    #[ignore = "requires a dedicated TLS MariaDB test database and optional CA file"]
    async fn mariadb_provider_correlation_contract() -> Result<()> {
        let ca = std::env::var_os("ASE_TEST_MARIADB_CA_FILE").map(std::path::PathBuf::from);
        exercise!(MysqlInventory::open("ASE_TEST_MARIADB_URL", ca.as_deref()).await?)
    }
}
