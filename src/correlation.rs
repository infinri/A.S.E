use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::evaluation::is_ghsa;
use crate::grype;
use crate::intelligence::is_cve;
use crate::osv::Osv;
use crate::providers::{AdvisoryProvider, Finding};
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
    withdrawn: Option<String>,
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

fn is_current(scan: &StoredScan, snapshot: Option<&Snapshot>) -> bool {
    scan.current_inventory
        && scan.current_provenance
        && snapshot.is_some_and(|snapshot| {
            scan.snapshot_id == snapshot.id && scan.provenance.id == snapshot.provenance.id
        })
}

pub(crate) fn affected_aliases(raw: &[u8], scan_id: i64) -> BTreeMap<String, BTreeSet<String>> {
    serde_json::from_slice::<OsvEvaluation>(raw)
        .ok()
        .filter(|report| report.provider == Osv.name() && report.scan_id == scan_id)
        .into_iter()
        .flat_map(|report| report.advisories)
        .map(|entry| entry.advisory)
        .filter(|advisory| advisory.withdrawn.is_none())
        .map(|advisory| (advisory.id, advisory.aliases))
        .collect()
}

fn compare(
    osv: &OsvReport,
    grype: &GrypeReport,
    evaluation: Option<&OsvEvaluation>,
) -> Result<Comparison> {
    let mut candidates = BTreeMap::<String, BTreeMap<&str, FindingIndexes>>::new();
    for (index, finding) in grype.report.findings.iter().enumerate() {
        if let Some((purl, id)) = grype_identity(finding) {
            candidates
                .entry(purl)
                .or_default()
                .entry(id)
                .or_default()
                .grype
                .push(index);
        }
    }

    let aliases: BTreeMap<_, _> = evaluation
        .into_iter()
        .flat_map(|report| &report.advisories)
        .map(|entry| &entry.advisory)
        .filter(|advisory| advisory.withdrawn.is_none())
        .map(|advisory| (advisory.id.as_str(), &advisory.aliases))
        .collect();
    let mut unmatched_osv = Vec::new();
    let mut unmatched_grype = vec![true; grype.report.findings.len()];
    let selectors = osv.queried_purls.as_deref().unwrap_or_default();
    ensure!(
        selectors.windows(2).all(|pair| pair[0] < pair[1]),
        "stored OSV scan selectors are out of order or duplicated"
    );

    for (index, finding) in osv.provider_report.findings.iter().enumerate() {
        let mut matched = false;
        if selectors.binary_search(&finding.purl).is_ok()
            && let Some(purl) = versioned_purl(&finding.purl, None)
            && let Some(groups) = candidates.get_mut(&purl)
        {
            let aliases = aliases
                .get(finding.id.as_str())
                .into_iter()
                .flat_map(|aliases| {
                    aliases
                        .iter()
                        .map(String::as_str)
                        .filter(|alias| *alias != finding.id)
                });
            for id in std::iter::once(finding.id.as_str()).chain(aliases) {
                if let Some(group) = groups.get_mut(id) {
                    group.osv.push(index);
                    matched = true;
                }
            }
        }
        if !matched {
            unmatched_osv.push(index);
        }
    }

    let mut correlations = Vec::new();
    for (purl, groups) in candidates {
        for (id, indexes) in groups {
            if !indexes.osv.is_empty() {
                for &index in &indexes.grype {
                    unmatched_grype[index] = false;
                }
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

fn grype_identity(finding: &Value) -> Option<(String, &str)> {
    let id = finding["vulnerability"]["id"].as_str()?;
    if !is_cve(id) && !is_ghsa(id) {
        return None;
    }
    let artifact = &finding["artifact"];
    let version = artifact["version"].as_str()?;
    Some((
        versioned_purl(artifact["purl"].as_str()?, Some(version))?,
        id,
    ))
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
        evidence["provider"] = json!("grype");
        assert!(affected_aliases(&serde_json::to_vec(&evidence)?, 7).is_empty());
        assert!(affected_aliases(b"{}", 7).is_empty());
        Ok(())
    }

    fn osv_match(purl: &str, id: &str) -> Value {
        json!({"purl": purl, "id": id, "modified": "2026-12-01T00:00:00Z"})
    }

    fn grype_match(purl: &str, version: &str, id: &str) -> Value {
        json!({
            "artifact": {"name": "correlation-fixture", "type": "npm", "purl": purl, "version": version},
            "vulnerability": {"id": id, "namespace": "github:language:javascript", "severity": "High"},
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

        let grype_findings = [
            grype_match(PURL, "1.0.0", CVE),
            grype_match(PURL, "1.0.0", EXACT_ID),
            grype_match(PURL, "2.0.0", CVE),
            grype_match(PURL, "1.0.0", UNSOURCED_ID),
            grype_match("pkg:npm/correlation-fixture@3.0.0", "3.0.0", CVE),
            grype_match(
                "pkg:npm/correlation-fixture@1.0.0?scope=private",
                "1.0.0",
                CVE,
            ),
        ];
        let grype = json!({
            "provider_report": {
                "provider": grype::NAME,
                "coverage": {"inventory_components": 2, "provider_matches": 6, "provider_ignored_matches": 1},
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
            1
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
                {"advisory": {"id": GHSA, "aliases": [CVE, "GHSA-invalid"], "withdrawn": null}},
                {"advisory": {"id": EXACT_ID, "aliases": [UNSOURCED_ID], "withdrawn": "2026-12-01T00:00:00Z"}},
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
                    {"purl": PURL, "shared_advisory_id": CVE, "finding_indexes": {"osv":[0], "grype":[0]}},
                    {"purl": PURL, "shared_advisory_id": EXACT_ID, "finding_indexes": {"osv":[1], "grype":[1]}},
                ],
                "unmatched_finding_indexes": {"osv": [2, 3], "grype": [2, 3, 4, 5]},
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
