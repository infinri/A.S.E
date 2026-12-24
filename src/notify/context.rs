use std::collections::BTreeSet;

use anyhow::{Context, Result};
use packageurl::PackageUrl;
use serde::Serialize;
use serde_json::Value;

use crate::inventory::DependencyScope;
use crate::store::{
    advisory::AdvisoryStore,
    notifications::{Change, DeliveryLease},
};

const FINDINGS_LIMIT: usize = 5;

#[derive(Serialize)]
pub(super) struct FindingContext {
    advisory: String,
    package: String,
    affected_version: Option<String>,
    published_fix: Option<String>,
    advisory_url: Option<String>,
    dependency_relationship: &'static str,
    dependency_scope: DependencyScope,
    dependency_path: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision: Option<crate::priority::SavedDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider_conflict: Option<Value>,
    #[serde(skip)]
    severity: String,
    #[serde(skip)]
    applicability: &'static str,
    #[serde(skip)]
    software: String,
    #[serde(skip)]
    epss: Option<f64>,
}

// One bounded sample per delivery run. Never cache errors or rendered provider payloads.
#[derive(Default)]
pub(super) struct FindingSample {
    key: Option<(i64, i64)>,
    changes: Option<Vec<Change>>,
    findings: Vec<FindingContext>,
}

impl FindingSample {
    pub(super) async fn get(
        &mut self,
        store: AdvisoryStore<'_>,
        lease: &DeliveryLease,
        changes: Option<&[Change]>,
    ) -> Result<&[FindingContext]> {
        let key = (lease.target_id, lease.evaluation_id);
        if self.key != Some(key) || self.changes.as_deref() != changes {
            self.findings = findings_context(store, lease, changes).await?;
            self.key = Some(key);
            self.changes = changes.map(<[Change]>::to_vec);
        }
        Ok(&self.findings)
    }
}

async fn findings_context(
    store: AdvisoryStore<'_>,
    lease: &DeliveryLease,
    changes: Option<&[Change]>,
) -> Result<Vec<FindingContext>> {
    let Some((provider, raw, snapshot, evaluation, scan_id)) = store
        .notification_scan(lease.target_id, lease.evaluation_id)
        .await?
    else {
        return Ok(Vec::new());
    };
    let grype = match provider.as_str() {
        "OSV" => None,
        crate::grype::NAME => Some(crate::grype_remediation::read_report(&raw)?),
        _ => return Ok(Vec::new()),
    };
    let report: Value = if grype.is_none() {
        serde_json::from_slice(&raw)?
    } else {
        Value::Null
    };
    drop(raw);
    let osv_rows = report["provider_report"]["findings"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    if grype
        .as_ref()
        .map_or(osv_rows.is_empty(), |report| report.findings.is_empty())
    {
        return Ok(Vec::new());
    }
    let evaluation: Value = if provider == "OSV" {
        serde_json::from_slice(
            &evaluation.context("OSV notification is missing its evaluation report")?,
        )?
    } else {
        Value::Null
    };
    let osv_advisories: std::collections::BTreeMap<_, _> = evaluation["advisories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| Some((entry["advisory"]["id"].as_str()?, entry)))
        .collect();
    let has_fixes = osv_advisories
        .values()
        .any(|entry| entry["advisory"]["published_fixes"].is_object())
        || grype.as_ref().is_some_and(|report| {
            report
                .findings
                .iter()
                .any(|finding| finding.vulnerability.fix.state == "fixed")
        });
    let comparison = if has_fixes {
        crate::correlation::correlate(store, lease.target_id)
            .await
            .ok()
            .filter(|report| {
                if provider == "OSV" {
                    report["scans"]["osv"]["scan_id"] == scan_id
                        && report["osv_alias_evaluation_id"] == lease.evaluation_id
                } else {
                    report["scans"]["grype"]["scan_id"] == scan_id
                }
            })
    } else {
        None
    };
    let inventory =
        crate::inventory::parse_inventory(&store.inventory_for_snapshot(snapshot).await?)?;
    let graph = crate::graph::dependency_report(&inventory);
    let scopes = inventory.dependency_scopes();
    let mut seen = BTreeSet::new();
    let finding_ids: BTreeSet<usize> = changes
        .into_iter()
        .flatten()
        .flat_map(|change| change.finding_ids.iter().copied())
        .collect();
    let selectors: BTreeSet<_> = changes
        .into_iter()
        .flatten()
        .filter_map(|change| Some((change.advisory.as_str(), change.purl.as_deref()?)))
        .collect();
    let mut context =
        |id: &str, purl: &str, parsed: &PackageUrl, fix: Option<&str>, severity: Option<&str>| {
            if !seen.insert((id.to_owned(), purl.to_owned())) {
                return None;
            }
            let safe_id = id.len() <= 128
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            let advisory_url = if safe_id && id.starts_with("GHSA-") {
                Some(format!("https://github.com/advisories/{id}"))
            } else if safe_id && provider == "OSV" {
                Some(format!("https://osv.dev/vulnerability/{id}"))
            } else if safe_id && id.starts_with("CVE-") {
                Some(format!("https://www.cve.org/CVERecord?id={id}"))
            } else {
                None
            };
            let mut path = graph
                .as_ref()
                .and_then(|report| report.dependency_path(purl));
            let relationship = match path.as_ref().map(Vec::len) {
                Some(2) => "direct",
                Some(_) => "transitive",
                None => "unknown",
            };
            if let Some(path) = &mut path {
                for label in path {
                    *label = plain(label);
                }
            }
            let dependency_scope = scopes.get(purl).copied().unwrap_or_default();
            let provider_conflict = comparison.as_ref().and_then(|report| {
                crate::correlation::finding_conflict(report, &provider, purl, id)
            });
            let advisory = osv_advisories.get(id);
            let assessment =
                advisory.and_then(|entry| crate::priority::saved_assessment(entry, purl));
            let decision = advisory
                .and_then(|entry| crate::priority::saved_decision(entry, purl, dependency_scope))
                .map(|mut decision| {
                    decision.reason = plain(&decision.reason);
                    decision.matched_rule = decision.matched_rule.as_deref().map(plain);
                    decision.applicability_conflict =
                        decision.applicability_conflict.as_deref().map(plain);
                    if provider_conflict.is_some() {
                        decision.action = crate::correlation::REVIEW_PROVIDER_CONFLICT;
                    }
                    decision
                });
            Some(FindingContext {
                advisory: plain(id),
                package: plain(purl),
                affected_version: parsed.version().map(plain),
                published_fix: fix.filter(|_| provider_conflict.is_none()).map(plain),
                advisory_url,
                dependency_relationship: relationship,
                dependency_scope,
                dependency_path: path,
                decision,
                provider_conflict,
                severity: severity
                    .map(plain)
                    .or_else(|| {
                        assessment
                            .and_then(|assessment| assessment["cvss"].as_f64())
                            .filter(|score| (0.0..=10.0).contains(score))
                            .map(|score| format!("CVSS {score:.1}"))
                    })
                    .unwrap_or_else(|| "Unknown severity".to_owned()),
                applicability: match evaluation["dependency_applicability"][purl].as_str() {
                    Some("production") => "Production dependency use",
                    Some("development_or_build") => "Development or build use",
                    Some("inactive_test_data") => "Test fixture data",
                    _ => "Production exposure unverified",
                },
                software: plain(&super::presentation::software_label(parsed)),
                epss: assessment
                    .and_then(|assessment| assessment["epss"].as_f64())
                    .filter(|score| (0.0..=1.0).contains(score)),
            })
        };
    if let Some(report) = &grype {
        Ok(report
            .findings
            .iter()
            .enumerate()
            .filter_map(|(index, finding)| {
                let purl = finding.artifact.purl.as_deref()?;
                if changes.is_some()
                    && !finding_ids.contains(&(index + 1))
                    && !selectors.contains(&(finding.vulnerability.id.as_str(), purl))
                {
                    return None;
                }
                let parsed = crate::inventory::usable_purl(
                    Some(purl),
                    Some(&finding.artifact.version),
                    false,
                )
                .ok()?;
                let fix = scopes
                    .contains_key(purl)
                    .then(|| crate::grype_remediation::verified_fixed_version(report, finding))
                    .flatten();
                context(
                    &finding.vulnerability.id,
                    purl,
                    &parsed,
                    fix,
                    Some(
                        crate::grype_triage::Severity::from_report(&finding.vulnerability.severity)
                            .label(),
                    ),
                )
            })
            .take(FINDINGS_LIMIT)
            .collect())
    } else {
        Ok(osv_rows
            .iter()
            .filter_map(|row| {
                let id = row["id"].as_str()?;
                let purl = row["purl"].as_str()?;
                if changes.is_some() && !selectors.contains(&(id, purl)) {
                    return None;
                }
                let parsed = purl.parse::<PackageUrl>().ok()?;
                let fix = osv_advisories
                    .get(id)
                    .map(|entry| &entry["advisory"])
                    .filter(|advisory| {
                        row["modified"]
                            .as_str()
                            .is_some_and(|revision| advisory["modified"].as_str() == Some(revision))
                    })
                    .and_then(|advisory| crate::osv::saved_published_fix(advisory, &parsed));
                context(id, purl, &parsed, fix, None)
            })
            .take(FINDINGS_LIMIT)
            .collect())
    }
}

fn plain(value: &str) -> String {
    value
        .chars()
        .map(|c| match c {
            '<' => '‹',
            '>' => '›',
            '&' => '＆',
            c if c.is_control() => ' ',
            c => c,
        })
        .take(170)
        .collect()
}

pub(super) fn add_findings(notice: &mut super::Notice, findings: &[FindingContext]) {
    let start = notice.sections.len();
    let mut findings_by_priority = findings.iter().collect::<Vec<_>>();
    findings_by_priority.sort_by_key(|finding| {
        finding
            .decision
            .as_ref()
            .map_or("z", |decision| decision.priority.as_str())
    });
    for finding in findings_by_priority.into_iter().take(3) {
        let mut text = format!(
            "{} · {}\nSeverity: {}",
            finding.software, finding.advisory, finding.severity
        );
        if let Some(decision) = &finding.decision {
            text.push_str(&format!(
                "\nAction priority: {} · {}",
                decision.priority.to_ascii_uppercase(),
                decision.reason,
            ));
        }
        if let Some(epss) = finding.epss {
            text.push_str(&format!("\nEPSS probability (0–1): {epss}"));
        }
        if finding.provider_conflict.is_some() {
            text.push_str(&format!(
                "\n{}",
                crate::correlation::REVIEW_PROVIDER_CONFLICT
            ));
        } else if let Some(fix) = &finding.published_fix {
            text.push_str(&format!("\nPublisher-reported fix: {fix}"));
        } else {
            text.push_str("\nPublisher-reported fix: Unknown");
        }
        text.push_str(&format!("\n{}", finding.applicability));
        if finding.applicability == "Production exposure unverified"
            && let Some(scope) = finding.dependency_scope.label()
        {
            text.push_str(&format!(" · {scope}"));
        }
        if let Some(decision) = &finding.decision {
            if finding.provider_conflict.is_none() {
                text.push_str(&format!("\n{}", decision.action));
            }
            if let Some(rule) = &decision.matched_rule {
                text.push_str(&format!(" · Rule: {rule}"));
            }
            if let Some(priority) = &decision.possible_higher_priority {
                text.push_str(&format!(
                    " · Possible higher priority: {}",
                    priority.to_ascii_uppercase()
                ));
            }
            if let Some(id) = decision.reachability_evidence_id {
                text.push_str(&format!(
                    " · Reachability: {} · Evidence #{id}",
                    decision.reachability_status.replace('_', " ")
                ));
            }
            if let Some(conflict) = &decision.applicability_conflict {
                text.push_str(&format!("\n{conflict}"));
            }
        }
        notice.add("Affected software", text);
    }
    if findings.len() > 3 {
        notice.add(
            "Results preview",
            "Showing 3 findings. The saved assessment contains additional results.",
        );
    }
    let added = notice.sections.len() - start;
    notice.sections.rotate_right(added);
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::store::notifications::Reason;
    use crate::store::{InventoryContext, InventoryOrigin, Store, lifecycle::EvaluationEvidence};

    #[tokio::test]
    async fn finding_sample_binds_fix_and_path_to_the_saved_evaluation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("ase.db")).await?;
        let target = store.add_target("app", "test", None).await?.id;
        let other = store.add_target("other", "other", None).await?.id;
        let purl = "pkg:npm/example@1.0.0";
        let inventory = json!({
            "bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "metadata":{"component":{"type":"application","name":"app","bom-ref":"app"}},
            "components":[{"type":"library","name":"example","version":"1.0.0",
                           "purl":purl,"bom-ref":"example", "properties":[
                               {"name":"ase:lockfile:path","value":"package-lock.json"},
                               {"name":"ase:lockfile:scope","value":"development"}
                           ]}],
            "dependencies":[{"ref":"app","dependsOn":["example"]}]
        });
        let snapshot = store
            .import_inventory(
                target,
                &serde_json::to_vec(&inventory)?,
                1,
                InventoryOrigin::Import,
                InventoryContext::Declared,
            )
            .await?;
        let report = json!({"provider_report":{"findings":[
            {"id":"GHSA-2345-2345-2345","purl":purl,"modified":"revision-a"},
            {"id":"GHSA-2345-2345-2346","purl":purl,"modified":"revision-a"}
        ]}});
        store
            .record_scan(&snapshot, "OSV", &serde_json::to_vec(&report)?)
            .await?;
        let scan = AdvisoryStore::from(&store)
            .latest_scan(target, Some("OSV"))
            .await?
            .unwrap();
        let evaluation = json!({"advisories":[
            {"advisory":{"id":"GHSA-2345-2345-2345","modified":"revision-a",
                         "published_fixes":{"pkg:npm/example":"1.0.1"}}},
            {"advisory":{"id":"GHSA-2345-2345-2346","modified":"revision-b",
                         "published_fixes":{"pkg:npm/example":"1.0.2"}}}
        ]});
        let id = store
            .record_evaluation(
                target,
                &scan,
                0,
                &serde_json::to_vec(&evaluation)?,
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: &[],
                    queried_purls: None,
                    routing: None,
                },
                None,
            )
            .await?;
        let mut sample = FindingSample::default();
        let mut lease = DeliveryLease {
            id: 1,
            destination: "route".into(),
            evaluation_id: id,
            target_id: target,
            attempt: 1,
            expires_at: 120,
            idempotency_key: "test".into(),
            urgent_priority: Some(2),
            remediation_id: None,
        };
        let findings = sample.get((&store).into(), &lease, None).await?;
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].published_fix.as_deref(), Some("1.0.1"));
        assert_eq!(findings[0].dependency_relationship, "direct");
        assert_eq!(
            findings[0].dependency_scope,
            DependencyScope::DevelopmentOnly
        );
        assert!(findings[1].published_fix.is_none());
        let changes = [Change {
            advisory: "GHSA-2345-2345-2345".into(),
            purl: Some(purl.into()),
            related_advisories: BTreeSet::new(),
            finding_ids: Vec::new(),
            reasons: BTreeSet::from([Reason::Discovered]),
        }];
        let other_changes = [Change {
            advisory: "GHSA-2345-2345-2346".into(),
            ..changes[0].clone()
        }];
        let selected = sample.get((&store).into(), &lease, Some(&changes)).await?;
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].advisory, changes[0].advisory);
        let address = selected.as_ptr();
        lease.destination = "another".into();
        lease.id = 2;
        assert_eq!(
            sample
                .get((&store).into(), &lease, Some(&changes))
                .await?
                .as_ptr(),
            address
        );
        assert_eq!(
            sample
                .get((&store).into(), &lease, Some(&other_changes))
                .await?[0]
                .advisory,
            other_changes[0].advisory
        );
        let findings = sample.get((&store).into(), &lease, None).await?;
        lease.destination = "another".into();
        let address = findings.as_ptr();
        assert_eq!(
            sample.get((&store).into(), &lease, None).await?.as_ptr(),
            address
        );
        lease.target_id = other;
        assert!(sample.get((&store).into(), &lease, None).await?.is_empty());
        let grype_match = |id, fix| {
            json!({
                "vulnerability":{"id":id,"namespace":"github:language:javascript",
                    "severity":"High","fix":{"state":"fixed","versions":[fix]}},
                "artifact":{"name":"example","type":"npm","version":"1.0.0","purl":purl},
                "match_types":["exact-direct-match"]
            })
        };
        let report = json!({"status":"provider_report","provider_report":{
            "provider":"grype","provider_version":"fixture",
            "database":{"schema_version":"6","built":"2026-12-01T00:00:00Z"},
            "coverage":{"inventory_components":1,"provider_matches":2,"provider_ignored_matches":0},
            "findings":[grype_match("CVE-2026-12345","1.0.2"), grype_match("CVE-2026-12346","0.9.0")]
        }});
        store
            .record_scan(&snapshot, crate::grype::NAME, &serde_json::to_vec(&report)?)
            .await?;
        let grype_scan = AdvisoryStore::from(&store)
            .latest_scan(target, Some(crate::grype::NAME))
            .await?
            .unwrap();
        lease.target_id = target;
        lease.evaluation_id = store
            .record_evaluation(
                target,
                &grype_scan,
                0,
                b"{}",
                EvaluationEvidence {
                    grype_rollbacks: &[],
                    matches: &[],
                    queried_purls: None,
                    routing: None,
                },
                None,
            )
            .await?;
        let findings = sample.get((&store).into(), &lease, None).await?;
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].published_fix.as_deref(), Some("1.0.2"));
        assert!(findings[1].published_fix.is_none());
        Ok(())
    }
}
