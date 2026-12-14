use std::collections::BTreeSet;

use anyhow::{Context, Result};
use packageurl::PackageUrl;
use serde::Serialize;
use serde_json::{Value, json};

use crate::store::{advisory::AdvisoryStore, notifications::DeliveryLease};

use super::HttpProvider;

const FINDINGS_LIMIT: usize = 5;

#[derive(Serialize)]
pub(super) struct FindingContext {
    advisory: String,
    package: String,
    affected_version: Option<String>,
    published_fix: Option<String>,
    advisory_url: Option<String>,
    dependency_relationship: &'static str,
    dependency_path: Option<Vec<String>>,
}

// One bounded sample per delivery run. Never cache errors or rendered provider payloads.
#[derive(Default)]
pub(super) struct FindingSample {
    key: Option<(i64, i64)>,
    findings: Vec<FindingContext>,
}

impl FindingSample {
    pub(super) async fn get(
        &mut self,
        store: AdvisoryStore<'_>,
        lease: &DeliveryLease,
    ) -> Result<&[FindingContext]> {
        let key = (lease.target_id, lease.evaluation_id);
        if self.key != Some(key) {
            self.findings = findings_context(store, lease).await?;
            self.key = Some(key);
        }
        Ok(&self.findings)
    }
}

async fn findings_context(
    store: AdvisoryStore<'_>,
    lease: &DeliveryLease,
) -> Result<Vec<FindingContext>> {
    let Some((provider, raw, snapshot, evaluation)) = store
        .notification_scan(lease.target_id, lease.evaluation_id)
        .await?
    else {
        return Ok(Vec::new());
    };
    let report: Value = serde_json::from_slice(&raw)?;
    let Some(rows) = report["provider_report"]["findings"].as_array() else {
        return Ok(Vec::new());
    };
    if rows.is_empty() || !matches!(provider.as_str(), "OSV" | crate::grype::NAME) {
        return Ok(Vec::new());
    }
    let evaluation: Value = if provider == "OSV" {
        serde_json::from_slice(
            evaluation
                .as_deref()
                .context("OSV notification is missing its evaluation report")?,
        )?
    } else {
        Value::Null
    };
    let osv_advisories: std::collections::BTreeMap<_, _> = evaluation["advisories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let advisory = &entry["advisory"];
            Some((
                (advisory["id"].as_str()?, advisory["modified"].as_str()?),
                advisory,
            ))
        })
        .collect();
    let inventory =
        crate::inventory::parse_inventory(&store.inventory_for_snapshot(snapshot).await?)?;
    let graph = crate::graph::dependency_report(&inventory);
    let mut seen = BTreeSet::new();
    Ok(rows
        .iter()
        .filter_map(|row| {
            let (id, purl, parsed, fix) = if provider == "OSV" {
                let id = row["id"].as_str()?;
                let purl = row["purl"].as_str()?;
                let parsed = purl.parse::<PackageUrl>().ok()?;
                let mut package = parsed.clone();
                package.without_version();
                let fix = row["modified"]
                    .as_str()
                    .and_then(|modified| osv_advisories.get(&(id, modified)))
                    .and_then(|advisory| advisory["published_fixes"][package.to_string()].as_str());
                (id, purl, parsed, fix)
            } else {
                let fix = &row["vulnerability"]["fix"];
                let candidate = fix["versions"]
                    .as_array()
                    .filter(|values| values.len() == 1)
                    .and_then(|values| values[0].as_str());
                let direct = row["match_types"].as_array().is_some_and(|matches| {
                    matches.len() == 1 && matches[0] == "exact-direct-match"
                });
                let purl = row["artifact"]["purl"].as_str()?;
                (
                    row["vulnerability"]["id"].as_str()?,
                    purl,
                    purl.parse::<PackageUrl>().ok()?,
                    candidate.filter(|_| direct && fix["state"] == "fixed"),
                )
            };
            if !seen.insert((id, purl)) {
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
            Some(FindingContext {
                advisory: plain(id),
                package: plain(purl),
                affected_version: parsed.version().map(plain),
                published_fix: fix.map(plain),
                advisory_url,
                dependency_relationship: relationship,
                dependency_path: path,
            })
        })
        .take(FINDINGS_LIMIT)
        .collect())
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

impl HttpProvider {
    pub(super) fn enrich(&self, payload: &mut Value, findings: &[FindingContext]) {
        if findings.is_empty() {
            return;
        }
        if matches!(self, Self::Webhook) {
            payload["finding_sample"] = json!(findings);
            return;
        }
        let mut text = String::from("\n\nFinding sample from the saved scan");
        for finding in findings {
            let fix = finding
                .published_fix
                .as_deref()
                .unwrap_or("review advisory");
            text.push_str(&format!(
                "\n{} · {} · {} · published fix: {}",
                finding.advisory, finding.package, finding.dependency_relationship, fix
            ));
            if let Some(url) = &finding.advisory_url {
                text.push_str(&format!(" · {url}"));
            }
        }
        self.append(payload, &text);
    }

    fn append(&self, payload: &mut Value, suffix: &str) {
        let field = match self {
            Self::Slack => &mut payload["text"],
            Self::Teams => &mut payload["attachments"][0]["content"]["body"][0]["text"],
            Self::Webhook => return,
        };
        if let Some(base) = field.as_str() {
            *field = json!(format!("{base}{suffix}"));
        }
    }
}

pub(super) fn report_context_unavailable(provider: &HttpProvider, payload: &mut Value) {
    if matches!(provider, HttpProvider::Webhook) {
        payload["finding_context"] = json!("unavailable");
    } else {
        provider.append(
            payload,
            "\nFinding context unavailable. Review the saved evaluation in A.S.E.",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
                           "purl":purl,"bom-ref":"example"}],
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
        };
        let findings = sample.get((&store).into(), &lease).await?;
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].published_fix.as_deref(), Some("1.0.1"));
        assert_eq!(findings[0].dependency_relationship, "direct");
        assert!(findings[1].published_fix.is_none());
        lease.destination = "another".into();
        let address = findings.as_ptr();
        assert_eq!(sample.get((&store).into(), &lease).await?.as_ptr(), address);
        lease.target_id = other;
        assert!(sample.get((&store).into(), &lease).await?.is_empty());
        let report = json!({"status":"provider_report","provider_report":{"findings":[{
            "vulnerability":{"id":"CVE-2026-12345","fix":{"state":"fixed","versions":["1.0.2"]}},
            "artifact":{"purl":purl}, "match_types":["exact-direct-match"]
        }]}});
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
        let findings = sample.get((&store).into(), &lease).await?;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].published_fix.as_deref(), Some("1.0.2"));
        Ok(())
    }
}
