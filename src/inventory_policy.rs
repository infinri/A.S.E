use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, FixedOffset, NaiveDate};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spdx_license::{AdditionItem, Expression, LicenseReq};

use crate::inventory::{Inventory, LicenseEvidence};
use crate::store::Snapshot;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    deny: Vec<String>,
    #[serde(default)]
    lifecycle: Vec<LifecycleEvidence>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LifecycleEvidence {
    purl: String,
    source: String,
    observed_on: NaiveDate,
    end_of_support: NaiveDate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    product_cycle: Option<ProductCycle>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProductCycle {
    product: String,
    cycle: String,
    generated_at: DateTime<FixedOffset>,
    document_sha256: String,
}

#[derive(clap::Args)]
pub(crate) struct LifecycleInput {
    /// Saved endoflife.date API v1 product document.
    #[arg(long)]
    document: PathBuf,
    /// Exact product slug from the reviewed mapping.
    #[arg(long)]
    product: String,
    /// Exact release cycle within the product.
    #[arg(long)]
    cycle: String,
    /// Exact versioned inventory selector this review applies to.
    #[arg(long)]
    purl: String,
    /// UTC calendar date the operator reviewed this mapping.
    #[arg(long)]
    reviewed_on: NaiveDate,
}

#[derive(Deserialize)]
struct Catalog {
    schema_version: String,
    generated_at: DateTime<FixedOffset>,
    result: Product,
}

#[derive(Deserialize)]
struct Product {
    name: String,
    releases: Vec<Cycle>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cycle {
    name: String,
    eol_from: Option<NaiveDate>,
}

pub(crate) fn lifecycle_evidence(input: LifecycleInput) -> Result<Value> {
    let bytes = crate::input::read_limited(&input.document, 1024 * 1024)?;
    let data: Catalog =
        serde_json::from_slice(&bytes).context("invalid endoflife.date product document")?;
    ensure!(
        data.schema_version.split('.').next() == Some("1"),
        "unsupported endoflife.date schema"
    );
    ensure!(
        data.result.name == input.product
            && !input.product.is_empty()
            && input
                .product
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "product does not match the reviewed slug"
    );
    ensure!(!input.cycle.trim().is_empty(), "enter a release cycle");
    ensure!(
        data.generated_at.to_utc().date_naive() <= input.reviewed_on,
        "review date predates the provider document"
    );
    let purl = crate::inventory::usable_purl(Some(&input.purl), None, false)
        .map_err(|reason| anyhow::anyhow!("invalid reviewed selector: {reason}"))?
        .to_string();
    let mut cycles = data
        .result
        .releases
        .iter()
        .filter(|cycle| cycle.name == input.cycle);
    let selected = cycles.next();
    ensure!(cycles.next().is_none(), "ambiguous release cycle");
    let evidence = ProductCycle {
        product: input.product,
        cycle: input.cycle,
        generated_at: data.generated_at,
        document_sha256: format!("{:x}", Sha256::digest(bytes)),
    };
    let source = format!(
        "https://endoflife.date/api/v1/products/{}/",
        evidence.product
    );
    if let Some(end_of_support) = selected.and_then(|item| item.eol_from) {
        let entry = LifecycleEvidence {
            purl,
            source,
            observed_on: input.reviewed_on,
            end_of_support,
            product_cycle: Some(evidence),
        };
        Ok(json!({"status":"dated_end","lifecycle":[entry]}))
    } else {
        Ok(
            json!({"status":"unknown","reason":"no dated end for the reviewed cycle",
            "source":source, "purl":purl, "reviewed_on":input.reviewed_on, "product_cycle":evidence, "lifecycle":[]}),
        )
    }
}

#[derive(Clone, Copy, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Gate {
    License,
    Lifecycle,
    Combined,
}

fn terms(values: &[String]) -> Result<BTreeSet<LicenseReq>> {
    values
        .iter()
        .map(|value| {
            let expression =
                Expression::parse(value).context("invalid policy license requirement")?;
            let mut requirements = expression.requirements();
            let term = &requirements
                .next()
                .context("empty license requirement")?
                .req;
            ensure!(
                requirements.next().is_none()
                    && term.license.id().is_some()
                    && !matches!(term.addition, Some(AdditionItem::Other(_))),
                "policy entries must be individual SPDX requirements with known identifiers"
            );
            Ok(term.clone())
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Allowed,
    Denied,
    Unknown,
}

struct LicenseRules {
    allowed: BTreeSet<LicenseReq>,
    denied: BTreeSet<LicenseReq>,
}

impl LicenseRules {
    fn decide(&self, entry: &LicenseEvidence) -> Decision {
        let value = &entry.value;
        if entry.field == "cyclonedx.name" || value.len() > 8192 {
            return Decision::Unknown;
        }
        if entry.field == "cyclonedx.id" && spdx_license::license_id(value).is_none() {
            return Decision::Unknown;
        }
        let Ok(expression) = Expression::parse(value) else {
            return Decision::Unknown;
        };
        if expression.evaluate(|term| self.allowed.contains(term)) {
            Decision::Allowed
        } else if !expression.evaluate(|term| !self.denied.contains(term)) {
            Decision::Denied
        } else {
            Decision::Unknown
        }
    }

    fn report(&self, entries: &[LicenseEvidence]) -> Value {
        let mut aggregate = None;
        let evidence = entries
            .iter()
            .map(|entry| {
                let decision = self.decide(entry);
                aggregate = Some(match aggregate {
                    Some(previous) if previous != decision => Decision::Unknown,
                    _ => decision,
                });
                json!({"field":entry.field, "value":entry.value,
                   "acknowledgement":entry.acknowledgement, "status":decision})
            })
            .collect::<Vec<_>>();
        json!({"status":aggregate.unwrap_or(Decision::Unknown), "evidence":evidence})
    }
}

pub(crate) fn evaluate(
    snapshot: &Snapshot,
    inventory: &Inventory,
    bytes: &[u8],
    as_of: NaiveDate,
    gate: Option<Gate>,
) -> Result<Value> {
    ensure!(bytes.len() <= 1024 * 1024, "policy exceeds 1 MiB");
    let policy: Policy = serde_json::from_slice(bytes).context("invalid inventory policy JSON")?;
    let rules = LicenseRules {
        allowed: terms(&policy.allow)?,
        denied: terms(&policy.deny)?,
    };
    ensure!(
        rules.allowed.is_disjoint(&rules.denied),
        "license requirement occurs in both allow and deny"
    );
    let mut lifecycle = BTreeMap::new();
    for record in policy.lifecycle {
        let parsed = crate::inventory::usable_purl(Some(&record.purl), None, false)
            .map_err(|reason| anyhow::anyhow!("invalid lifecycle selector: {reason}"))?;
        ensure!(
            !record.source.trim().is_empty(),
            "lifecycle evidence requires a source"
        );
        ensure!(
            lifecycle.insert(parsed.to_string(), record).is_none(),
            "duplicate lifecycle evidence for a package selector"
        );
    }
    let components = inventory.subject.iter().chain(&inventory.components).map(|component| {
        let record = component.purl.as_ref().and_then(|purl| lifecycle.get(purl));
        let status = match record {
            None => "unknown",
            Some(evidence) if evidence.observed_on > as_of => "unknown",
            Some(evidence) if evidence.end_of_support <= as_of => "end_reached",
            Some(_) => "before_reported_end",
        };
        json!({
            "name":component.name, "version":component.version, "purl":component.purl, "bom_ref":component.bom_ref,
            "license":rules.report(&component.licenses), "lifecycle":{"status":status, "evidence":record}
        })
    }).collect::<Vec<_>>();
    let assessment = gate.map(|scope| {
        let blockers = components
            .iter()
            .filter(|row| {
                let license_allowed = row["license"]["status"] == "allowed";
                let before_end = row["lifecycle"]["status"] == "before_reported_end";
                !match scope {
                    Gate::License => license_allowed,
                    Gate::Lifecycle => before_end,
                    Gate::Combined => license_allowed && before_end,
                }
            })
            .count();
        json!({"scope":scope, "passed":!components.is_empty() && blockers == 0,
            "evaluated_components":components.len(), "blocking_components":blockers})
    });
    let mut report = json!({
        "target":snapshot.target_id, "snapshot_id":snapshot.id, "inventory_digest":snapshot.digest,
        "inventory_provenance":snapshot.provenance, "policy_sha256":format!("{:x}", Sha256::digest(bytes)),
        "as_of":as_of, "components":components,
    });
    if let Some(assessment) = assessment {
        report["gate"] = assessment;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_preserves_expression_choices_unknown_and_exact_exceptions() -> Result<()> {
        let rules = LicenseRules {
            allowed: terms(&[
                "MIT".into(),
                "GPL-2.0-only WITH Classpath-exception-2.0".into(),
            ])?,
            denied: terms(&["GPL-2.0-only".into(), "ISC".into()])?,
        };
        for (value, expected) in [
            ("MIT OR ISC", "allowed"),
            ("MIT AND ISC", "denied"),
            ("MIT AND (ISC OR Apache-2.0)", "unknown"),
            ("LicenseRef-private OR MIT", "allowed"),
            ("LicenseRef-private AND ISC", "denied"),
            ("GPL-2.0-only WITH Classpath-exception-2.0", "allowed"),
            ("GPL-2.0-only WITH Bison-exception-2.2", "unknown"),
            ("NOASSERTION", "unknown"),
            ("NONE", "unknown"),
        ] {
            let evidence = LicenseEvidence {
                field: "spdx.licenseDeclared".into(),
                value: value.into(),
                acknowledgement: None,
            };
            assert_eq!(rules.report(&[evidence])["status"], expected, "{value}");
        }
        assert!(terms(&["MIT OR ISC".into()]).is_err());
        assert!(terms(&["LicenseRef-private".into()]).is_err());
        Ok(())
    }
}
