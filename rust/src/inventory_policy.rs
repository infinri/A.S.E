use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use chrono::NaiveDate;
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
    path: &Path,
    as_of: NaiveDate,
) -> Result<Value> {
    let bytes = crate::input::read_limited(path, 1024 * 1024)?;
    let policy: Policy = serde_json::from_slice(&bytes).context("invalid inventory policy JSON")?;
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
    Ok(json!({
        "target":snapshot.target_id, "snapshot_id":snapshot.id, "inventory_digest":snapshot.digest,
        "inventory_provenance":snapshot.provenance, "policy_sha256":format!("{:x}", Sha256::digest(&bytes)),
        "as_of":as_of, "components":components,
    }))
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
