use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::inventory::Inventory;
use crate::priority::{Assessment, Priority};
use crate::store::StoredScan;

#[derive(Args)]
pub struct Options {
    /// Simulate a versioned business priority policy.
    #[arg(long, requires = "context")]
    risk_policy: Option<PathBuf>,
    /// Replay the policy blob from this full Git commit SHA-1.
    #[arg(long, requires = "risk_policy")]
    policy_commit: Option<String>,
    /// Local policy repository, defaults to the working directory.
    #[arg(long, requires = "policy_commit")]
    policy_repository: Option<PathBuf>,
    /// Reviewed deployment evidence for this simulation.
    #[arg(long, requires = "risk_policy")]
    context: Option<PathBuf>,
    /// Owner-verified CVE record for the CVE and mission in the context.
    #[arg(long, requires = "context")]
    ssvc_record: Option<PathBuf>,
    /// Operator-supplied govulncheck JSON stream for the exact Go coordinates in context.
    #[arg(long, requires = "context")]
    govulncheck: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: String,
    vex_publisher: Option<Publisher>,
    rules: Vec<Rule>,
}

impl Policy {
    fn uses_portfolio(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.when.min_affected_projects.is_some())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    priority: Urgency,
    when: Conditions,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Urgency {
    P1,
    P0,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Impact {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Deployment {
    Development,
    Test,
    Staging,
    Production,
}

#[derive(Deserialize, Serialize, PartialEq)]
enum Decision {
    Track,
    #[serde(rename = "Track*")]
    TrackStar,
    Attend,
    Act,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
struct Conditions {
    business_criticality: Option<Impact>,
    deployment: Option<Deployment>,
    internet_exposed: Option<bool>,
    reachable: Option<bool>,
    compensating_control_verified: Option<bool>,
    remediation_available: Option<bool>,
    min_affected_projects: Option<u64>,
    ssvc: Option<Decision>,
    publisher_reports_exploitable: Option<bool>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    business_criticality: Option<Impact>,
    deployment: Option<Deployment>,
    internet_exposed: Option<bool>,
    reachable: Option<bool>,
    compensating_control_verified: Option<bool>,
    remediation_available: Option<bool>,
    affected_projects: Option<u64>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    portfolio: Option<crate::store::exposure::ConfirmedExposure>,
    #[serde(skip_serializing)]
    signed_vex: Option<SignedVex>,
    go_component: Option<GoComponent>,
    cve: Option<String>,
    mission: Option<Impact>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GoComponent {
    advisory: String,
    module: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publisher {
    public_key: String,
    product_purl: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedVex {
    document: String,
    signature_hex: String,
    inventory: Box<serde_json::value::RawValue>,
    package_purl: String,
}

pub(crate) struct ReviewedInventory {
    inventory: Inventory,
    sha256: String,
}

impl ReviewedInventory {
    pub(crate) fn parse(raw: &[u8]) -> Result<Self> {
        Ok(Self {
            inventory: crate::parse_inventory(raw)?,
            // Match RawValue in a simulation. Preserve whitespace inside the document.
            sha256: crate::input::sha256_hex(raw.trim_ascii()),
        })
    }
}

fn verify_vex(
    policy: &Policy,
    ctx: &Evidence,
    inventory: &ReviewedInventory,
    document: &str,
    signature: &str,
    package_purl: &str,
) -> Result<Value> {
    let publisher = policy
        .vex_publisher
        .as_ref()
        .context("signed VEX requires a policy publisher")?;
    let advisory = ctx
        .cve
        .as_deref()
        .filter(|id| crate::providers::is_cve(id))
        .context("VEX policy requires an exact CVE")?;
    let mut decoded_signature = [0; 64];
    hex::decode_to_slice(signature, &mut decoded_signature)
        .map_err(|_| anyhow::anyhow!("supply a 64-byte hexadecimal VEX signature"))?;
    let signer = crate::vex::authenticate(
        document.as_bytes(),
        &publisher.public_key,
        &decoded_signature,
    )?;
    let evidence = crate::vex::evaluate(&inventory.inventory, document.as_bytes(), advisory)?;
    let product: packageurl::PackageUrl<'_> = publisher.product_purl.parse()?;
    let package: packageurl::PackageUrl<'_> = package_purl.parse()?;
    ensure!(
        product.version().is_some() && package.version().is_some(),
        "policy requires versioned product and component package URLs"
    );
    let package_id = package.to_string();
    let product_id = product.to_string();
    let go_matches = ctx.go_component.as_ref().is_none_or(|g| {
        package.ty() == "golang"
            && crate::inventory::qualified_name(&package) == g.module
            && package.version() == Some(g.version.as_str())
    });
    let mut states = std::collections::BTreeSet::new();
    let mut unresolved = false;
    for statement in evidence["statements"].as_array().into_iter().flatten() {
        if !statement["rejected"].is_null() {
            continue;
        }
        if statement["target_specified"] != true {
            unresolved = true;
        }
        for affected in statement["affects"].as_array().into_iter().flatten() {
            let reference = affected["ref"].as_str().unwrap_or_default();
            let target = &evidence["package_references"][reference];
            if target.is_null() {
                unresolved = true;
            }
            if target != &package_id {
                continue;
            }
            if affected["match"] == "package_identity_match" {
                states.insert(
                    statement["state"]
                        .as_str()
                        .context("missing matched VEX state")?,
                );
            } else {
                unresolved = true;
            }
        }
    }
    let matched_product =
        evidence["document_subject"] == product_id && evidence["selected_subject"] == product_id;
    let state = if matched_product && go_matches && !unresolved && states.len() == 1 {
        states.first().copied()
    } else {
        None
    };
    let exploitable = match state {
        Some("exploitable") => Some(true),
        Some("resolved" | "resolved_with_pedigree" | "not_affected" | "false_positive") => {
            Some(false)
        }
        _ => None,
    };
    Ok(
        json!({"signer_sha256":signer,"document_sha256":evidence["document_sha256"],
        "inventory_sha256":inventory.sha256,"product_purl":product_id,"package_purl":package_id,
        "matched_product":matched_product,"matched_go_context":go_matches,"states":states,"unresolved":unresolved,
        "selected_state":state,"publisher_reports_exploitable":exploitable}),
    )
}

fn evaluate(
    policy: &Policy,
    evidence: &Evidence,
    baseline: &Assessment,
    ssvc: &Value,
    vex: &Value,
) -> Result<Value> {
    ensure!(!policy.version.trim().is_empty(), "supply a policy version");
    let decision: Option<Decision> = Option::deserialize(&ssvc["decision"])?;
    let mut urgency = match baseline.priority {
        Priority::P0 => Some(Urgency::P0),
        Priority::P1 => Some(Urgency::P1),
        Priority::BelowThreshold | Priority::Undetermined => None,
    };
    let publisher_reports_exploitable = vex["publisher_reports_exploitable"].as_bool();
    let mut pending = None;
    let mut rules = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for rule in &policy.rules {
        ensure!(
            !rule.name.trim().is_empty() && names.insert(&rule.name),
            "rule names must be nonempty and unique"
        );
        let w = &rule.when;
        let mut tests = Vec::new();
        fn compare<T: PartialEq>(
            tests: &mut Vec<(&'static str, Option<bool>)>,
            field: &'static str,
            expected: &Option<T>,
            observed: &Option<T>,
        ) {
            if let Some(value) = expected {
                tests.push((field, observed.as_ref().map(|actual| actual == value)));
            }
        }
        compare(
            &mut tests,
            "business_criticality",
            &w.business_criticality,
            &evidence.business_criticality,
        );
        compare(
            &mut tests,
            "deployment",
            &w.deployment,
            &evidence.deployment,
        );
        compare(
            &mut tests,
            "internet_exposed",
            &w.internet_exposed,
            &evidence.internet_exposed,
        );
        compare(&mut tests, "reachable", &w.reachable, &evidence.reachable);
        compare(
            &mut tests,
            "compensating_control_verified",
            &w.compensating_control_verified,
            &evidence.compensating_control_verified,
        );
        compare(
            &mut tests,
            "remediation_available",
            &w.remediation_available,
            &evidence.remediation_available,
        );
        compare(&mut tests, "ssvc", &w.ssvc, &decision);
        compare(
            &mut tests,
            "publisher_reports_exploitable",
            &w.publisher_reports_exploitable,
            &publisher_reports_exploitable,
        );
        if let Some(minimum) = w.min_affected_projects {
            tests.push((
                "affected_projects",
                match &evidence.portfolio {
                    Some(count) => count.minimum.and_then(|n| (n >= minimum).then_some(true)),
                    None => evidence.affected_projects.map(|n| n >= minimum),
                },
            ));
        }
        ensure!(!tests.is_empty(), "rule {} requires a condition", rule.name);
        let status = if tests.iter().any(|(_, observed)| *observed == Some(false)) {
            "unmatched"
        } else if tests.iter().any(|(_, observed)| observed.is_none()) {
            pending = pending.max(Some(rule.priority));
            "unknown"
        } else {
            urgency = urgency.max(Some(rule.priority));
            "matched"
        };
        rules.push(
            json!({"name":rule.name,"status":status,"priority":rule.priority,
            "when":w,"conditions":tests.into_iter().collect::<std::collections::BTreeMap<_,_>>() }),
        );
    }
    let priority = match urgency {
        Some(level) => json!(level),
        None if pending.is_some() => json!("undetermined"),
        None => json!(baseline.priority),
    };
    Ok(
        json!({"baseline":baseline,"policy_version":policy.version,"evidence":evidence,
        "ssvc":ssvc,"rules":rules,"priority":priority,"possible_higher_policy_priority":pending.filter(|p| Some(*p) > urgency)}),
    )
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Activation {
    pub target: i64,
    pub observation: i64,
    pub advisory: String,
    pub package_purl: Option<String>,
    evidence: Option<PinnedEvidence>,
    java_reachability_evidence: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    function_reachability_evidence: Option<i64>,
    approved_by: String,
    evidence_reference: String,
    expires_at: String,
    policy: String,
    context: DeploymentFacts,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeploymentFacts {
    compensating_control_verified: Option<bool>,
    remediation_available: Option<bool>,
    business_criticality: Option<Impact>,
    deployment: Option<Deployment>,
    internet_exposed: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PinnedEvidence {
    file: PathBuf,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderEvidence {
    cve: Option<String>,
    mission: Option<Impact>,
    ssvc_record: Option<Box<serde_json::value::RawValue>>,
    go_advisory: Option<String>,
    govulncheck: Option<String>,
    vex_document: Option<String>,
    vex_signature_hex: Option<String>,
}

pub(crate) struct DeploymentEvidence<'a> {
    pub inventory: Option<&'a Result<ReviewedInventory>>,
    pub portfolio: Option<&'a crate::store::exposure::ConfirmedExposure>,
    pub reachability: Option<&'a Value>,
}

impl Activation {
    pub(crate) fn review(&self) -> DeploymentReview<'_> {
        DeploymentReview {
            activation: self,
            policy: None,
        }
    }

    fn parse_policy(&self) -> serde_json::Result<Policy> {
        serde_json::from_str(&self.policy)
    }
}

pub(crate) struct DeploymentReview<'a> {
    activation: &'a Activation,
    policy: Option<serde_json::Result<Policy>>,
}

impl DeploymentReview<'_> {
    pub(crate) fn reachability_evidence_ids(&self) -> (Option<i64>, Option<i64>) {
        (
            self.activation.java_reachability_evidence,
            self.activation.function_reachability_evidence,
        )
    }

    pub(crate) fn uses_portfolio(&mut self) -> bool {
        self.policy
            .get_or_insert_with(|| self.activation.parse_policy())
            .as_ref()
            .is_ok_and(Policy::uses_portfolio)
    }

    pub(crate) fn apply(
        self,
        scan: &StoredScan,
        now: i64,
        advisory: &crate::providers::Advisory,
        evidence: DeploymentEvidence<'_>,
        baseline: &mut Assessment,
    ) -> Value {
        let Self { activation, policy } = self;
        let DeploymentEvidence {
            inventory,
            portfolio,
            reachability,
        } = evidence;
        let release_role = reachability.and_then(|receipt| {
            let report = &receipt["report"];
            report["release_role"]
                .as_str()
                .or_else(|| report["independent_attribution"]["release_role"].as_str())
        });
        let digest = crate::input::sha256_hex(activation.policy.as_bytes());
        let mut review = json!({"target":activation.target,"observation":activation.observation,"advisory":activation.advisory,
            "approved_by":activation.approved_by,"evidence_reference":activation.evidence_reference,"expires_at":activation.expires_at,
            "context":activation.context,"policy_sha256":digest,"package_purl":activation.package_purl,
            "evidence_sha256":activation.evidence.as_ref().map(|p| &p.sha256)});
        if let Some(id) = activation.java_reachability_evidence {
            review["java_reachability_evidence"] = json!(id);
        }
        if let Some(id) = activation.function_reachability_evidence {
            review["function_reachability_evidence"] = json!(id);
        }
        review["binding_sha256"] = json!(crate::input::sha256_hex(review.to_string()));
        let checked = || -> Result<Value> {
            ensure!(
                !activation.approved_by.trim().is_empty()
                    && !activation.evidence_reference.trim().is_empty(),
                "deployment review is incomplete"
            );
            let expires = chrono::DateTime::parse_from_rfc3339(&activation.expires_at)
                .context("invalid review expiry")?;
            ensure!(expires.timestamp() > now, "deployment review expired");
            ensure!(
                activation.observation == scan.provenance.id
                    && scan.provenance.context == "deployed",
                "deployed observation does not match review"
            );
            ensure!(
                activation.package_purl.is_some()
                    || (activation.context.compensating_control_verified.is_none()
                        && activation.context.remediation_available.is_none()),
                "reviewed control and remediation facts require an exact package URL"
            );
            let selected = || {
                inventory
                    .context("missing deployed inventory")?
                    .as_ref()
                    .map_err(|error| anyhow::anyhow!("{error}"))
            };
            if let Some(purl) = &activation.package_purl {
                let selected = &selected()?.inventory;
                ensure!(
                    selected
                        .components_including_subject()
                        .any(|c| c.purl.as_ref() == Some(purl)),
                    "package is absent from this deployed snapshot"
                );
            }
            let mut context = Evidence {
                business_criticality: activation.context.business_criticality,
                deployment: activation.context.deployment,
                internet_exposed: activation.context.internet_exposed,
                compensating_control_verified: activation.context.compensating_control_verified,
                remediation_available: activation.context.remediation_available,
                ..Evidence::default()
            };
            let policy = policy.unwrap_or_else(|| activation.parse_policy())?;
            if policy.uses_portfolio() {
                context.portfolio = portfolio.cloned();
            }
            ensure!(
                activation.java_reachability_evidence.is_none()
                    || activation.function_reachability_evidence.is_none(),
                "a package can select one reachability provider"
            );
            if let Some(id) = activation
                .java_reachability_evidence
                .or(activation.function_reachability_evidence)
            {
                let purl = activation
                    .package_purl
                    .as_deref()
                    .context("Function evidence requires an exact package URL")?;
                let reachability = reachability.context(
                    "approved function evidence does not match the deployed observation",
                )?;
                let report = &reachability["report"];
                ensure!(
                    reachability["evidence_id"] == id
                        && report["target"] == activation.target
                        && report["snapshot"] == scan.snapshot_id
                        && report["observation"] == activation.observation
                        && report["purl"] == purl
                        && report["advisory"]
                            .as_str()
                            .is_some_and(|id| advisory.identifies(id)),
                    "approved function evidence does not match the selected package and advisory"
                );
                if release_role != Some("patched")
                    && report["function_reachability"]["status"] == "reachable"
                {
                    context.reachable = Some(true);
                }
            }
            let Some(pinned) = &activation.evidence else {
                return evaluate(&policy, &context, baseline, &Value::Null, &Value::Null);
            };
            let purl = activation
                .package_purl
                .as_deref()
                .context("provider evidence needs an exact package URL")?;
            let package: packageurl::PackageUrl<'_> = purl.parse()?;
            let version = package.version().context("expected versioned package")?;
            ensure!(
                pinned.file.is_absolute(),
                "evidence file requires an absolute operator path"
            );
            let bytes = crate::input::read_limited(&pinned.file, 512 * 1024).map_err(|_| {
                anyhow::anyhow!("reviewed evidence file is unavailable or exceeds 512 KiB")
            })?;
            ensure!(
                crate::input::sha256_hex(&bytes).eq_ignore_ascii_case(&pinned.sha256),
                "reviewed evidence digest mismatch"
            );
            let bundle: ProviderEvidence = serde_json::from_slice(&bytes)?;
            if let Some(cve) = &bundle.cve {
                ensure!(
                    crate::providers::is_cve(cve) && advisory.identifies(cve),
                    "provider CVE does not match this OSV advisory"
                );
                context.cve = Some(cve.clone());
            }
            context.mission = bundle.mission;
            if bundle.govulncheck.is_some() {
                ensure!(
                    activation.java_reachability_evidence.is_none()
                        && activation.function_reachability_evidence.is_none(),
                    "a package can select one reachability provider"
                );
                let id = bundle
                    .go_advisory
                    .as_deref()
                    .context("govulncheck requires the reviewed Go advisory")?;
                ensure!(
                    package.ty() == "golang"
                        && advisory.identifies(id)
                        && package.qualifiers().is_empty()
                        && package.subpath().is_none(),
                    "Go report does not identify this OSV advisory and Go package"
                );
                context.go_component = Some(GoComponent {
                    advisory: id.to_owned(),
                    module: crate::inventory::qualified_name(&package).into_owned(),
                    version: version.to_owned(),
                });
            }
            let vex = if bundle.vex_document.is_some() || bundle.vex_signature_hex.is_some() {
                verify_vex(
                    &policy,
                    &context,
                    selected()?,
                    bundle
                        .vex_document
                        .as_deref()
                        .context("missing VEX document")?,
                    bundle
                        .vex_signature_hex
                        .as_deref()
                        .context("missing VEX signature")?,
                    purl,
                )?
            } else {
                Value::Null
            };
            assess_evidence(
                &policy,
                context,
                bundle.ssvc_record.as_ref().map(|r| r.get().as_bytes()),
                bundle.govulncheck.as_deref().map(str::as_bytes),
                vex,
                baseline,
            )
        };
        match checked() {
            Ok(mut decision) => {
                if let Some(reachability) = reachability {
                    let key = if activation.function_reachability_evidence.is_some() {
                        "function_reachability"
                    } else {
                        "java_reachability"
                    };
                    decision[key] = json!({
                        "evidence_id":reachability["evidence_id"],
                        "applicability":reachability["report"]["applicability"],
                        "function_reachability":reachability["report"]["function_reachability"],
                    });
                    if let Some(role) = release_role {
                        decision[key]["release_role"] = json!(role);
                    }
                    if release_role == Some("patched") {
                        decision[key]["applicability_conflict"] = json!(
                            "Signed attribution identifies this exact release as patched. The advisory provider reports it as affected."
                        );
                    }
                }
                baseline.apply_business_priority(decision["priority"].as_str());
                json!({"status":"evaluated","review":review,"decision":decision})
            }
            Err(reason) => {
                json!({"status":"unapplied","reason":reason.to_string(),"review":review})
            }
        }
    }
}

fn committed_policy(repo: &Path, commit: &str, path: &Path) -> Result<Vec<u8>> {
    ensure!(
        commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "supply a full policy commit SHA-1"
    );
    ensure!(
        path.components().all(|c| matches!(c, Component::Normal(_))),
        "supply a repository-relative policy path"
    );
    let repository = git2::Repository::open(repo)?;
    let commit = repository.find_commit(git2::Oid::from_str(commit)?)?;
    let entry = commit.tree()?.get_path(path)?;
    ensure!(
        matches!(entry.filemode(), 0o100644 | 0o100755),
        "policy must be a regular Git blob"
    );
    let (size, _) = repository.odb()?.read_header(entry.id())?;
    ensure!(size <= crate::MAX_SBOM_BYTES, "policy exceeds input limit");
    Ok(repository.find_blob(entry.id())?.content().to_vec())
}

pub fn run(options: Options, baseline: Assessment) -> Result<()> {
    let Some(policy) = options.risk_policy else {
        return crate::print_json(&baseline);
    };
    let policy = match options.policy_commit.as_deref() {
        Some(commit) => committed_policy(
            options
                .policy_repository
                .as_deref()
                .unwrap_or(Path::new(".")),
            commit,
            &policy,
        )?,
        None => crate::input::read_limited(&policy, crate::MAX_SBOM_BYTES)?,
    };
    let context = crate::input::read_limited(
        &options.context.context("supply deployment context")?,
        crate::MAX_SBOM_BYTES,
    )?;
    let record = options
        .ssvc_record
        .map(|path| crate::input::read_limited(&path, crate::MAX_SBOM_BYTES))
        .transpose()?;
    let go_report = options
        .govulncheck
        .map(|path| crate::input::read_limited(&path, crate::MAX_SBOM_BYTES))
        .transpose()?;
    let mut report = simulate(
        &policy,
        &context,
        record.as_deref(),
        go_report.as_deref(),
        baseline,
    )?;
    if let Some(commit) = options.policy_commit {
        report["policy_commit"] = json!(commit.to_ascii_lowercase());
    }
    crate::print_json(&report)
}

pub(crate) fn simulate(
    policy: &[u8],
    context: &[u8],
    record: Option<&[u8]>,
    go_report: Option<&[u8]>,
    baseline: Assessment,
) -> Result<Value> {
    let parsed_policy = serde_json::from_slice(policy)?;
    let evidence: Evidence = serde_json::from_slice(context)?;
    let vex = if let Some(bundle) = &evidence.signed_vex {
        let inventory = ReviewedInventory::parse(bundle.inventory.get().as_bytes())?;
        verify_vex(
            &parsed_policy,
            &evidence,
            &inventory,
            &bundle.document,
            &bundle.signature_hex,
            &bundle.package_purl,
        )?
    } else {
        Value::Null
    };
    let mut report = assess_evidence(&parsed_policy, evidence, record, go_report, vex, &baseline)?;
    report["policy_sha256"] = json!(crate::input::sha256_hex(policy));
    report["context_sha256"] = json!(crate::input::sha256_hex(context));
    Ok(report)
}

fn assess_evidence(
    policy: &Policy,
    mut evidence: Evidence,
    record: Option<&[u8]>,
    go_report: Option<&[u8]>,
    vex: Value,
    baseline: &Assessment,
) -> Result<Value> {
    let mut reachability = Value::Null;
    if let Some(raw) = go_report {
        ensure!(
            evidence.reachable.is_none(),
            "supply a provider report or an operator reachability assertion"
        );
        let component = evidence
            .go_component
            .as_ref()
            .context("govulncheck requires context.go_component")?;
        reachability = crate::reachability::evaluate(
            raw,
            &component.advisory,
            &component.module,
            &component.version,
        )?;
        let same_advisory = evidence.cve.as_deref().is_none_or(|cve| {
            component.advisory == cve
                || reachability["aliases"]
                    .as_array()
                    .is_some_and(|aliases| aliases.iter().any(|id| id == cve))
        });
        if !same_advisory {
            reachability["risk_context_match"] = json!("unconfirmed_cve_alias");
        } else if reachability["reachability"] == "provider_reported_called" {
            evidence.reachable = Some(true);
        }
    }
    let ssvc = if let Some(bytes) = record {
        let mission = serde_json::to_value(evidence.mission)?;
        crate::ssvc::evaluate_bytes(
            bytes,
            evidence
                .cve
                .as_deref()
                .context("SSVC record requires context.cve")?,
            mission.as_str(),
        )?
    } else {
        Value::Null
    };
    let mut report = evaluate(policy, &evidence, baseline, &ssvc, &vex)?;
    report["publisher_vex"] = vex;
    report["reachability_report"] = reachability;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::Advisory;
    use crate::store::Provenance;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn deployed_scan() -> StoredScan {
        StoredScan {
            id: 1,
            snapshot_id: 4,
            provider: "OSV".into(),
            report: vec![],
            completed_at: "".into(),
            current_inventory: true,
            current_provenance: true,
            provenance: Provenance {
                id: 32,
                origin: "import".into(),
                context: "deployed".into(),
                first_recorded_at: "".into(),
            },
        }
    }

    #[test]
    fn deployment_policy_preflight_preserves_validation_order() -> Result<()> {
        let package = "pkg:cargo/dep@1";
        let raw_policy = "{ invalid json }";
        let activation: Activation = serde_json::from_value(json!({
            "target":12,"observation":32,"advisory":"OSV-1","package_purl":package,
            "approved_by":"team","evidence_reference":"review/45","expires_at":"1970-01-01T00:00:02Z",
            "java_reachability_evidence":7,"policy":raw_policy,"context":{}
        }))?;
        let advisory = Advisory {
            id: "OSV-1".into(),
            summary: None,
            aliases: vec![],
            modified: "".into(),
            published: None,
            withdrawn: None,
            severity: vec![],
            package_severity: Default::default(),
            published_fixes: Default::default(),
        };
        let scan = deployed_scan();
        let inventory = ReviewedInventory::parse(&serde_json::to_vec(&json!({
            "bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "components":[{"type":"library","name":"dep","purl":package}]
        }))?);
        let parse_error = serde_json::from_str::<Policy>(raw_policy)
            .err()
            .expect("fixture policy should fail to parse")
            .to_string();
        for (now, inventory, reason) in [
            (2, None, "deployment review expired"),
            (1, None, "missing deployed inventory"),
            (1, Some(&inventory), parse_error.as_str()),
        ] {
            let run = |review: DeploymentReview<'_>| -> Result<_> {
                let mut baseline = crate::priority::assess(serde_json::from_value(json!({}))?)?;
                let result = review.apply(
                    &scan,
                    now,
                    &advisory,
                    DeploymentEvidence {
                        inventory,
                        portfolio: None,
                        reachability: None,
                    },
                    &mut baseline,
                );
                assert_eq!(baseline.urgent_rank(), None);
                Ok(result)
            };
            let mut checked = activation.review();
            assert!(!checked.uses_portfolio());
            let result = run(checked)?;
            assert_eq!(result, run(activation.review())?);
            assert_eq!(result["status"], "unapplied");
            assert_eq!(result["reason"], reason);
            assert_eq!(
                result["review"]["policy_sha256"],
                crate::input::sha256_hex(raw_policy)
            );
        }
        Ok(())
    }

    #[test]
    fn deployment_requires_provider_confirmed_cve_and_signed_product_for_ssvc_and_vex() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("review.json");
        let cve = "CVE-2024-12345";
        let package = "pkg:cargo/dep@1";
        let product = "pkg:cargo/service@3";
        let inventory = json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "metadata":{"component":{"type":"application","name":"service","bom-ref":"service","purl":product}},
            "components":[{"type":"library","name":"dep","bom-ref":"dep","purl":package}]});
        let mut vex = inventory.clone();
        vex["vulnerabilities"] =
            json!([{"id":cve,"analysis":{"state":"exploitable"},"affects":[{"ref":"dep"}]}]);
        let signer = Ed25519KeyPair::from_seed_unchecked(&[91; 32]).unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let record = json!({"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":cve,"state":"PUBLISHED"},
            "containers":{"adp":[{"providerMetadata":{"orgId":"134c704f-9b21-4f2e-91b3-4a467353bcc0"},"metrics":[{
                "other":{"type":"ssvc","content":{"id":cve,"role":"CISA Coordinator","version":"2.0.3","timestamp":"2024-08-01T00:00:00Z",
                "options":[{"Exploitation":"none"},{"Automatable":"no"},{"Technical Impact":"total"}]}}}]}]}});
        let bundle = json!({"cve":cve,"mission":"high","ssvc_record":record,"vex_document":vex.to_string(),
            "vex_signature_hex":hex(signer.sign(vex.to_string().as_bytes()).as_ref())});
        let bytes = serde_json::to_vec(&bundle)?;
        std::fs::write(&path, &bytes)?;
        let policy = json!({"version":"live-verified","vex_publisher":{"product_purl":product,"public_key":hex(signer.public_key().as_ref())},
            "rules":[{"name":"verified publisher and mission","priority":"p0","when":{"publisher_reports_exploitable":true,"ssvc":"Track*"}}]});
        let activation: Activation = serde_json::from_value(
            json!({"target":12,"observation":32,"advisory":"OSV-1",
            "approved_by":"team","evidence_reference":"review/45","package_purl":package,
            "evidence":{"file":path,"sha256":crate::input::sha256_hex(&bytes)},"expires_at":"2100-01-01T00:00:00Z",
            "policy":policy.to_string(),"context":{}}),
        )?;
        let scan = deployed_scan();
        let mut advisory = Advisory {
            id: "OSV-1".into(),
            summary: None,
            aliases: vec![cve.into()],
            modified: "".into(),
            published: None,
            withdrawn: None,
            severity: vec![],
            package_severity: Default::default(),
            published_fixes: Default::default(),
        };
        let run = |a: &Advisory, i: &Value| -> Result<_> {
            let mut baseline = crate::priority::assess(serde_json::from_value(json!({}))?)?;
            let decision = activation.review().apply(
                &scan,
                1,
                a,
                DeploymentEvidence {
                    inventory: Some(&ReviewedInventory::parse(&serde_json::to_vec(i)?)),
                    portfolio: None,
                    reachability: None,
                },
                &mut baseline,
            );
            Ok((decision, baseline.urgent_rank()))
        };
        let (result, rank) = run(&advisory, &inventory)?;
        assert_eq!(rank, Some(2));
        assert_eq!(result["decision"]["ssvc"]["decision"], "Track*");
        assert_eq!(
            result["decision"]["publisher_vex"]["inventory_sha256"],
            crate::input::sha256_hex(serde_json::to_vec(&inventory)?)
        );
        assert_eq!(
            result["decision"]["publisher_vex"]["selected_state"],
            "exploitable"
        );
        let mut different_product = inventory.clone();
        different_product["metadata"]["component"]["purl"] = json!("pkg:cargo/service@4");
        assert_eq!(run(&advisory, &different_product)?.1, None);
        advisory.aliases.clear();
        let (decision, rank) = run(&advisory, &inventory)?;
        assert_eq!(rank, None);
        assert_eq!(decision["status"], "unapplied");
        assert!(
            decision["reason"]
                .as_str()
                .unwrap()
                .contains("OSV advisory")
        );
        Ok(())
    }
    #[test]
    fn deployment_applies_only_approved_positive_java_evidence() -> Result<()> {
        let package = "pkg:maven/example.fixture/library@1";
        let inventory = json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "components":[{"type":"library","name":"library","version":"1","purl":package}]});
        let inventory = ReviewedInventory::parse(&serde_json::to_vec(&inventory)?);
        let policy = json!({"version":"java-fixture","rules":[
            {"name":"reviewed path to mapped method","priority":"p1","when":{"reachable":true}}
        ]});
        let activation: Activation = serde_json::from_value(json!({
            "target":12,"observation":32,"advisory":"OSV-SYNTHETIC","package_purl":package,
            "java_reachability_evidence":7,"approved_by":"fixture","evidence_reference":"review/7",
            "expires_at":"2100-01-01T00:00:00Z","policy":policy.to_string(),"context":{}
        }))?;
        let scan = deployed_scan();
        let advisory = Advisory {
            id: "OSV-SYNTHETIC".into(),
            summary: None,
            aliases: vec!["ASE-JAVA-FIXTURE".into()],
            modified: "".into(),
            published: None,
            withdrawn: None,
            severity: vec![],
            package_severity: Default::default(),
            published_fixes: Default::default(),
        };
        let assess = |reachability: Option<&Value>| -> Result<_> {
            let mut baseline = crate::priority::assess(serde_json::from_value(json!({}))?)?;
            let decision = activation.review().apply(
                &scan,
                1,
                &advisory,
                DeploymentEvidence {
                    inventory: Some(&inventory),
                    portfolio: None,
                    reachability,
                },
                &mut baseline,
            );
            Ok((decision, baseline.urgent_rank()))
        };
        let mut proof = json!({"evidence_id":7, "report":{
            "target":12,"snapshot":4,"observation":32,"advisory":"ASE-JAVA-FIXTURE","purl":package,
            "function_reachability":{"status":"reachable"}
        }});
        let (result, priority) = assess(Some(&proof))?;
        assert_eq!(priority, Some(1));
        assert_eq!(result["decision"]["java_reachability"]["evidence_id"], 7);
        proof["report"]["function_reachability"]["status"] = json!("scoped_negative");
        let (result, priority) = assess(Some(&proof))?;
        assert_eq!(priority, None);
        assert!(result["decision"]["evidence"]["reachable"].is_null());
        proof["report"]["function_reachability"]["status"] = json!("reachable");
        let mut patched = proof.clone();
        patched["report"]["independent_attribution"]["release_role"] = json!("patched");
        let (result, priority) = assess(Some(&patched))?;
        assert_eq!(priority, None);
        assert_eq!(result["decision"]["java_reachability"]["evidence_id"], 7);
        assert_eq!(
            result["decision"]["java_reachability"]["release_role"],
            "patched"
        );
        assert!(result["decision"]["java_reachability"]["applicability_conflict"].is_string());
        assert!(result["decision"]["evidence"]["reachable"].is_null());
        for (field, value) in [
            ("observation", json!(99)),
            ("purl", json!("pkg:maven/example.fixture/library@2")),
        ] {
            let mut different = proof.clone();
            different["report"][field] = value;
            let (result, priority) = assess(Some(&different))?;
            assert_eq!(priority, None);
            assert_eq!(result["status"], "unapplied");
        }
        assert_eq!(assess(None)?.0["status"], "unapplied");
        Ok(())
    }
}
