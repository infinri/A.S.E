use std::collections::HashSet;

use anyhow::{Context, Result, ensure};
use cyclonedx_bom::models::component::{Component as CycloneDxComponent, ConfidenceScore};
use cyclonedx_bom::models::service::Services;
use cyclonedx_bom::models::tool::Tools;
use cyclonedx_bom::prelude::Bom;
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Serialize, Deserialize)]
pub struct Inventory {
    pub format: String,
    pub document_namespace: Option<String>,
    pub spec_version: String,
    pub document_version: u32,
    pub serial_number: Option<String>,
    pub timestamp: Option<String>,
    pub generators: Vec<Generator>,
    pub subject: Option<Component>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_identification: Option<crate::binary_identification::Report>,
    pub components: Vec<Component>,
    pub dependencies: Option<Vec<Dependency>>,
    #[serde(skip)]
    pub(crate) service_refs: HashSet<String>,
    #[serde(skip)]
    pub(crate) unmapped_dependencies: usize,
}

impl Inventory {
    pub(crate) fn components_including_subject(&self) -> impl Iterator<Item = &Component> {
        self.subject.iter().chain(&self.components)
    }

    pub(crate) fn dependency_scopes(&self) -> std::collections::BTreeMap<&str, DependencyScope> {
        let mut evidence = std::collections::BTreeMap::new();
        for component in self.components_including_subject() {
            let Some(purl) = component.purl.as_deref() else {
                continue;
            };
            *evidence.entry(purl).or_insert(0_u8) |= component.dependency_scope() as u8;
        }
        evidence
            .into_iter()
            .map(|(purl, scopes)| (purl, DependencyScope::from_evidence(scopes)))
            .collect()
    }

    pub(crate) fn dependency_locations(&self) -> std::collections::BTreeMap<&str, Vec<&str>> {
        let mut locations = std::collections::BTreeMap::<_, Vec<_>>::new();
        for component in self.components_including_subject() {
            let Some(purl) = component.purl.as_deref() else {
                continue;
            };
            let entries = locations.entry(purl).or_default();
            let start = entries.len();
            entries.extend(component.dependency_locations());
            if entries.len() == start {
                entries.push("");
            }
        }
        locations
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub(crate) enum DependencyScope {
    Production = 1,
    DevelopmentOnly = 2,
    Mixed = Self::Production as u8 | Self::DevelopmentOnly as u8,
    Excluded = 4,
    #[default]
    Unknown = 8,
}

impl DependencyScope {
    pub(crate) fn label(self) -> Option<&'static str> {
        match self {
            Self::Production => Some("Production dependency"),
            Self::DevelopmentOnly => Some("Development-only dependency"),
            Self::Mixed => Some("Production and development dependency"),
            Self::Excluded => Some("Excluded dependency"),
            Self::Unknown => None,
        }
    }

    pub(crate) fn aggregate(scopes: impl IntoIterator<Item = Self>) -> Self {
        Self::from_evidence(scopes.into_iter().fold(0, |bits, scope| bits | scope as u8))
    }

    fn from_evidence(scopes: u8) -> Self {
        let production = scopes & Self::Production as u8 != 0;
        let development = scopes & Self::DevelopmentOnly as u8 != 0;
        match (production, development) {
            (true, true) => Self::Mixed,
            (true, false) => Self::Production,
            (false, true) if scopes & Self::Unknown as u8 == 0 => Self::DevelopmentOnly,
            _ if scopes == Self::Excluded as u8 => Self::Excluded,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Applicability {
    Production,
    DevelopmentOrBuild,
    InactiveTestData,
    #[default]
    Unknown,
}

pub(crate) fn classify_dependency_use(
    context: &str,
    scope: DependencyScope,
    locations: &[&str],
    corroborated: bool,
) -> Applicability {
    let has_locations = !locations.is_empty();
    let lock_path = |path: &str| {
        let names = path.split(['/', '\\']).filter(|name| !name.is_empty());
        names.clone().next_back().is_some_and(|name| {
            matches!(
                name,
                "npm-shrinkwrap.json"
                    | "go.sum"
                    | "packages.lock.json"
                    | "package-lock.json"
                    | "Package.resolved"
            ) || name.ends_with(".lock")
        })
    };
    if !corroborated
        && has_locations
        && locations.iter().all(|path| {
            let names = || path.split(['/', '\\']);
            lock_path(path)
                && names().any(|name| matches!(name, "test" | "tests" | "testsuite" | "spec"))
                && names().any(|name| {
                    matches!(
                        name,
                        "fixtures" | "testdata" | "_files" | "__files" | "__fixtures__"
                    )
                })
        })
    {
        return Applicability::InactiveTestData;
    }
    if !corroborated
        && has_locations
        && locations.iter().all(|path| {
            lock_path(path)
                && path
                    .split(['/', '\\'])
                    .any(|name| matches!(name, "vendor" | "examples" | "example" | "fixtures"))
        })
    {
        return Applicability::Unknown;
    }
    match (context, scope) {
        ("deployed", DependencyScope::Production | DependencyScope::Mixed) => {
            Applicability::Production
        }
        (_, DependencyScope::DevelopmentOnly) => Applicability::DevelopmentOrBuild,
        _ => Applicability::Unknown,
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Generator {
    pub name: Option<String>,
    pub version: Option<String>,
    pub vendor: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Component {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub reported_purl: Option<String>,
    pub coverage_warning: Option<String>,
    pub cpe: Option<String>,
    pub bom_ref: Option<String>,
    pub parent_ref: Option<String>,
    pub component_type: String,
    pub group: Option<String>,
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile: Option<LockfileEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub licenses: Vec<LicenseEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<ComponentHash>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identification_evidence: Vec<IdentificationEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syft_evidence: Vec<EvidenceProperty>,
}

impl Component {
    pub(crate) fn dependency_locations(&self) -> impl Iterator<Item = &str> {
        self.lockfile.iter().map(|lock| lock.path.as_str()).chain(
            self.syft_evidence.iter().filter_map(|property| {
                (property.name.starts_with("syft:location:")
                    && (property.name.ends_with(":path")
                        || property.name.ends_with(":virtualPath")))
                .then_some(property.value.as_str())
            }),
        )
    }

    pub(crate) fn dependency_scope(&self) -> DependencyScope {
        match (
            self.scope.as_deref(),
            self.lockfile
                .as_ref()
                .map(|lockfile| lockfile.scope.as_str()),
        ) {
            (Some("excluded"), _) => DependencyScope::Excluded,
            (Some("development" | "test" | "build"), _) | (_, Some("development")) => {
                DependencyScope::DevelopmentOnly
            }
            (Some("required" | "runtime"), _) | (_, Some("production")) => {
                DependencyScope::Production
            }
            _ => DependencyScope::Unknown,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LockfileEvidence {
    pub path: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub development_dependencies: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ComponentHash {
    pub algorithm: String,
    pub value: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IdentificationEvidence {
    pub field: String,
    pub concluded_value: Option<String>,
    pub confidence: Option<f32>,
    pub methods: Vec<IdentificationMethod>,
    pub tools: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IdentificationMethod {
    pub technique: String,
    pub confidence: Option<f32>,
    pub value: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EvidenceProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LicenseEvidence {
    pub field: String,
    pub value: String,
    pub acknowledgement: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Dependency {
    pub source_ref: String,
    pub depends_on: Vec<String>,
    pub provides: Vec<String>,
}

pub fn parse_inventory(raw: &[u8]) -> Result<Inventory> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FormatHeader {
        bom_format: Option<String>,
        spdx_version: Option<String>,
    }

    let header: FormatHeader = serde_json::from_slice(raw).context("invalid SBOM JSON")?;
    match (header.bom_format.as_deref(), header.spdx_version.as_deref()) {
        (Some("CycloneDX"), None) => parse_cyclonedx(raw),
        (None, Some("SPDX-2.3")) => crate::spdx::parse_spdx(raw),
        (None, Some(_)) => anyhow::bail!("unsupported SPDX version; use SPDX-2.3 JSON"),
        _ => anyhow::bail!(
            "SBOM must identify one supported format: CycloneDX JSON or SPDX-2.3 JSON"
        ),
    }
}

pub fn parse_cyclonedx(raw: &[u8]) -> Result<Inventory> {
    let json: Value = serde_json::from_slice(raw).context("invalid SBOM JSON")?;
    ensure!(
        json.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX"),
        "SBOM must declare CycloneDX as its bomFormat"
    );
    let bom = Bom::parse_json_value(json).context("invalid or unsupported CycloneDX document")?;
    ensure!(
        bom.version > 0,
        "CycloneDX document version must be positive"
    );

    let count = bom.components.as_ref().map_or(0, |list| list.0.len());
    let mut components = Vec::with_capacity(count);
    let mut refs = HashSet::with_capacity(count);
    let mut subject = None;
    let mut binary_identification = None;
    let mut timestamp = None;
    let mut generators = Vec::new();
    if let Some(metadata) = bom.metadata {
        timestamp = metadata.timestamp.map(|value| value.to_string());
        generators = metadata.tools.map(normalize_generators).unwrap_or_default();
        if let Some(root) = metadata.component {
            binary_identification = crate::binary_identification::from_subject(&root);
            collect_component(root, None, &mut refs, &mut components)?;
            subject = Some(components.remove(0));
        }
    }
    if let Some(list) = bom.components {
        for component in list.0 {
            collect_component(component, None, &mut refs, &mut components)?;
        }
    }
    let mut service_refs = HashSet::new();
    if let Some(services) = bom.services {
        register_service_refs(services, &mut refs, &mut service_refs)?;
    }
    let dependencies = bom.dependencies.map(|dependencies| {
        dependencies
            .0
            .into_iter()
            .map(|dependency| Dependency {
                source_ref: dependency.dependency_ref,
                depends_on: dependency.dependencies,
                provides: dependency.provides,
            })
            .collect()
    });

    Ok(Inventory {
        format: "cyclonedx".into(),
        document_namespace: None,
        spec_version: bom.spec_version.to_string(),
        document_version: bom.version,
        serial_number: bom.serial_number.map(|value| value.to_string()),
        timestamp,
        generators,
        subject,
        binary_identification,
        components,
        dependencies,
        service_refs,
        unmapped_dependencies: 0,
    })
}

fn collect_component(
    input: CycloneDxComponent,
    parent_ref: Option<String>,
    refs: &mut HashSet<String>,
    components: &mut Vec<Component>,
) -> Result<()> {
    let name = String::from(input.name);
    ensure!(!name.trim().is_empty(), "CycloneDX component name is empty");
    let bom_ref = input.bom_ref;
    register_ref(bom_ref.as_deref(), refs)?;
    let reported_purl = input.purl.map(|value| value.as_ref().to_owned());
    let version = input.version.map(String::from);
    let usable = usable_purl(
        reported_purl.as_deref(),
        version.as_deref(),
        input.version_range.is_some(),
    );
    let (version, purl, coverage_warning) = normalize_package_identity(version, usable);
    use cyclonedx_bom::models::license::{LicenseChoice, LicenseIdentifier};
    let licenses = input
        .licenses
        .into_iter()
        .flat_map(|list| list.0)
        .map(|entry| {
            let (field, value, acknowledgement) = match entry {
                LicenseChoice::Expression(expr) => (
                    "cyclonedx.expression",
                    expr.to_string(),
                    expr.acknowledgement,
                ),
                LicenseChoice::License(license) => {
                    let (field, value) = match license.license_identifier {
                        LicenseIdentifier::SpdxId(id) => ("cyclonedx.id", id.to_string()),
                        LicenseIdentifier::Name(name) => ("cyclonedx.name", name.to_string()),
                    };
                    (field, value, license.acknowledgement)
                }
            };
            LicenseEvidence {
                field: field.into(),
                value,
                acknowledgement: acknowledgement.map(|a| a.to_string()),
            }
        })
        .collect();
    let hashes = input
        .hashes
        .into_iter()
        .flat_map(|list| list.0)
        .map(|hash| ComponentHash {
            algorithm: hash.alg.to_string(),
            value: hash.content.0,
        })
        .collect();
    let identification_evidence = input
        .evidence
        .and_then(|evidence| evidence.identity)
        .unwrap_or_default()
        .into_iter()
        .map(|identity| IdentificationEvidence {
            field: match identity.field {
                cyclonedx_bom::models::component::IdentityField::Unknown(field) => field,
                field => field.to_string(),
            },
            concluded_value: identity.concluded_value,
            confidence: identity.confidence.and_then(reported_confidence),
            methods: identity
                .methods
                .into_iter()
                .flat_map(|list| list.0)
                .map(|method| IdentificationMethod {
                    technique: method.technique,
                    confidence: reported_confidence(method.confidence),
                    value: method.value,
                })
                .collect(),
            tools: identity.tools.map(|tools| tools.0).unwrap_or_default(),
        })
        .collect();
    let mut lockfile = None;
    let properties: Vec<_> = input
        .properties
        .into_iter()
        .flat_map(|list| list.0)
        .collect();
    let property = |name| {
        properties
            .iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.value.as_ref())
    };
    if let (Some(path), Some(scope @ ("production" | "development"))) = (
        property(crate::discovery::lockfiles::LOCK_PATH),
        property(crate::discovery::lockfiles::LOCK_SCOPE),
    ) {
        lockfile = Some(LockfileEvidence {
            path: path.to_owned(),
            scope: scope.to_owned(),
            installed_path: property(crate::discovery::lockfiles::INSTALLED_PATH)
                .map(str::to_owned),
            development_dependencies: properties
                .iter()
                .filter(|property| property.name == crate::discovery::lockfiles::DEV_EDGE)
                .map(|property| String::from(property.value.clone()))
                .collect(),
        });
    }
    let syft_evidence = properties
        .into_iter()
        .filter(|property| {
            matches!(
                property.name.as_str(),
                "syft:package:foundBy" | "syft:package:metadataType" | "syft:metadata:virtualPath"
            ) || property.name.starts_with("syft:location:")
        })
        .map(|property| EvidenceProperty {
            name: property.name,
            value: String::from(property.value),
        })
        .collect();
    let parent_index = components.len();
    components.push(Component {
        name,
        version,
        purl,
        reported_purl,
        coverage_warning,
        cpe: input.cpe.map(|value| value.to_string()),
        bom_ref,
        parent_ref,
        component_type: input.component_type.to_string(),
        group: input.group.map(String::from),
        scope: input.scope.map(|value| value.to_string()),
        lockfile,
        licenses,
        hashes,
        identification_evidence,
        syft_evidence,
    });
    if let Some(children) = input.components {
        for child in children.0 {
            collect_component(
                child,
                components[parent_index].bom_ref.clone(),
                refs,
                components,
            )?;
        }
    }
    Ok(())
}

fn reported_confidence(confidence: ConfidenceScore) -> Option<f32> {
    let reported = confidence.get();
    (0.0..=1.0).contains(&reported).then_some(reported)
}

pub(crate) fn qualified_name<'a>(package: &'a PackageUrl<'_>) -> std::borrow::Cow<'a, str> {
    match package.namespace() {
        Some(namespace) => format!("{namespace}/{}", package.name()).into(),
        None => package.name().into(),
    }
}

pub(crate) fn matches_registry_name(package: &PackageUrl<'_>, name: &str) -> bool {
    registry_name(package.ty(), &qualified_name(package)) == registry_name(package.ty(), name)
}

pub(crate) fn registry_name<'a>(ecosystem: &str, name: &'a str) -> std::borrow::Cow<'a, str> {
    match ecosystem {
        "nuget" => name.to_ascii_lowercase().into(),
        "pypi" => name
            .split(['-', '_', '.'])
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-")
            .to_ascii_lowercase()
            .into(),
        _ => name.into(),
    }
}

pub(crate) fn canonical_registry_purl(purl: PackageUrl<'_>) -> PackageUrl<'_> {
    if !matches!(purl.ty(), "pypi" | "nuget")
        || !purl.qualifiers().is_empty()
        || purl.subpath().is_some()
    {
        return purl;
    }
    let Ok(mut canonical) = PackageUrl::new(
        purl.ty().to_owned(),
        registry_name(purl.ty(), purl.name()).into_owned(),
    ) else {
        return purl;
    };
    if let Some(version) = purl.version()
        && canonical.with_version(version.to_owned()).is_err()
    {
        return purl;
    }
    canonical
}

pub(super) fn normalize_package_identity(
    version: Option<String>,
    usable: std::result::Result<PackageUrl<'_>, &'static str>,
) -> (Option<String>, Option<String>, Option<String>) {
    match usable {
        Ok(purl) => (
            version.or_else(|| purl.version().map(str::to_owned)),
            Some(purl.to_string()),
            None,
        ),
        Err(reason) => (version, None, Some(reason.to_owned())),
    }
}

pub(crate) fn comparison_version<'a>(ecosystem: &str, version: &'a str) -> &'a str {
    if ecosystem == "golang" {
        version.strip_prefix('v').unwrap_or(version)
    } else {
        version
    }
}

pub(crate) fn usable_purl(
    reported: Option<&str>,
    declared_version: Option<&str>,
    version_range: bool,
) -> std::result::Result<PackageUrl<'static>, &'static str> {
    let reported = reported.ok_or("no package URL was supplied")?;
    let purl: PackageUrl<'static> = reported
        .parse()
        .map_err(|_| "the reported package URL is invalid")?;
    let version = purl
        .version()
        .filter(|version| {
            !version.trim().is_empty() && !matches!(*version, "NONE" | "NOASSERTION" | "UNKNOWN")
        })
        .ok_or("the reported package URL has no version")?;
    if version_range {
        return Err("the component declares a version range");
    }
    if declared_version.is_some_and(|declared| declared != version) {
        return Err("the reported package URL and component disagree on the version");
    }
    Ok(purl)
}

fn register_ref(bom_ref: Option<&str>, refs: &mut HashSet<String>) -> Result<()> {
    if let Some(bom_ref) = bom_ref {
        ensure!(!bom_ref.trim().is_empty(), "CycloneDX bom-ref is empty");
        ensure!(
            refs.insert(bom_ref.to_owned()),
            "CycloneDX bom-ref is not unique"
        );
    }
    Ok(())
}

fn register_service_refs(
    services: Services,
    refs: &mut HashSet<String>,
    service_refs: &mut HashSet<String>,
) -> Result<()> {
    for service in services.0 {
        register_ref(service.bom_ref.as_deref(), refs)?;
        if let Some(reference) = service.bom_ref {
            service_refs.insert(reference);
        }
        if let Some(children) = service.services {
            register_service_refs(children, refs, service_refs)?;
        }
    }
    Ok(())
}

fn normalize_generators(tools: Tools) -> Vec<Generator> {
    match tools {
        Tools::List(tools) => tools
            .into_iter()
            .map(|tool| Generator {
                name: tool.name.map(String::from),
                version: tool.version.map(String::from),
                vendor: tool.vendor.map(String::from),
            })
            .collect(),
        Tools::Object {
            components,
            services,
        } => {
            let mut generators = Vec::new();
            if let Some(components) = components {
                generators.extend(components.0.into_iter().map(|tool| Generator {
                    name: Some(tool.name.into()),
                    version: tool.version.map(String::from),
                    vendor: tool.group.map(String::from),
                }));
            }
            if let Some(services) = services {
                generators.extend(services.0.into_iter().map(|tool| Generator {
                    name: Some(tool.name.into()),
                    version: tool.version.map(String::from),
                    vendor: tool.group.map(String::from),
                }));
            }
            generators
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Applicability, DependencyScope, classify_dependency_use};

    #[test]
    fn distinguishes_fixture_inventory_from_deployment_and_build_evidence() {
        let fixture = "/vendor/magento/dev/tests/integration/testsuite/_files/sample/composer.lock";
        let cases = [
            (
                "deployed",
                DependencyScope::Production,
                vec![fixture],
                false,
                Applicability::InactiveTestData,
            ),
            (
                "deployed",
                DependencyScope::Production,
                vec![fixture],
                true,
                Applicability::Production,
            ),
            (
                "deployed",
                DependencyScope::Mixed,
                vec![fixture, "/composer.lock"],
                false,
                Applicability::Production,
            ),
            (
                "declared",
                DependencyScope::Production,
                vec!["/composer.lock"],
                false,
                Applicability::Unknown,
            ),
            (
                "deployed",
                DependencyScope::DevelopmentOnly,
                vec!["/composer.lock"],
                false,
                Applicability::DevelopmentOrBuild,
            ),
            (
                "deployed",
                DependencyScope::Production,
                vec!["/vendor/lib/composer.lock"],
                false,
                Applicability::Unknown,
            ),
            (
                "deployed",
                DependencyScope::Production,
                vec!["/examples/sample/package-lock.json"],
                false,
                Applicability::Unknown,
            ),
            (
                "deployed",
                DependencyScope::Unknown,
                vec![fixture, ""],
                false,
                Applicability::Unknown,
            ),
        ];
        for (context, scope, paths, corroborated, expected) in cases {
            assert_eq!(
                classify_dependency_use(context, scope, &paths, corroborated),
                expected,
                "{paths:?}"
            );
        }
    }
    use anyhow::Context;
    use serde_json::json;

    use super::parse_cyclonedx;

    #[test]
    fn normalizes_supported_document_versions() -> anyhow::Result<()> {
        for spec_version in ["1.3", "1.4", "1.5", "1.6", "1.7"] {
            let json = json!({
                "bomFormat": "CycloneDX",
                "specVersion": spec_version,
                "version": 1,
                "components": [{
                    "type": "library", "name": "one", "version": "2.0.0",
                    "purl": "pkg:cargo/one@2.0.0"
                }]
            });
            let inventory = parse_cyclonedx(&serde_json::to_vec(&json)?)?;
            assert_eq!(inventory.spec_version, spec_version);
            assert_eq!(
                inventory.components[0].purl.as_deref(),
                Some("pkg:cargo/one@2.0.0")
            );
        }
        Ok(())
    }

    #[test]
    fn keeps_reported_identity_confidence_without_synthesizing_scores() -> anyhow::Result<()> {
        let json = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{
                "type": "library", "name": "example", "version": "1.0",
                "evidence": {"identity": [
                    {"field": "name", "confidence": 0.75, "concludedValue": "example",
                     "methods": [{"technique": "binary-analysis", "confidence": 0.5, "value": "signature"}]},
                    {"field": "version", "concludedValue": "1.0"}
                ]}
            }]
        });
        let inventory = parse_cyclonedx(&serde_json::to_vec(&json)?)?;
        let evidence = &inventory.components[0].identification_evidence;
        assert_eq!(evidence[0].field, "name");
        assert_eq!(evidence[0].confidence, Some(0.75));
        assert_eq!(evidence[0].methods[0].confidence, Some(0.5));
        assert_eq!(evidence[1].confidence, None);
        assert!(inventory.components[0].purl.is_none());
        Ok(())
    }

    #[test]
    fn preserves_syft_style_provenance_components_and_graph() -> anyhow::Result<()> {
        let json = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 2,
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "metadata": {
                "timestamp": "2026-12-03T10:00:00Z",
                "tools": { "components": [{
                    "type": "application", "group": "anchore", "name": "syft", "version": "1.0.0"
                }]},
                "component": { "type": "application", "bom-ref": "app", "name": "example" }
            },
            "components": [{
                "type": "library", "bom-ref": "pkg", "name": "pkg", "version": "1.0",
                "scope": "optional", "purl": "pkg:npm/pkg@1.0",
                "components": [{
                    "type": "library", "bom-ref": "child", "name": "child",
                    "purl": "pkg:pypi/child@2.0"
                }]
            }],
            "dependencies": [
                { "ref": "app", "dependsOn": ["pkg"] },
                { "ref": "pkg", "dependsOn": ["child"] },
                { "ref": "child", "dependsOn": [] }
            ]
        });
        let inventory = parse_cyclonedx(&serde_json::to_vec(&json)?)?;
        assert_eq!(inventory.document_version, 2);
        assert_eq!(inventory.generators[0].name.as_deref(), Some("syft"));
        assert_eq!(
            inventory.subject.and_then(|root| root.bom_ref).as_deref(),
            Some("app")
        );
        assert_eq!(inventory.components.len(), 2);
        assert_eq!(inventory.components[0].scope.as_deref(), Some("optional"));
        assert_eq!(inventory.components[1].parent_ref.as_deref(), Some("pkg"));
        assert_eq!(inventory.components[1].version.as_deref(), Some("2.0"));
        let dependencies = inventory.dependencies.context("fixture has dependencies")?;
        assert_eq!(dependencies[0].depends_on, ["pkg"]);
        assert!(dependencies[2].depends_on.is_empty());
        Ok(())
    }

    #[test]
    fn retains_reported_identities_that_cannot_be_matched() -> anyhow::Result<()> {
        let json = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "version": 1,
            "components": [
                {"type": "library", "name": "one", "version": "2", "purl": "pkg:npm/one@1"},
                {"type": "library", "name": "two", "version": "1", "purl": "pkg:npm/two"},
                {"type": "library", "name": "three", "purl": "bad"},
                {"type": "library", "name": "four", "purl": "pkg:npm/four@3", "versionRange": ">=2"}
            ]
        });
        let inventory = parse_cyclonedx(&serde_json::to_vec(&json)?)?;
        assert!(inventory.dependencies.is_none());
        for component in inventory.components {
            assert!(component.purl.is_none());
            assert!(component.reported_purl.is_some());
            assert!(component.coverage_warning.is_some());
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_unsupported_and_ambiguous_documents() {
        let inputs = [
            "{",
            r#"{"bomFormat":"SPDX","specVersion":"1.5","version":1}"#,
            r#"{"bomFormat":"CycloneDX","version":1}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"9.0","version":1}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":0}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library"}]}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[
                {"type":"library","name":"one","bom-ref":"duplicate"},
                {"type":"library","name":"two","bom-ref":"duplicate"}]}"#,
        ];
        for input in inputs {
            assert!(parse_cyclonedx(input.as_bytes()).is_err(), "{input}");
        }
    }
}
