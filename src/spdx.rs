use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::{Context, Result, ensure};
use packageurl::PackageUrl;
use spdx_rs::models::{
    ExternalPackageReferenceCategory, PackageInformation, PrimaryPackagePurpose, Relationship,
    RelationshipType, SPDX,
};

use crate::inventory::{
    Component, Dependency, Generator, Inventory, normalize_package_identity, usable_purl,
};

pub fn parse_spdx(raw: &[u8]) -> Result<Inventory> {
    let document: SPDX = serde_json::from_slice(raw).context("invalid SPDX JSON document")?;
    let creation = &document.document_creation_information;
    ensure!(
        creation.spdx_version == "SPDX-2.3",
        "SPDX import supports version 2.3 JSON"
    );
    ensure!(
        creation.spdx_identifier == "SPDXRef-DOCUMENT" && creation.data_license == "CC0-1.0",
        "invalid SPDX document identifier or data license"
    );
    ensure!(
        !creation.document_name.trim().is_empty() && !creation.creation_info.creators.is_empty(),
        "SPDX document must name the document and its creators"
    );
    ensure!(
        reqwest::Url::parse(&creation.spdx_document_namespace)
            .is_ok_and(|url| url.fragment().is_none()),
        "SPDX document namespace must be an absolute URI without a fragment"
    );

    // The graph borrows relationships only. Release the validation indexes before
    // moving the package fields into the normalized inventory.
    let (subject_id, graph) = {
        let (package_ids, authorities) = validate_element_ids(&document)?;
        let described = described_elements(&document);
        let subject_id = unique_value(Some(&described))
            .filter(|id| package_ids.contains(id))
            .map(str::to_owned);
        (
            subject_id,
            package_graph(&document.relationships, &package_ids, &authorities),
        )
    };

    let mut subject = None;
    let mut components = Vec::with_capacity(document.package_information.len());
    for package in document.package_information {
        let id = package.package_spdx_identifier.as_str();
        let parent = unique_value(graph.parents.get(id)).map(str::to_owned);
        let scope = unique_value(graph.scopes.get(id)).map(str::to_owned);
        let is_subject = subject_id.as_deref() == Some(id);
        let component = normalize_package(package, parent, scope);
        if is_subject {
            subject = Some(component);
        } else {
            components.push(component);
        }
    }

    let dependencies = (!graph.edges.is_empty()).then(|| {
        graph
            .edges
            .into_iter()
            .map(|(source, dependencies)| Dependency {
                source_ref: source.to_owned(),
                depends_on: dependencies.into_iter().map(str::to_owned).collect(),
                provides: Vec::new(),
            })
            .collect()
    });

    Ok(Inventory {
        format: "spdx".into(),
        spec_version: "2.3".into(),
        document_version: 1,
        serial_number: None,
        document_namespace: Some(creation.spdx_document_namespace.clone()),
        timestamp: Some(creation.creation_info.created.to_rfc3339()),
        generators: creation
            .creation_info
            .creators
            .iter()
            .filter_map(|creator| {
                // SPDX leaves tools' names and versions in one free-text string.
                creator.strip_prefix("Tool: ").map(|tool| Generator {
                    name: Some(tool.to_owned()),
                    version: None,
                    vendor: None,
                })
            })
            .collect(),
        subject,
        binary_identification: None,
        components,
        dependencies,
        service_refs: HashSet::new(),
        unmapped_dependencies: graph.unmapped,
    })
}

fn validate_element_ids(document: &SPDX) -> Result<(HashSet<&str>, HashSet<&str>)> {
    let packages: HashSet<_> = document
        .package_information
        .iter()
        .map(|package| package.package_spdx_identifier.as_str())
        .collect();
    ensure!(
        packages.len() == document.package_information.len()
            && document
                .package_information
                .iter()
                .all(|package| !package.package_name.trim().is_empty()),
        "SPDX package has an empty name or duplicate identifier"
    );

    let mut identifiers = HashSet::from(["SPDXRef-DOCUMENT"]);
    for id in packages
        .iter()
        .copied()
        .chain(
            document
                .file_information
                .iter()
                .map(|file| file.file_spdx_identifier.as_str()),
        )
        .chain(
            document
                .snippet_information
                .iter()
                .map(|snippet| snippet.snippet_spdx_identifier.as_str()),
        )
    {
        ensure!(
            is_reference(id, "SPDXRef-") && identifiers.insert(id),
            "SPDX element identifier is invalid or duplicate"
        );
    }
    let mut authorities = HashSet::new();
    for reference in &document
        .document_creation_information
        .external_document_references
    {
        let id = reference.id_string.as_str();
        ensure!(
            is_reference(id, "DocumentRef-") && authorities.insert(id),
            "SPDX external document identifier is invalid or duplicate"
        );
    }
    Ok((packages, authorities))
}

fn is_reference(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|name| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    })
}

fn described_elements(document: &SPDX) -> BTreeSet<&str> {
    let root = document
        .document_creation_information
        .spdx_identifier
        .as_str();
    document
        .document_creation_information
        .document_describes
        .iter()
        .map(String::as_str)
        .chain(document.relationships.iter().filter_map(|relationship| {
            let id = relationship.spdx_element_id.as_str();
            let related = relationship.related_spdx_element.as_str();
            match relationship.relationship_type {
                RelationshipType::Describes if id == root => Some(related),
                RelationshipType::DescribedBy if related == root => Some(id),
                _ => None,
            }
        }))
        .collect()
}

#[derive(Default)]
struct PackageGraph<'a> {
    unmapped: usize,
    edges: BTreeMap<&'a str, BTreeSet<&'a str>>,
    parents: BTreeMap<&'a str, BTreeSet<&'a str>>,
    scopes: BTreeMap<&'a str, BTreeSet<&'static str>>,
}

fn package_graph<'a>(
    relationships: &'a [Relationship],
    packages: &HashSet<&str>,
    document_authorities: &HashSet<&str>,
) -> PackageGraph<'a> {
    use RelationshipType::*;

    let is_package_endpoint = |id: &str| {
        packages.contains(id)
            || id.split_once(':').is_some_and(|(authority, element)| {
                document_authorities.contains(authority) && is_reference(element, "SPDXRef-")
            })
    };
    let mut graph = PackageGraph::default();
    let mut scoped_edges = BTreeSet::new();
    for relationship in relationships {
        let source = relationship.spdx_element_id.as_str();
        let target = relationship.related_spdx_element.as_str();
        let relation = &relationship.relationship_type;
        let (from, to, scope) = match relation {
            DependsOn | HasPrerequisite => (source, target, None),
            DependencyOf | PrerequisiteFor => (target, source, None),
            BuildDependencyOf => (target, source, Some("build")),
            DevDependencyOf => (target, source, Some("development")),
            OptionalDependencyOf => (target, source, Some("optional")),
            ProvidedDependencyOf => (target, source, Some("provided")),
            TestDependencyOf => (target, source, Some("test")),
            RuntimeDependencyOf => (target, source, Some("runtime")),
            Contains | ContainedBy => {
                let (parent, child) = if *relation == Contains {
                    (source, target)
                } else {
                    (target, source)
                };
                if packages.contains(parent) && packages.contains(child) {
                    graph.parents.entry(child).or_default().insert(parent);
                }
                continue;
            }
            _ => continue,
        };
        if !is_package_endpoint(from) {
            graph.unmapped += 1;
            continue;
        }
        if to == "NONE" {
            graph.edges.entry(from).or_default();
        } else if is_package_endpoint(to) {
            graph.edges.entry(from).or_default().insert(to);
            if let Some(scope) = scope {
                scoped_edges.insert((from, to));
                graph.scopes.entry(to).or_default().insert(scope);
            }
        } else {
            graph.unmapped += 1;
        }
    }
    if !scoped_edges.is_empty() {
        for (source, targets) in &graph.edges {
            for target in targets {
                if !scoped_edges.contains(&(*source, *target)) {
                    graph.scopes.remove(target);
                }
            }
        }
    }
    graph
}

fn unique_value<'a>(values: Option<&BTreeSet<&'a str>>) -> Option<&'a str> {
    values
        .filter(|values| values.len() == 1)
        .and_then(|values| values.first().copied())
}

fn normalize_package(
    package: PackageInformation,
    parent_ref: Option<String>,
    scope: Option<String>,
) -> Component {
    let version = package.package_version;
    let mut cpe = BTreeSet::new();
    let mut reported = BTreeSet::new();
    for reference in package.external_reference {
        match (
            reference.reference_category,
            reference.reference_type.as_str(),
        ) {
            (ExternalPackageReferenceCategory::Security, "cpe23Type" | "cpe22Type") => {
                cpe.insert(reference.reference_locator);
            }
            (ExternalPackageReferenceCategory::PackageManager, "purl") => {
                reported.insert(reference.reference_locator);
            }
            _ => {}
        }
    }
    let usable = if package.primary_package_purpose == Some(PrimaryPackagePurpose::File) {
        Err("SPDX identifies this component as a file")
    } else {
        package_purl(&reported, version.as_deref())
    };
    let (version, purl, coverage_warning) = normalize_package_identity(version, usable);
    Component {
        name: package.package_name,
        version,
        purl,
        reported_purl: unique_reference(reported),
        coverage_warning,
        cpe: unique_reference(cpe),
        bom_ref: Some(package.package_spdx_identifier),
        parent_ref,
        component_type: match package.primary_package_purpose {
            Some(PrimaryPackagePurpose::Application) => "application",
            Some(PrimaryPackagePurpose::Framework) => "framework",
            Some(PrimaryPackagePurpose::Library) => "library",
            Some(PrimaryPackagePurpose::Container) => "container",
            Some(PrimaryPackagePurpose::OperatingSystem) => "operating-system",
            Some(PrimaryPackagePurpose::Device) => "device",
            Some(PrimaryPackagePurpose::Firmware) => "firmware",
            Some(PrimaryPackagePurpose::Source) => "source",
            Some(PrimaryPackagePurpose::Archive) => "archive",
            Some(PrimaryPackagePurpose::File) => "file",
            Some(PrimaryPackagePurpose::Install) => "install",
            Some(PrimaryPackagePurpose::Other) | None => "package",
        }
        .into(),
        group: None,
        scope,
        lockfile: None,
        hashes: vec![],
        identification_evidence: vec![],
        syft_evidence: vec![],
        licenses: [
            ("spdx.licenseDeclared", &package.declared_license),
            ("spdx.licenseConcluded", &package.concluded_license),
        ]
        .into_iter()
        .filter_map(|(field, value)| {
            Some(crate::inventory::LicenseEvidence {
                field: field.into(),
                value: value.as_ref()?.to_string(),
                acknowledgement: None,
            })
        })
        .collect(),
    }
}

fn unique_reference(mut values: BTreeSet<String>) -> Option<String> {
    if values.len() == 1 {
        values.pop_first()
    } else {
        None
    }
}

fn package_purl(
    values: &BTreeSet<String>,
    declared_version: Option<&str>,
) -> std::result::Result<PackageUrl<'static>, &'static str> {
    let mut chosen = None;
    for candidate in values {
        let purl = usable_purl(Some(candidate), declared_version, false)?;
        if chosen.as_ref().is_some_and(|chosen| chosen != &purl) {
            return Err("SPDX reports conflicting package URLs");
        }
        chosen = Some(purl);
    }
    chosen.ok_or("no package URL was supplied")
}

#[cfg(test)]
mod tests {
    use anyhow::{Context, Result};
    use serde_json::{Value, json};

    use super::parse_spdx;

    fn document() -> Value {
        json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "fixture",
            "documentNamespace": "https://example.com/spdx/fixture",
            "creationInfo": {
                "created": "2026-12-03T18:00:00Z",
                "creators": ["Organization: Example", "Tool: syft-1.57.2"]
            }
        })
    }

    fn package(id: &str, name: &str, version: &str) -> Value {
        json!({
            "SPDXID": id,
            "name": name,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
        })
    }

    fn reference(purl: &str) -> Value {
        json!({
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": purl,
        })
    }

    #[test]
    fn imports_package_data_and_normalizes_graph_direction() -> Result<()> {
        let mut document = document();
        let root = package("SPDXRef-App", "example", "1.0.0");
        let mut library = package("SPDXRef-Library", "sample", "1.2.3");
        library["externalRefs"] = json!([reference("pkg:npm/sample@1.2.3")]);
        document["packages"] = json!([root, library]);
        document["files"] = json!([{
            "SPDXID": "SPDXRef-File",
            "fileName": "package-lock.json",
            "checksums": [{ "algorithm": "SHA1", "checksumValue": "ab".repeat(20) }]
        }]);
        document["relationships"] = json!([
            {"spdxElementId":"SPDXRef-App","relationshipType":"DESCRIBED_BY","relatedSpdxElement":"SPDXRef-DOCUMENT"},
            {"spdxElementId":"SPDXRef-Library","relationshipType":"DEV_DEPENDENCY_OF","relatedSpdxElement":"SPDXRef-App"},
            {"spdxElementId":"SPDXRef-Library","relationshipType":"CONTAINED_BY","relatedSpdxElement":"SPDXRef-App"},
            {"spdxElementId":"SPDXRef-App","relationshipType":"CONTAINS","relatedSpdxElement":"SPDXRef-File"},
            {"spdxElementId":"SPDXRef-Library","relationshipType":"DEPENDS_ON","relatedSpdxElement":"NOASSERTION"}
        ]);
        let inventory = parse_spdx(&serde_json::to_vec(&document)?)?;
        assert_eq!(inventory.format, "spdx");
        assert_eq!(inventory.spec_version, "2.3");
        assert_eq!(
            inventory.document_namespace.as_deref(),
            Some("https://example.com/spdx/fixture")
        );
        assert_eq!(
            inventory.timestamp.as_deref(),
            Some("2026-12-03T18:00:00+00:00")
        );
        assert_eq!(inventory.generators[0].name.as_deref(), Some("syft-1.57.2"));
        assert_eq!(
            inventory.subject.map(|subject| subject.name).as_deref(),
            Some("example")
        );
        assert_eq!(inventory.components.len(), 1);
        let component = &inventory.components[0];
        assert_eq!(component.purl.as_deref(), Some("pkg:npm/sample@1.2.3"));
        assert_eq!(component.scope.as_deref(), Some("development"));
        assert_eq!(component.parent_ref.as_deref(), Some("SPDXRef-App"));
        let dependencies = inventory
            .dependencies
            .context("package dependency expected")?;
        assert_eq!(dependencies.len(), 1);
        assert_eq!(dependencies[0].source_ref, "SPDXRef-App");
        assert_eq!(dependencies[0].depends_on, ["SPDXRef-Library"]);
        Ok(())
    }

    #[test]
    fn preserves_coverage_warnings_for_conflicts_and_files() -> Result<()> {
        let mut document = document();
        let mut conflict = package("SPDXRef-Conflict", "sample", "1.0.0");
        conflict["externalRefs"] = json!([
            reference("pkg:npm/sample@1.0.0"),
            reference("pkg:npm/another@1.0.0")
        ]);
        let mut mismatch = package("SPDXRef-Mismatch", "sample", "2.0.0");
        mismatch["externalRefs"] = json!([reference("pkg:npm/sample@1.0.0")]);
        let mut file = package("SPDXRef-File", "package-lock.json", "1.0.0");
        file["primaryPackagePurpose"] = json!("FILE");
        file["externalRefs"] = json!([reference("pkg:npm/sample@1.0.0")]);
        document["packages"] = json!([conflict, mismatch, file]);
        document["documentDescribes"] = json!(["SPDXRef-Conflict", "SPDXRef-Mismatch"]);
        let inventory = parse_spdx(&serde_json::to_vec(&document)?)?;
        assert!(inventory.subject.is_none());
        assert_eq!(inventory.components.len(), 3);
        assert!(
            inventory
                .components
                .iter()
                .all(|component| component.purl.is_none())
        );
        assert_eq!(
            inventory.components[0].coverage_warning.as_deref(),
            Some("SPDX reports conflicting package URLs")
        );
        assert_eq!(
            inventory.components[1].reported_purl.as_deref(),
            Some("pkg:npm/sample@1.0.0")
        );
        assert_eq!(inventory.components[2].component_type, "file");
        assert!(inventory.dependencies.is_none());
        Ok(())
    }

    #[test]
    fn dependency_scope_accounts_for_every_project_using_a_component() -> Result<()> {
        let mut document = document();
        document["packages"] = json!([
            package("SPDXRef-TestApp", "test-app", "1"),
            package("SPDXRef-OtherApp", "other-app", "1"),
            package("SPDXRef-Library", "sample", "1"),
        ]);
        document["relationships"] = json!([
            {"spdxElementId":"SPDXRef-Library","relationshipType":"DEV_DEPENDENCY_OF","relatedSpdxElement":"SPDXRef-TestApp"},
            {"spdxElementId":"SPDXRef-TestApp","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-Library"},
        ]);
        let scope = |document: &Value| -> Result<Option<String>> {
            let inventory = parse_spdx(&serde_json::to_vec(document)?)?;
            Ok(inventory
                .components
                .last()
                .context("missing library")?
                .scope
                .clone())
        };
        assert_eq!(scope(&document)?.as_deref(), Some("development"));
        document["relationships"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "spdxElementId":"SPDXRef-OtherApp",
                "relationshipType":"DEPENDS_ON",
                "relatedSpdxElement":"SPDXRef-Library",
            }));
        assert_eq!(scope(&document)?, None);
        document["relationships"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "spdxElementId":"SPDXRef-Library",
                "relationshipType":"DEV_DEPENDENCY_OF",
                "relatedSpdxElement":"SPDXRef-OtherApp",
            }));
        assert_eq!(scope(&document)?.as_deref(), Some("development"));
        Ok(())
    }

    #[test]
    fn scopes_external_dependency_references_to_declared_documents() -> Result<()> {
        let mut document = document();
        document["packages"] = json!([package("SPDXRef-App", "sample", "1.0.0")]);
        document["externalDocumentRefs"] = json!([{
            "externalDocumentId": "DocumentRef-TrustedIdentifier",
            "spdxDocument": "https://example.com/spdx/another",
            "checksum": { "algorithm": "SHA256", "checksumValue": "ab".repeat(32) }
        }]);
        document["relationships"] = json!([
            {
                "spdxElementId": "SPDXRef-App",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "DocumentRef-TrustedIdentifier:SPDXRef-Library"
            },
            {
                "spdxElementId": "SPDXRef-App",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "DocumentRef-Missing:SPDXRef-Library"
            },
        ]);
        let inventory = parse_spdx(&serde_json::to_vec(&document)?)?;
        let dependencies = inventory
            .dependencies
            .context("external dependency expected")?;
        assert_eq!(
            dependencies[0].depends_on,
            ["DocumentRef-TrustedIdentifier:SPDXRef-Library"]
        );
        Ok(())
    }

    #[test]
    fn rejects_bad_json_and_inconsistent_element_ids() -> Result<()> {
        let mut invalid_version = document();
        invalid_version["spdxVersion"] = json!("SPDX-2.2");
        let mut invalid_date = document();
        invalid_date["creationInfo"]["created"] = json!("tomorrow");
        let mut duplicate = document();
        duplicate["packages"] = json!([
            package("SPDXRef-DUP", "one", "1"),
            package("SPDXRef-DUP", "two", "2")
        ]);
        let mut wrong_namespace = document();
        wrong_namespace["documentNamespace"] = json!("not a URI");
        for index in [invalid_version, invalid_date, duplicate, wrong_namespace] {
            assert!(parse_spdx(&serde_json::to_vec(&index)?).is_err());
        }
        assert!(parse_spdx(b"{").is_err());
        Ok(())
    }
}
