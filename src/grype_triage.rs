use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use anyhow::Result;
use packageurl::PackageUrl;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    grype::Finding,
    grype_remediation::{direct_application_selector, read_report, verified_fixed_version},
    inventory::{
        Applicability, Component, DependencyScope, classify_dependency_use, parse_inventory,
    },
    priority::Priority,
    providers::{is_cve, is_ghsa},
    store::advisory::AdvisoryStore,
};

#[derive(Default, Serialize)]
pub(crate) struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub negligible: usize,
    pub unknown: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Negligible,
    Unknown,
}

impl Severity {
    pub(crate) const LEVELS: [Self; 6] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Negligible,
        Self::Unknown,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::Negligible => "Negligible",
            Self::Unknown => "Unknown",
        }
    }

    pub(crate) fn from_report(value: &str) -> Self {
        Self::LEVELS
            .into_iter()
            .find(|severity| severity.label().eq_ignore_ascii_case(value))
            .unwrap_or(Self::Unknown)
    }
}

impl SeverityCounts {
    pub(crate) fn at(&mut self, severity: Severity) -> &mut usize {
        match severity {
            Severity::Critical => &mut self.critical,
            Severity::High => &mut self.high,
            Severity::Medium => &mut self.medium,
            Severity::Low => &mut self.low,
            Severity::Negligible => &mut self.negligible,
            Severity::Unknown => &mut self.unknown,
        }
    }

    pub(crate) fn count(&self, severity: Severity) -> usize {
        match severity {
            Severity::Critical => self.critical,
            Severity::High => self.high,
            Severity::Medium => self.medium,
            Severity::Low => self.low,
            Severity::Negligible => self.negligible,
            Severity::Unknown => self.unknown,
        }
    }
}

#[derive(Clone, Default)]
struct Risk {
    priority: Option<Priority>,
    reachable: Option<bool>,
}

impl Risk {
    fn order(&self) -> (i64, bool) {
        (
            self.priority
                .as_ref()
                .and_then(Priority::urgent_rank)
                .unwrap_or(0),
            self.reachable == Some(true),
        )
    }
}

#[derive(Serialize)]
pub(crate) struct Match {
    pub id: usize,
    pub advisory: String,
    pub package: String,
    pub severity: Severity,
    pub ecosystem: String,
    pub installed_version: String,
    pub purl: Option<String>,
    pub fixed_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_conflict: Option<Value>,
    pub locations: Vec<String>,
    pub source_url: Option<String>,
    pub advisory_url: Option<String>,
    pub dependency_scope: DependencyScope,
    pub applicability: Applicability,
    pub dependency_path: Option<Vec<String>>,
    pub priority: Option<Priority>,
    pub reachable: Option<bool>,
    pub match_types: BTreeSet<String>,
    pub advisory_namespace: String,
    pub reported_fix: crate::grype::Fix,
    pub image_layers: BTreeSet<String>,
}

#[derive(Serialize)]
pub(crate) struct Triage {
    pub project: String,
    pub languages: BTreeSet<&'static str>,
    pub frameworks: BTreeSet<String>,
    pub target: i64,
    pub evaluation: i64,
    pub scan: i64,
    pub observation: i64,
    #[serde(skip)]
    pub evaluated_at: i64,
    #[serde(skip)]
    pub components: usize,
    #[serde(skip)]
    pub ignored_matches: usize,
    pub context: Option<String>,
    pub source: Option<String>,
    pub counts: SeverityCounts,
    pub groups: Vec<Vec<Match>>,
}

pub(crate) async fn load(
    store: AdvisoryStore<'_>,
    target: i64,
    evaluation: i64,
    finding_ids: Option<&BTreeSet<usize>>,
) -> Result<Option<Triage>> {
    let Some(saved) = store.grype_evidence(target, evaluation).await? else {
        return Ok(None);
    };
    let report = read_report(&saved.report)?;
    let raw = store.inventory_for_snapshot(saved.snapshot_id).await?;
    let inventory = parse_inventory(&raw)?;
    let graph = crate::graph::dependency_report(&inventory);
    let selected = || {
        report
            .findings
            .iter()
            .enumerate()
            .filter(|(index, _)| finding_ids.is_none_or(|ids| ids.contains(&(index + 1))))
    };
    let comparison = if selected().any(|(_, finding)| finding.vulnerability.fix.state == "fixed") {
        crate::correlation::correlate(store, target)
            .await
            .ok()
            .filter(|comparison| comparison["scans"]["grype"]["scan_id"] == saved.scan_id)
    } else {
        None
    };
    let assessments = assessments(store, saved.observation_id, evaluation).await?;
    let selector = |finding: &Finding| {
        let purl = finding.artifact.purl.as_deref()?;
        Some(crate::deployed_reachability::selector_digest(
            &finding.vulnerability.id,
            purl,
        ))
    };
    let reachability = if saved.context == "deployed" {
        let selectors = selected()
            .filter_map(|(_, finding)| selector(finding))
            .collect();
        crate::store::java_reachability::recorded_statuses(
            store,
            saved.observation_id,
            saved.evaluated_at,
            &selectors,
        )
        .await?
    } else {
        BTreeMap::new()
    };
    let repository = inventory
        .subject
        .as_ref()
        .and_then(|subject| repository(subject, &saved.source));
    let mut components = BTreeMap::<&str, Vec<&Component>>::new();
    for component in inventory.components_including_subject() {
        if let Some(purl) = component.purl.as_deref() {
            components.entry(purl).or_default().push(component);
        }
    }
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    let mut counts = SeverityCounts::default();
    let mut languages = BTreeSet::new();
    let mut frameworks = BTreeSet::new();
    for component in inventory.components_including_subject() {
        if let Some(purl) = component
            .purl
            .as_deref()
            .and_then(|value| value.parse::<PackageUrl>().ok())
        {
            if let Some((_, language)) = ecosystem(purl.ty()) {
                languages.insert(language);
            }
            if let Some(framework) = framework(&purl) {
                frameworks.insert(framework.to_owned());
            } else if component.component_type == "framework" {
                frameworks.insert(component.name.clone());
            }
        } else if component.component_type == "framework" {
            frameworks.insert(component.name.clone());
        }
    }
    for (index, finding) in selected() {
        let severity = Severity::from_report(&finding.vulnerability.severity);
        *counts.at(severity) += 1;
        let purl = finding.artifact.purl.as_deref();
        let recorded = purl
            .and_then(|purl| components.get(purl))
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut risk = direct_application_selector(finding)
            .and_then(|(_, purl)| assessments.get(&(finding.vulnerability.id.clone(), purl)))
            .cloned()
            .unwrap_or_default();
        if let Some(reachable) =
            selector(finding).and_then(|digest| reachability.get(digest.as_slice()))
        {
            risk.reachable = Some(*reachable);
        }
        let dependency_path = purl.and_then(|purl| graph.as_ref()?.dependency_path(purl));
        let provider_conflict = purl.and_then(|purl| {
            crate::correlation::finding_conflict(
                comparison.as_ref()?,
                crate::grype::NAME,
                purl,
                &finding.vulnerability.id,
            )
        });
        let fixed_version = recorded
            .iter()
            .any(|component| {
                component.version.as_deref() == Some(finding.artifact.version.as_str())
            })
            .then(|| verified_fixed_version(&report, finding))
            .flatten()
            .filter(|_| provider_conflict.is_none())
            .map(str::to_owned);
        let locations = recorded_locations(finding, recorded, &saved.source);
        let dependency_scope = DependencyScope::aggregate(
            recorded
                .iter()
                .map(|component| component.dependency_scope()),
        );
        let applicability = classify_dependency_use(
            &saved.context,
            dependency_scope,
            &locations.iter().map(String::as_str).collect::<Vec<_>>(),
            dependency_path.is_some() || risk.reachable == Some(true),
        );
        let image_layers = finding
            .artifact
            .locations
            .iter()
            .flatten()
            .filter_map(|location| location.layer_id.clone())
            .collect::<BTreeSet<_>>();
        let source_url = repository.as_ref().and_then(|(url, revision)| {
            if !image_layers.is_empty() {
                return None;
            }
            locations
                .iter()
                .find_map(|path| source_file(url.clone(), revision, path))
        });
        let package = package_key(finding);
        let ecosystem = ecosystem(&package.0)
            .map(|(manager, language)| format!("{manager} ({language})"))
            .unwrap_or_else(|| package.0.clone());
        let key = (severity, finding.vulnerability.id.clone(), package);
        let order = Reverse((
            risk.order(),
            finding.is_exact_direct_match(),
            fixed_version.is_some(),
            dependency_path.is_some(),
            !locations.is_empty(),
        ));
        groups.entry(key).or_default().push((
            order,
            Match {
                id: index + 1,
                advisory: finding.vulnerability.id.clone(),
                package: finding.artifact.name.clone(),
                severity,
                ecosystem,
                installed_version: finding.artifact.version.clone(),
                purl: finding.artifact.purl.clone(),
                fixed_version,
                provider_conflict,
                locations,
                source_url: source_url.map(Into::into),
                advisory_url: advisory_url(finding).map(Into::into),
                dependency_scope,
                applicability,
                dependency_path,
                priority: risk.priority,
                reachable: risk.reachable,
                match_types: finding.match_types.clone(),
                advisory_namespace: finding.vulnerability.namespace.clone(),
                reported_fix: finding.vulnerability.fix.clone(),
                image_layers,
            },
        ));
    }
    let mut groups = groups
        .into_iter()
        .map(|(key, mut matches)| {
            matches.sort_by_key(|(order, row)| (*order, row.id));
            (
                matches[0].0,
                key,
                matches.into_iter().map(|(_, row)| row).collect(),
            )
        })
        .collect::<Vec<_>>();
    groups.sort_by(|a, b| (a.1.0, &a.0, &a.1).cmp(&(b.1.0, &b.0, &b.1)));
    let source = if let Some(image) = saved.source.strip_prefix("container:") {
        Some(image.to_owned())
    } else if let Some((kind, path)) = crate::discovery::registered_source(&saved.source)
        && !matches!(kind, crate::discovery::SourceKind::Directory)
    {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
    } else if inventory
        .subject
        .as_ref()
        .is_some_and(|subject| subject.component_type == "container")
    {
        inventory
            .subject
            .as_ref()
            .map(|subject| subject.name.clone())
    } else {
        None
    };
    Ok(Some(Triage {
        project: project_name(&saved.project),
        languages,
        frameworks,
        target,
        evaluation,
        scan: saved.scan_id,
        observation: saved.observation_id,
        evaluated_at: saved.evaluated_at,
        components: report.coverage.inventory_components,
        ignored_matches: report.coverage.provider_ignored_matches,
        context: matches!(saved.context.as_str(), "declared" | "deployed").then_some(saved.context),
        source,
        counts,
        groups: groups.into_iter().map(|(_, _, rows)| rows).collect(),
    }))
}

pub(crate) fn project_name(name: &str) -> String {
    let windows_path = name.starts_with("\\")
        || matches!(name.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic());
    if windows_path {
        return name
            .rsplit(['/', '\\'])
            .find(|part| !part.is_empty())
            .unwrap_or("Project")
            .to_owned();
    }
    let path = std::path::Path::new(name);
    if path.is_absolute() {
        return path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("Project")
            .to_owned();
    }
    name.to_owned()
}

pub(crate) fn ecosystem(kind: &str) -> Option<(&'static str, &'static str)> {
    Some(match kind {
        "npm" => ("npm", "JavaScript/TypeScript"),
        "pypi" => ("PyPI", "Python"),
        "composer" | "php-composer" => ("Composer", "PHP"),
        "golang" | "go-module" => ("Go modules", "Go"),
        "cargo" | "rust-crate" => ("Cargo", "Rust"),
        "maven" | "java-archive" => ("Maven", "JVM"),
        "nuget" | "dotnet" => ("NuGet", ".NET"),
        "gem" => ("RubyGems", "Ruby"),
        "cocoapods" => ("CocoaPods", "Swift/Objective-C"),
        "pub" => ("Pub", "Dart"),
        _ => return None,
    })
}

pub(crate) fn framework(purl: &PackageUrl<'_>) -> Option<&'static str> {
    Some(match (purl.ty(), purl.namespace(), purl.name()) {
        ("composer", Some("magento"), "framework") => "Magento",
        ("composer", Some("laravel"), "framework") => "Laravel",
        ("composer", Some("symfony"), "framework-bundle") => "Symfony",
        ("npm", None, "next") => "Next.js",
        ("npm", None, "react") => "React",
        ("npm", None, "vue") => "Vue",
        ("npm", None, "express") => "Express",
        ("npm", Some("@angular"), "core") => "Angular",
        ("npm", Some("@nestjs"), "core") => "NestJS",
        ("pypi", None, "fastapi") => "FastAPI",
        ("pypi", None, "django") => "Django",
        ("pypi", None, "flask") => "Flask",
        ("maven", Some("org.springframework.boot"), "spring-boot") => "Spring Boot",
        ("gem", None, "rails") => "Ruby on Rails",
        _ => return None,
    })
}

async fn assessments(
    store: AdvisoryStore<'_>,
    observation: i64,
    evaluation: i64,
) -> Result<BTreeMap<(String, String), Risk>> {
    let Some((scan, assessment)) = store.prior_osv_assessment(observation, evaluation).await?
    else {
        return Ok(BTreeMap::new());
    };
    let scan: Value = serde_json::from_slice(&scan)?;
    let assessment: Value = serde_json::from_slice(&assessment)?;
    let assessed_at = assessment["observed_at_unix_seconds"].as_i64();
    let mut packages = BTreeMap::<_, Vec<_>>::new();
    for row in scan["provider_report"]["findings"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let (Some(id), Some(purl)) = (row["id"].as_str(), row["purl"].as_str()) {
            packages
                .entry(id)
                .or_default()
                .push((purl, row["modified"].as_str()));
        }
    }
    let mut evidence = BTreeMap::<_, Risk>::new();
    for entry in assessment["advisories"].as_array().into_iter().flatten() {
        let advisory = &entry["advisory"];
        let Some(id) = advisory["id"].as_str() else {
            continue;
        };
        if !advisory["withdrawn"].is_null()
            && assessed_at.is_none_or(|at| {
                crate::evaluation::withdrawn_at(advisory["withdrawn"].as_str(), at).unwrap_or(true)
            })
        {
            continue;
        }
        for (purl, modified) in packages.get(id).into_iter().flatten() {
            if *modified != advisory["modified"].as_str() {
                continue;
            }
            let package = &entry["package_policies"][*purl];
            let priority = crate::priority::saved_assessment(entry, purl)
                .and_then(|assessment| assessment.get("priority"))
                .and_then(|priority| Priority::deserialize(priority).ok());
            let reachable = package
                .pointer("/business_policy/decision/evidence/reachable")
                .and_then(Value::as_bool);
            let risk = Risk {
                priority,
                reachable,
            };
            for alias in std::iter::once(id).chain(
                advisory["aliases"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str),
            ) {
                let selected = evidence
                    .entry((alias.to_owned(), (*purl).to_owned()))
                    .or_default();
                if risk.order() > selected.order() || selected.priority.is_none() {
                    *selected = risk.clone();
                }
            }
        }
    }
    Ok(evidence)
}

fn package_key(finding: &Finding) -> (String, String, String) {
    finding
        .artifact
        .purl
        .as_deref()
        .and_then(|purl| purl.parse::<PackageUrl>().ok())
        .map(|purl| {
            (
                purl.ty().to_owned(),
                purl.namespace().unwrap_or_default().to_owned(),
                purl.name().to_owned(),
            )
        })
        .unwrap_or_else(|| {
            (
                finding.artifact.package_type.clone(),
                String::new(),
                finding.artifact.name.clone(),
            )
        })
}

fn recorded_locations(finding: &Finding, components: &[&Component], source: &str) -> Vec<String> {
    finding
        .artifact
        .locations
        .iter()
        .flatten()
        .map(|location| location.path.as_str())
        .chain(
            components
                .iter()
                .flat_map(|component| component.dependency_locations()),
        )
        .filter(|path| !path.trim().is_empty() && !path.chars().any(char::is_control))
        .map(|path| source_relative_location(path, source).to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(crate) fn source_relative_location<'a>(path: &'a str, source: &str) -> &'a str {
    source
        .strip_prefix("ase-directory:")
        .and_then(|root| path.strip_prefix(root)?.strip_prefix(['/', '\\']))
        .unwrap_or(path)
}

fn advisory_url(finding: &Finding) -> Option<Url> {
    let id = &finding.vulnerability.id;
    let recorded = finding
        .vulnerability
        .data_source
        .as_deref()
        .and_then(https_link)
        .filter(|url| url.path() != "/");
    let canonical = if is_cve(id) {
        https_link(&format!("https://www.cve.org/CVERecord?id={id}"))
    } else if is_ghsa(id) {
        https_link(&format!("https://github.com/advisories/{id}"))
    } else {
        None
    };
    canonical.or(recorded).or_else(|| {
        if !id.is_empty()
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            && !matches!(id.as_str(), "." | "..")
        {
            https_link(&format!("https://osv.dev/vulnerability/{id}"))
        } else {
            None
        }
    })
}

fn https_link(value: &str) -> Option<Url> {
    if value.len() > 450 {
        return None;
    }
    let url = Url::parse(value).ok()?;
    (url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && !value.chars().any(char::is_control))
    .then_some(url)
}

fn repository<'a>(subject: &'a Component, source: &str) -> Option<(Url, &'a str)> {
    let revision = subject
        .version
        .as_deref()
        .filter(|rev| crate::input::is_git_revision(rev))?;
    let url = https_link(subject.name.strip_prefix("git+").unwrap_or(&subject.name))?;
    if !matches!(url.host_str(), Some("github.com" | "gitlab.com"))
        || url.port_or_known_default() != Some(443)
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let canonical = crate::discovery_sources::registered_remote(&format!("git+{url}"))
        .ok()
        .flatten()?;
    (canonical == source).then_some((url, revision))
}

fn source_file(mut repository: Url, revision: &str, location: &str) -> Option<Url> {
    let path = location.strip_prefix('/').unwrap_or(location);
    if path.len() > 170
        || path.contains(['\\', ':'])
        || path
            .split('/')
            .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return None;
    }
    let gitlab = repository.host_str() == Some("gitlab.com");
    let base = repository.path().trim_end_matches('/');
    let base = base.strip_suffix(".git").unwrap_or(base).to_owned();
    repository.set_path(&base);
    let mut segments = repository.path_segments_mut().ok()?;
    if gitlab {
        segments.push("-");
    }
    segments.push("blob").push(revision).extend(path.split('/'));
    drop(segments);
    (repository.as_str().len() <= 450).then_some(repository)
}
