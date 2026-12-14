use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, ensure};
use petgraph::{Direction, algo::kosaraju_scc, graphmap::DiGraphMap};
use serde::{Deserialize, Serialize};

use crate::inventory::{Component, Inventory};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Traversal {
    #[default]
    Dependencies,
    Dependents,
}

#[derive(clap::Args, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Query {
    /// Follow reported dependencies from this exact BOM or SPDX reference.
    #[arg(long)]
    root: Option<String>,
    /// Traverse dependencies or reverse dependents.
    #[arg(long, value_enum, default_value = "dependencies")]
    direction: Traversal,
    #[arg(long, default_value_t = 4)]
    depth: usize,
    #[arg(long, default_value_t = 100)]
    limit: usize,
    /// Page the overview after this reference (exclusive).
    #[arg(long)]
    after: Option<String>,
}

impl Default for Query {
    fn default() -> Self {
        Self {
            root: None,
            direction: Traversal::Dependencies,
            depth: 4,
            limit: 100,
            after: None,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Report<'a> {
    evidence: &'static str,
    runtime_reachability: &'static str,
    summary: Summary,
    direction: Traversal,
    nodes: Vec<Node<'a>>,
    /// Edges always run from dependent to dependency, using indexes into nodes.
    edges: Vec<[usize; 2]>,
    edges_truncated: bool,
    depth_limited: bool,
    node_limited: bool,
    next_after: Option<&'a str>,
}

#[derive(Serialize)]
struct Summary {
    references: usize,
    dependency_edges: usize,
    relationship_data_present: bool,
    components_without_reference: usize,
    unresolved_references: usize,
    missing_outgoing_declarations: usize,
    unmapped_dependency_relationships: usize,
    provides_relationships_excluded: usize,
    cyclic_groups: usize,
}

#[derive(Serialize)]
struct Node<'a> {
    reference: &'a str,
    kind: &'static str,
    name: Option<&'a str>,
    version: Option<&'a str>,
    purl: Option<&'a str>,
    declares_outgoing: bool,
    cycle_group: Option<usize>,
    /// One shortest path from the query root, as indexes into nodes.
    path: Option<Vec<usize>>,
}

pub(crate) fn dependency_report(inventory: &Inventory) -> Option<Report<'_>> {
    let root = inventory.subject.as_ref()?.bom_ref.clone()?;
    analyze(
        inventory,
        &Query {
            root: Some(root),
            depth: 8,
            limit: 200,
            ..Query::default()
        },
    )
    .ok()
}

impl Report<'_> {
    pub(crate) fn dependency_path(&self, purl: &str) -> Option<Vec<String>> {
        let mut matching = self.nodes.iter().filter(|node| node.purl == Some(purl));
        let node = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        let path = node.path.as_ref()?;
        if path.len() < 2 {
            return None;
        }
        Some(
            path.iter()
                .map(|&index| {
                    let node = &self.nodes[index];
                    node.name.unwrap_or(node.reference).to_owned()
                })
                .collect(),
        )
    }
}

pub(crate) fn analyze<'a>(inventory: &'a Inventory, query: &Query) -> Result<Report<'a>> {
    ensure!(
        (1..=32).contains(&query.depth),
        "graph depth must be 1 to 32"
    );
    ensure!(
        (1..=256).contains(&query.limit),
        "graph limit must be 1 to 256"
    );
    ensure!(
        query.after.is_none() || query.root.is_none(),
        "graph paging is available in the overview"
    );
    let links = inventory.dependencies.as_deref().unwrap_or_default();
    ensure!(
        inventory.components.len() + inventory.service_refs.len() <= 100_000
            && links.len() <= 100_000
            && links.iter().map(|row| row.depends_on.len()).sum::<usize>() <= 250_000,
        "inventory exceeds graph analysis limits (100,000 references or declarations, 250,000 reported dependencies)"
    );
    let mut graph = DiGraphMap::<&str, ()>::new();
    let mut components = HashMap::<&str, &Component>::with_capacity(inventory.components.len());
    let mut components_without_reference = 0;
    for item in inventory.subject.iter().chain(&inventory.components) {
        if let Some(reference) = item.bom_ref.as_deref() {
            graph.add_node(reference);
            components.insert(reference, item);
        } else {
            components_without_reference += 1;
        }
    }
    for reference in &inventory.service_refs {
        graph.add_node(reference);
    }
    ensure!(
        graph.node_count() <= 100_000,
        "graph exceeds 100,000 references"
    );
    let mut declared = HashSet::with_capacity(links.len());
    let mut provides = 0;
    for row in links {
        let source = row.source_ref.as_str();
        graph.add_node(source);
        declared.insert(source);
        provides += row.provides.len();
        for to in &row.depends_on {
            graph.add_edge(source, to, ());
        }
        ensure!(
            graph.node_count() <= 100_000,
            "graph exceeds 100,000 references"
        );
    }
    let mut groups: Vec<_> = kosaraju_scc(&graph)
        .into_iter()
        .filter(|group| group.len() > 1 || graph.contains_edge(group[0], group[0]))
        .collect();
    groups.sort_unstable_by_key(|group| group.iter().copied().min());
    let group_count = groups.len();
    let mut cyclic = HashMap::new();
    for (i, group) in groups.into_iter().enumerate() {
        for member in group {
            cyclic.insert(member, i + 1);
        }
    }
    let known = |r: &str| components.contains_key(r) || inventory.service_refs.contains(r);
    let summary = Summary {
        references: graph.node_count(),
        dependency_edges: graph.edge_count(),
        relationship_data_present: inventory.dependencies.is_some(),
        components_without_reference,
        unresolved_references: graph.nodes().filter(|r| !known(r)).count(),
        missing_outgoing_declarations: graph.node_count() - declared.len(),
        unmapped_dependency_relationships: inventory.unmapped_dependencies,
        provides_relationships_excluded: provides,
        cyclic_groups: group_count,
    };
    let mut result = Report {
        evidence: "declared_dependency_relationships",
        runtime_reachability: "unknown",
        summary,
        direction: query.direction,
        nodes: Vec::new(),
        edges: Vec::new(),
        edges_truncated: false,
        depth_limited: false,
        node_limited: false,
        next_after: None,
    };
    let mut visible = Vec::<(&str, Option<Vec<usize>>)>::new();
    let mut positions = HashMap::new();
    if let Some(root) = query.root.as_deref() {
        let root = graph
            .nodes()
            .find(|r| *r == root)
            .context("graph root is absent from this inventory")?;
        let direction = match query.direction {
            Traversal::Dependencies => Direction::Outgoing,
            Traversal::Dependents => Direction::Incoming,
        };
        visible.push((root, Some(vec![0])));
        positions.insert(root, 0);
        let mut cursor = 0;
        let mut neighbors = Vec::new();
        while cursor < visible.len() {
            neighbors.clear();
            neighbors.extend(graph.neighbors_directed(visible[cursor].0, direction));
            neighbors.sort_unstable();
            for &neighbor in &neighbors {
                if positions.contains_key(neighbor) {
                    continue;
                }
                let path = visible[cursor]
                    .1
                    .as_deref()
                    .expect("root traversal has paths");
                if path.len() > query.depth {
                    result.depth_limited = true;
                } else if visible.len() == query.limit {
                    result.node_limited = true;
                } else {
                    let index = visible.len();
                    let mut next = Vec::with_capacity(path.len() + 1);
                    next.extend_from_slice(path);
                    next.push(index);
                    positions.insert(neighbor, index);
                    visible.push((neighbor, Some(next)));
                }
            }
            cursor += 1;
        }
    } else {
        let mut refs: Vec<_> = graph
            .nodes()
            .filter(|r| query.after.as_deref().is_none_or(|after| *r > after))
            .collect();
        let has_more = refs.len() > query.limit;
        if has_more {
            refs.select_nth_unstable(query.limit);
            refs.truncate(query.limit);
        }
        refs.sort_unstable();
        if has_more {
            result.next_after = Some(refs[query.limit - 1]);
        }
        for r in refs {
            positions.insert(r, visible.len());
            visible.push((r, None));
        }
    }
    for (reference, path) in visible {
        let item = components.get(reference);
        let kind = if item.is_some() {
            "component"
        } else if inventory.service_refs.contains(reference) {
            "service"
        } else {
            "unresolved"
        };
        result.nodes.push(Node {
            reference,
            kind,
            name: item.map(|c| c.name.as_str()),
            version: item.and_then(|c| c.version.as_deref()),
            purl: item.and_then(|c| c.purl.as_deref()),
            declares_outgoing: declared.contains(reference),
            cycle_group: cyclic.get(reference).copied(),
            path,
        });
    }
    let mut targets = Vec::new();
    for (from, node) in result.nodes.iter().enumerate() {
        targets.clear();
        targets.extend(
            graph
                .neighbors(node.reference)
                .filter_map(|r| positions.get(r).copied()),
        );
        targets.sort_unstable();
        for &to in &targets {
            if result.edges.len() == 512 {
                result.edges_truncated = true;
                return Ok(result);
            }
            result.edges.push([from, to]);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::parse_inventory;
    use serde_json::json;

    #[test]
    fn distinguishes_provides_services_cycles_and_unknowns() -> Result<()> {
        let inventory = parse_inventory(&serde_json::to_vec(&json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{"type":"library","name":"core","bom-ref":"core"}],
            "services": [{"bom-ref":"service","name":"service"}],
            "dependencies": [{"ref":"core","dependsOn":["service","missing","core"],"provides":["p"]}]
        }))?)?;
        let graph = analyze(&inventory, &Query::default())?;
        assert_eq!(graph.summary.references, 3);
        assert_eq!(graph.summary.unresolved_references, 1);
        assert_eq!(graph.summary.cyclic_groups, 1);
        assert_eq!(graph.summary.provides_relationships_excluded, 1);
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| n.reference == "service" && n.kind == "service")
        );
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| n.reference == "core" && n.cycle_group == Some(1))
        );
        assert_eq!(graph.runtime_reachability, "unknown");
        Ok(())
    }

    #[test]
    fn counts_the_subject_when_checking_the_reference_limit() -> Result<()> {
        let mut inventory = parse_inventory(&serde_json::to_vec(&json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component":{"type":"application", "name":"app", "bom-ref":"root"}}
        }))?)?;
        inventory.service_refs = (0..100_000).map(|id| id.to_string()).collect();
        assert!(analyze(&inventory, &Query::default()).is_err());
        Ok(())
    }

    #[test]
    fn distinguishes_missing_data_from_explicit_empty_dependency_lists() -> Result<()> {
        let mut raw = json!({"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
            "components":[{"type":"library","name":"a","bom-ref":"a"}]});
        let inventory = parse_inventory(&serde_json::to_vec(&raw)?)?;
        let overview = analyze(&inventory, &Query::default())?;
        assert!(!overview.summary.relationship_data_present);
        assert_eq!(overview.summary.missing_outgoing_declarations, 1);
        raw["dependencies"] = json!([{"ref":"a","dependsOn":[]}]);
        let inventory = parse_inventory(&serde_json::to_vec(&raw)?)?;
        let overview = analyze(&inventory, &Query::default())?;
        assert!(overview.summary.relationship_data_present);
        assert_eq!(overview.summary.missing_outgoing_declarations, 0);
        Ok(())
    }

    #[test]
    fn spdx_reverse_relationships_and_unknown_assertions_keep_their_meaning() -> Result<()> {
        let package = |id: &str| json!({"name":id,"SPDXID":format!("SPDXRef-{id}"), "downloadLocation":"NOASSERTION"});
        let raw = json!({"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT",
            "name":"fixture","documentNamespace":"https://example.invalid/graph",
            "creationInfo":{"created":"2026-01-01T00:00:00Z","creators":["Tool: fixture"]},
            "packages":[package("app"),package("lib")],
            "relationships":[{"spdxElementId":"SPDXRef-lib","relationshipType":"RUNTIME_DEPENDENCY_OF","relatedSpdxElement":"SPDXRef-app"},
                {"spdxElementId":"SPDXRef-lib","relationshipType":"DEPENDS_ON","relatedSpdxElement":"NOASSERTION"}]});
        let inventory = parse_inventory(&serde_json::to_vec(&raw)?)?;
        let graph = analyze(
            &inventory,
            &Query {
                root: Some("SPDXRef-lib".into()),
                direction: Traversal::Dependents,
                ..Default::default()
            },
        )?;
        assert_eq!(graph.summary.unmapped_dependency_relationships, 1);
        assert_eq!(graph.nodes[1].reference, "SPDXRef-app");
        assert_eq!(graph.nodes[1].path, Some(vec![0, 1]));
        assert_eq!(graph.edges, vec![[1, 0]]);
        Ok(())
    }
}
