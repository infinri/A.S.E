"use strict";
function reachabilityRoute(purl) {
  if (purl?.startsWith("pkg:maven/")) return "java-reachability";
  if (/^pkg:(golang|cargo|npm|pypi|composer|nuget|gem)\//.test(purl)) return "function-reachability";
  return null;
}

const el = id => document.getElementById(id);
let generation = 0;
async function api(path, {allowMissing = false} = {}) {
  const response = await fetch("/view-api/" + path, {credentials:"omit"});
  if (allowMissing && response.status === 404) return null;
  if (!response.ok) throw new Error("Request failed (HTTP " + response.status + ").");
  return response.json();
}
async function withPending(control, isCurrent, perform) {
  control.disabled = true;
  try { await perform(); }
  catch (error) { if (isCurrent()) el("status").textContent = error.message; }
  finally { control.disabled = false; }
}
function button(container, label, perform) {
  const control = document.createElement("button");
  control.textContent = label;
  control.addEventListener("click", async () => {
    const current = generation;
    await withPending(control, () => current === generation, () => perform(control));
  });
  container.append(control);
  return control;
}
function evidence(container, label, value) {
  const details = document.createElement("details"), summary = document.createElement("summary");
  summary.textContent = label;
  details.append(summary);
  details.addEventListener("toggle", () => {
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(value, null, 2);
    details.append(pre);
  }, {once:true});
  container.append(details);
}
function table(container, heading, columns, rows) {
  const title = document.createElement("h3"); title.textContent = heading; container.append(title);
  if (!rows.length) {
    const empty = document.createElement("p"); empty.textContent = "No records in this view."; container.append(empty); return;
  }
  const table = document.createElement("table"), header = table.createTHead().insertRow();
  for (const label of columns) { const cell = document.createElement("th"); cell.scope = "col"; cell.textContent = label; header.append(cell); }
  const body = table.createTBody();
  for (const values of rows) { const row = body.insertRow(); for (const value of values) row.insertCell().append(value ?? "Unknown"); }
  const wrap = document.createElement("div"); wrap.className = "scroll"; wrap.append(table); container.append(wrap);
}
function dependencyGraph(container, target, snapshot, current) {
  const panel = document.createElement("section");
  container.append(panel);
  let request = 0;
  async function draw(parameters) {
    const sequence = ++request;
    const data = await api("targets/" + target + "/graph?" + new URLSearchParams(parameters));
    if (current !== generation || sequence !== request) return;
    panel.replaceChildren();
    if (data.snapshot.id !== snapshot.id || data.snapshot.provenance.id !== snapshot.provenance.id) {
      panel.textContent = "The selected inventory changed. Reload this target to inspect its graph.";
      return;
    }
    const graph = data.graph, summary = graph.summary;
    const heading = document.createElement("h3"); heading.textContent = "Dependency graph"; panel.append(heading);
    const text = document.createElement("p");
    text.textContent = summary.references + " references, " + summary.dependency_edges + " declared dependencies, " +
      summary.cyclic_groups + " cycle groups. Runtime reachability is unknown.";
    panel.append(text);
    if (!summary.relationship_data_present || summary.unresolved_references || summary.components_without_reference ||
        summary.missing_outgoing_declarations || summary.unmapped_dependency_relationships) {
      const gaps = document.createElement("p");
      gaps.textContent = (summary.relationship_data_present ? "" : "No normalized dependency records. ") +
        summary.components_without_reference + " components lack references, " + summary.unresolved_references +
        " references lack local definitions, " + summary.missing_outgoing_declarations +
        " references lack outgoing declarations, " + summary.unmapped_dependency_relationships + " relationships could not be mapped.";
      panel.append(gaps);
    }
    const direct = graph.nodes.map(() => []);
    for (const [from,to] of graph.edges) direct[from].push(graph.nodes[to].reference);
    const rows = graph.nodes.map((node,index) => {
      const actions = document.createElement("span");
      for (const direction of ["dependencies","dependents"]) {
        button(actions, direction === "dependencies" ? "Dependencies" : "Dependents",
          () => draw({root:node.reference,direction}));
      }
      const route = node.path?.map(index => graph.nodes[index].reference).join(" → ");
      return [node.reference,node.name ?? node.kind,direct[index].join(", "),route ?? "",node.cycle_group ?? "",actions];
    });
    table(panel, parameters.root ? "Paths from " + parameters.root + " (" + parameters.direction + ")" : "References",
      ["Reference","Component","Dependencies in view","Path","Cycle group","Explore"], rows);
    if (graph.depth_limited || graph.node_limited || graph.edges_truncated) {
      const limit = document.createElement("p");
      limit.textContent = "The display reached a graph limit. Select another reference to continue exploring.";
      panel.append(limit);
    }
    if (parameters.root || parameters.after) button(panel, "Graph overview", () => draw({}));
    if (graph.next_after) button(panel, "Next references", () => draw({after:graph.next_after}));
  }
  button(panel, "Explore dependency graph", () => draw({}));
}
function renderInventory(container, target, inventory, current) {
  if (inventory) {
    const components = inventory.inventory.components;
    const inventoryView = document.createElement("section"); container.append(inventoryView);
    function inventoryPage(offset) {
      inventoryView.replaceChildren();
      const rows = components.slice(offset, offset + 50);
      table(inventoryView, "Inventory (" + components.length + " components)", ["Component","Version","Coverage"],
        rows.map(c => [c.name,c.version,c.coverage_warning || (c.purl ? "Package identified" : "Identifier missing")]));
      if (!offset && inventory.inventory.subject) rows.unshift(inventory.inventory.subject);
      const identification = rows.filter(c => c.identification_evidence || c.syft_evidence || c.hashes ||
        (c === inventory.inventory.subject && c.component_type === "file"))
        .map(c => ({component: c.name, reference: c.bom_ref, identity_evidence: c.identification_evidence,
          provider_evidence: c.syft_evidence, hashes: c.hashes, version: c.version}));
      if (identification.length) evidence(inventoryView, "Component identification evidence", identification);
      if (!offset && inventory.inventory.binary_identification) {
        evidence(inventoryView, "Binary signature evidence", inventory.inventory.binary_identification);
      }
      if (offset > 0) button(inventoryView, "Previous components", () => inventoryPage(offset - 50));
      if (offset + 50 < components.length) button(inventoryView, "Next components", () => inventoryPage(offset + 50));
    }
    inventoryPage(0);
    dependencyGraph(container, target, inventory.snapshot, current);
  } else { const note = document.createElement("p"); note.textContent = "This target has no saved inventory."; container.append(note); }
}
function reachabilityReport(target, advisory, purl) {
  const query = new URLSearchParams({advisory, purl});
  return api("targets/" + target + "/" + reachabilityRoute(purl) + "?" + query);
}
function renderReachability(container, target, inventory, current) {
  const packages = new Set();
  let javaOnly = true;
  if (inventory?.snapshot?.provenance?.context === "deployed") {
    for (const {purl} of inventory.inventory.components) {
      const route = reachabilityRoute(purl);
      if (!route) continue;
      packages.add(purl);
      if (route !== "java-reachability") javaOnly = false;
    }
  }
  if (packages.size) {
    const java = document.createElement("details"), heading = document.createElement("summary");
    heading.textContent = javaOnly ? "Java reachability" : "Function reachability";
    const form = document.createElement("form"), advisory = document.createElement("input");
    advisory.required = true;
    advisory.maxLength = 128;
    const advisoryLabel = document.createElement("label");
    advisoryLabel.textContent = "Mapped advisory";
    advisoryLabel.append(advisory);
    const selectedPackage = document.createElement("select"), packageLabel = document.createElement("label");
    packageLabel.textContent = javaOnly ? "Maven package" : "Deployed package";
    java.addEventListener("toggle", () => {
      const options = document.createDocumentFragment();
      for (const purl of packages) options.append(new Option(purl));
      selectedPackage.append(options);
    }, {once:true});
    packageLabel.append(selectedPackage);
    const submit = document.createElement("button"), result = document.createElement("div");
    submit.textContent = "Show reachability";
    form.append(advisoryLabel, packageLabel, submit);
    form.addEventListener("submit", async event => {
      event.preventDefault();
      const isCurrent = () => current === generation;
      await withPending(submit, isCurrent, async () => {
        const report = await reachabilityReport(target, advisory.value, selectedPackage.value);
        if (!isCurrent()) return;
        result.replaceChildren();
        const status = report.report?.function_reachability?.status || report.function_reachability?.status;
        evidence(result, "Method reachability · " + status, report);
      });
    });
    java.append(heading, form, result);
    container.append(java);
  }
}
async function detail() {
  const current = ++generation, target = el("target").value, container = el("detail");
  container.replaceChildren();
  if (!target) return;
  el("status").textContent = "Loading target…";
  try {
    const [life, inventory] = await Promise.all([
      api("targets/" + target + "/lifecycle"),
      api("targets/" + target + "/inventory", {allowMissing:true})
    ]);
    if (current !== generation) return;
    renderInventory(container, target, inventory, current);
    renderReachability(container, target, inventory, current);
    const findings = document.createElement("section"); container.append(findings);
    const history = document.createElement("section"); container.append(history);
    function findingsPage(page) {
      const rows = page.occurrences.map(row => {
        const action = document.createElement("span");
        if (row.purl) button(action, "Plan update", async () => {
          const query = new URLSearchParams({advisory: row.advisory_id, purl: row.purl});
          const plan = await api("targets/" + target + "/remediation-plan?" + query);
          if (current === generation) evidence(history, "Dependency update plan", plan);
        });
        const route = reachabilityRoute(row.purl);
        if (route) button(action, route === "java-reachability" ? "Java reachability" : "Function reachability", async () => {
          const report = await reachabilityReport(target, row.advisory_id, row.purl);
          if (current === generation) evidence(history, "Function reachability for " + row.advisory_id, report);
        });
        return [row.advisory_id, row.purl, row.provider, row.state, action];
      });
      table(findings, "Findings", ["Advisory","Package","Provider","State","Remediation"], rows);
      if (page.next_after) button(findings, "More findings", async control => {
        const next = await api("targets/" + target + "/lifecycle?report=false&after=" + page.next_after);
        if (current === generation) { control.remove(); findingsPage(next); }
      });
    }
    findingsPage(life);
    button(container, "Compare provider evidence", async control => {
      const report = await api("targets/" + target + "/correlation");
      if (current !== generation) return;
      evidence(container, "Provider correlation: " + report.status, report);
      control.remove();
    });
    const assessed = life.evaluation?.report?.advisories;
    if (Array.isArray(assessed)) table(container, "Evaluated risk", ["Advisory","Scope","Priority","Reason"],
      assessed.flatMap(row => [
        [row.display_id, "Target", row.assessment?.priority, row.assessment?.reason],
        ...Object.entries(row.package_policies || {}).map(([purl, policy]) =>
          [row.display_id, purl, policy.assessment.priority, policy.assessment.reason])
      ]));
    evidence(container, "Latest evaluation and risk evidence", life.evaluation);
    async function policyHistory(after, control) {
      const report = await api("targets/" + target + "/risk-history?after=" + after);
      if (current !== generation) return;
      evidence(history, "Business policy decisions", report.evaluations);
      control.remove();
      if (report.next_after) button(history, "More policy decisions", next => policyHistory(report.next_after, next));
    }
    button(container, "View business policy history", control => policyHistory(0, control));
    el("status").textContent = "Target loaded.";
  } catch (error) { if (current === generation) el("status").textContent = error.message; }
}
async function openEvaluation() {
  const current = ++generation, container = el("evaluationEvidence");
  const query = new URLSearchParams({evaluation: deepLink.get("evaluation")});
  for (const field of ["finding", "group", "critical"]) {
    if (deepLink.has(field)) query.set(field, deepLink.get(field));
  }
  const route = "targets/" + deepLink.get("target") + "/evaluation-evidence?";
  el("status").textContent = "Loading saved evaluation…";
  container.replaceChildren();
  try {
    async function page(after, control) {
      query.set("after", after);
      const result = await api(route + query);
      if (current !== generation) return;
      if (control) control.remove();
      else {
        container.hidden = false;
        const heading = document.createElement("h2"), counts = document.createElement("p");
        heading.textContent = result.project + " · Evaluation #" + result.evaluation;
        const summary = ["critical", "high", "medium", "low", "negligible", "unknown"]
          .map(level => (result.counts[level] || 0) + " " + level);
        counts.textContent = "Scan #" + result.scan + " · Raw matches · " + summary.join(" · ");
        const dashboard = document.createElement("a");
        dashboard.href = "/?target=" + deepLink.get("target");
        dashboard.textContent = "Monitoring dashboard";
        container.append(heading, counts, dashboard);
        if (["finding", "group", "critical"].some(field => deepLink.has(field))) {
          const full = document.createElement("a");
          const params = new URLSearchParams(deepLink);
          for (const field of ["finding", "group", "critical"]) params.delete(field);
          full.href = "?" + params;
          full.textContent = "Full evaluation";
          container.append(" · ", full);
        }
      }
      for (const finding of result.findings) {
        const heading = document.createElement("h3"), metadata = document.createElement("p");
        heading.textContent = [finding.package, finding.version, finding.advisory].filter(Boolean).join(" · ");
        const reportedFix = finding.reported.vulnerability?.fix;
        metadata.textContent = [
          "Match #" + finding.index, finding.severity, finding.purl, finding.source,
          reportedFix?.versions?.length ? "Reported fixes " + reportedFix.versions.join(", ") :
            finding.fix ? "Published fix " + finding.fix : null
        ].filter(Boolean).join(" · ");
        container.append(heading, metadata);
        if (finding.advisory_url) {
          const advisory = document.createElement("a");
          advisory.href = finding.advisory_url;
          advisory.textContent = "Advisory " + finding.advisory;
          container.append(advisory);
        }
        evidence(container, "Recorded match and advisory evidence", {match: finding.reported, assessment: finding.assessment});
      }
      if (result.next_after) button(container, "More matches", next => page(result.next_after, next));
      if (!result.findings.length) {
        const empty = document.createElement("p");
        empty.textContent = "No matches for this selection.";
        container.append(empty);
      }
      el("status").textContent = "";
    }
    await page(0);
  } catch (error) {
    if (current === generation) el("status").textContent = error.message;
  }
}

async function refresh(selected) {
  const current = ++generation;
  const select = el("target");
  el("status").textContent = "Loading monitoring data…";
  el("detail").replaceChildren();
  try {
    const targets = await api("targets");
    if (current !== generation) return;
    el("workspace").hidden = false;
    select.replaceChildren(...targets.map(target => new Option(target.name, target.id)));
    if (selected != null) select.value = String(selected);
    if (selected != null && !select.value) {
      el("status").textContent = "Target not found.";
    } else if (select.value) {
      await detail();
    } else {
      el("status").textContent = "No targets registered.";
    }
  } catch (error) {
    if (current === generation) el("status").textContent = error.message;
  }
}

const deepLink = new URLSearchParams(location.search);
const hasEvaluation = ["evaluation", "finding", "group", "critical"].some(field => deepLink.has(field));
const target = deepLink.get("target");
if (hasEvaluation) {
  if (/^[1-9][0-9]*$/.test(target) && /^[1-9][0-9]*$/.test(deepLink.get("evaluation"))) {
    openEvaluation();
  } else {
    el("status").textContent = "Invalid evaluation link.";
  }
} else {
  refresh(target);
}
el("refresh").addEventListener("click", () => refresh(el("target").value || target));
el("target").addEventListener("change", () => {
  history.replaceState(null, "", "?" + new URLSearchParams({target:el("target").value}));
  detail();
});
