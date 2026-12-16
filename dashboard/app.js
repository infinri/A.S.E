"use strict";
function reachabilityRoute(purl) {
  if (purl?.startsWith("pkg:maven/")) return "java-reachability";
  if (/^pkg:(golang|cargo|npm|pypi|composer|nuget|gem)\//.test(purl)) return "function-reachability";
  return null;
}

let role = "";
const el = id => document.getElementById(id);
let token = "", generation = 0, profileSettings = null;
let behaviorListRequest = 0, behaviorDetailRequest = 0;
async function api(path, options = {}) {
  const response = await fetch("/api/" + path, {...options, headers: {...options.headers, ...(token ? {Authorization: "Bearer " + token} : {})}});
  if (options.allowMissing && response.status === 404) return null;
  if (response.status === 401) throw new Error(gatewaySession
    ? "Your sign-in session is unavailable. Reload this page to sign in again."
    : "Access denied. Reconnect with your API token.");
  if (!response.ok) throw new Error("Request failed (HTTP " + response.status + ").");
  return response.json();
}
function postJson(path, input) {
  return api(path, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(input)});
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
function onTargetSubmit(form, perform, targetGeneration) {
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const current = targetGeneration ?? generation;
    await withPending(form.querySelector("button"), () => current === generation, () => perform(form, current));
  });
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
function exceptionForm(container, row, target) {
  if (!row.active_exception_id && row.state !== "observed") return;
  const form = document.createElement("form");
  function field(labelText, name, type) {
    const label = document.createElement("label"), input = document.createElement("input");
    label.textContent = labelText; input.name = name; input.type = type; input.required = true;
    label.append(input); form.append(label);
    return input;
  }
  field("Operator", "actor", "text");
  field("Reason", "reason", "text");
  const active = row.active_exception_id;
  if (!active) {
    const hours = field("Exception duration in hours", "hours", "number");
    hours.min = "1"; hours.max = "8760";
  }
  const submit = document.createElement("button");
  submit.textContent = active ? "Revoke exception" : "Grant notification exception";
  form.append(submit); container.append(form);
  onTargetSubmit(form, async (form, current) => {
    const data = new FormData(form);
    const input = {actor:data.get("actor"), reason:data.get("reason")};
    if (!active) input.for_seconds = Number(data.get("hours")) * 3600;
    const path = "targets/" + target + (active ? "/exception-records/" + active + "/revoke" : "/exceptions/" + row.id);
    await postJson(path, input);
    if (current === generation) await detail();
  });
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
    el("inventoryPolicyControls").hidden = role !== "operator";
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
    onTargetSubmit(form, async () => {
      const report = await reachabilityReport(target, advisory.value, selectedPackage.value);
      if (current === generation) {
        result.replaceChildren();
        const status = report.report?.function_reachability?.status || report.function_reachability?.status;
        evidence(result, "Method reachability · " + status, report);
      }
    }, current);
    java.append(heading, form, result);
    container.append(java);
  }
}
async function detail() {
  el("inventoryPolicyResult").textContent = "";
  const current = ++generation, target = el("target").value, container = el("detail");
  container.replaceChildren();
  el("inventoryPolicyControls").hidden = true;
  el("importForm").hidden = el("importNote").hidden = !target || role !== "operator";
  el("sbom").value = "";
  if (!target) return;
  el("status").textContent = "Loading target…";
  try {
    const [life, schedule, inventory] = await Promise.all([api("targets/" + target + "/lifecycle"), role === "project_auditor" ? null : api("targets/" + target + "/schedule"), api("targets/" + target + "/inventory", {allowMissing:true})]);
    if (current !== generation) return;
    renderInventory(container, target, inventory, current);
    renderReachability(container, target, inventory, current);
    const findings = document.createElement("section"); container.append(findings);
    const history = document.createElement("section"); container.append(history);
    let historyRequest = 0;
    async function showHistory(row, after = 0) {
      const request = ++historyRequest;
      const data = await api("targets/" + target + "/remediations/" + row.id + "?after=" + after);
      if (current !== generation || request !== historyRequest) return;
      if (!after) history.replaceChildren();
      evidence(history, "Remediation history for " + row.advisory_id, data.remediations);
      if (data.next_after) button(history, "More remediation history", async control => {
        await showHistory(row, data.next_after); control.remove();
      });
    }
    function findingsPage(page) {
      const rows = page.occurrences.map(row => {
        const action = document.createElement("span");
        if (role !== "project_auditor") button(action, row.remediation_status || "View history", () => showHistory(row));
        if (role !== "project_auditor") button(action, "Exposure across targets", async () => {
          async function page(after) {
            const query = new URLSearchParams({advisory: row.advisory_id, after});
            const report = await api("exposure?" + query);
            if (current !== generation) return;
            evidence(history, "Exposure for " + row.advisory_id, report);
            if (report.next_after) button(history, "More exposure", async control => {
              await page(report.next_after); control.remove();
            });
          }
          await page(0);
        });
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
        const exceptions = document.createElement("span");
        async function showExceptions(after = 0) {
          const data = await api("targets/" + target + "/exceptions/" + row.id + "?after=" + after);
          if (current !== generation) return;
          evidence(exceptions, "Exception records for " + row.advisory_id, data.exceptions);
          if (data.next_after) button(exceptions, "More exceptions", async control => {
            await showExceptions(data.next_after); control.remove();
          });
        }
        if (role !== "project_auditor") button(exceptions, row.active_exception_id ? "Active exception" : "Exception history", async control => {
          await showExceptions(); control.remove();
          if (current === generation && role === "operator") exceptionForm(exceptions, row, target);
        });
        return [row.advisory_id,row.purl,row.provider,row.state,action,exceptions];
      });
      table(findings, "Findings", ["Advisory","Package","Provider","State","Remediation","Exceptions"], rows);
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
    if (role !== "project_auditor") evidence(container, "Schedule", schedule);
    if (role === "operator") {
      const controls = el("targetControls").content.cloneNode(true);
      const assignment = controls.querySelector(".assignment"), settings = controls.querySelector(".schedule");
      assignment.elements.owner.value = el("target").selectedOptions[0].dataset.owner;
      settings.elements.every_seconds.value = schedule?.interval_seconds ?? 3600;
      for (const key of ["refresh_inventory", "scan_grype"]) settings.elements[key].checked = Boolean(schedule?.[key]);
      for (const form of [assignment, settings]) {
        onTargetSubmit(form, async () => {
          const ownerChange = form === assignment;
          const input = ownerChange ? {owner:form.elements.owner.value} : {every_seconds:Number(form.elements.every_seconds.value)};
          if (!ownerChange) {
            for (const box of form.querySelectorAll("input[type=checkbox]")) input[box.name] = box.checked;
          }
          await postJson("targets/" + target + (ownerChange ? "/owner" : "/schedule"), input);
          if (current === generation) await refresh(target);
        }, current);
      }
      container.append(controls);
    }
    if (schedule?.enabled && role === "operator") {
      button(container, "Pause schedule", async () => {
        await api("targets/" + target + "/schedule/pause", {method:"POST"});
        if (current === generation) await detail();
      });
    }
    if (life.evaluation && role !== "project_auditor") {
      const deliveryPath = "evaluations/" + life.evaluation.id + "/deliveries";
      const deliveryPanel = document.createElement("section");
      container.append(deliveryPanel);
      async function loadDeliveries() {
        const deliveries = await api(deliveryPath);
        if (current !== generation) return;
        deliveryPanel.replaceChildren();
        table(deliveryPanel, "Notification delivery", ["Destination","State","Attempts","Last outcome"],
          deliveries.map(row => [row.destination,row.state,row.attempts,row.last_outcome]));
      }
      await loadDeliveries();
      if (current !== generation) return;
      const destinations = profileSettings?.destinations;
      if (role === "operator" && destinations?.length) {
        const label = document.createElement("label"), select = document.createElement("select");
        label.textContent = "Notification destination";
        for (const destination of destinations) select.add(new Option(destination));
        label.append(select); container.append(label);
        button(container, "Queue notification", async () => {
          await postJson(deliveryPath, {destinations:[select.value]});
          if (current === generation) await loadDeliveries();
        });
      }
    }
    el("status").textContent = "Target loaded.";
  } catch (error) { if (current === generation) el("status").textContent = error.message; }
}
function showRoute() {
  const form = el("routeForm"), owner = form.elements.owner.value;
  const route = profileSettings && Object.hasOwn(profileSettings.routes, owner) ? profileSettings.routes[owner] : null;
  for (const name of ["p0","p1","grype_summary"]) {
    for (const option of form.elements[name].options) option.selected = Boolean(route?.[name]?.includes(option.value));
  }
}
function showProfile(settings) {
  profileSettings = settings;
  el("profileControls").hidden = !settings;
  if (!settings) return;
  const providers = Object.entries(settings.providers).filter(([, configured]) => configured).map(([name]) => name);
  el("providerStatus").textContent = "Configured providers: " + (providers.join(", ") || "none");
  el("workerForm").elements.trusted.checked = settings.trusted;
  el("routeOwners").replaceChildren(...Object.keys(settings.routes).map(owner => new Option(owner, owner)));
  for (const name of ["p0","p1","grype_summary"]) {
    const destinations = name === "grype_summary" ? settings.slack_destinations : settings.destinations;
    el("routeForm").elements[name].replaceChildren(...(destinations ?? []).map(dest => new Option(dest, dest)));
  }
  showRoute();
}
async function saveProfile(change) {
  const session = token;
  try {
    const saved = await postJson("profile", {revision:profileSettings.revision, change});
    if (session === token) { showProfile(saved); el("status").textContent = "Profile saved."; }
  } catch (error) {
    if (session === token) el("status").textContent = error.message + " Refresh to reload the current profile.";
  }
}
el("workerForm").addEventListener("submit", event => {
  event.preventDefault(); saveProfile({action:"worker", trusted:event.currentTarget.elements.trusted.checked});
});
el("routeForm").elements.owner.addEventListener("input", showRoute);
el("routeForm").addEventListener("submit", event => {
  event.preventDefault(); const form = event.currentTarget;
  const selected = name => Array.from(form.elements[name].selectedOptions, option => option.value);
  const p0 = selected("p0"), p1 = selected("p1"), grype_summary = selected("grype_summary");
  if (!p0.length && !p1.length && !grype_summary.length) { el("status").textContent = "Select a destination to save a route."; return; }
  saveProfile({action:"route", owner:form.elements.owner.value, p0, p1, grype_summary});
});
el("routeForm").elements.remove.addEventListener("click", () => {
  if (el("routeForm").reportValidity()) saveProfile({action:"route", owner:el("routeForm").elements.owner.value, p0:[], p1:[], grype_summary:[]});
});

onTargetSubmit(el("inventoryPolicyForm"), async (form, current) => {
  const file = form.elements.policy.files[0], target = el("target").value;
  if (!file || !target) return;
  if (file.size > 1024 * 1024) { el("status").textContent = "Policy exceeds 1 MiB."; return; }
  const input = {policy: await file.text(), as_of:form.elements.asOf.value, gate:form.elements.scope.value};
  if (current !== generation) return;
  const report = await postJson("targets/" + target + "/inventory-policy", input);
  if (current === generation) el("inventoryPolicyResult").textContent = JSON.stringify(report, null, 2);
});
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
        el("login").hidden = true;
        container.hidden = false;
        const heading = document.createElement("h2"), counts = document.createElement("p");
        heading.textContent = result.project + " · Evaluation #" + result.evaluation;
        const summary = ["critical", "high", "medium", "low", "negligible", "unknown"]
          .map(level => (result.counts[level] || 0) + " " + level);
        counts.textContent = "Scan #" + result.scan + " · Raw matches · " + summary.join(" · ");
        const dashboard = document.createElement("a");
        dashboard.href = gatewaySession && deepLink.has("sso") ? "/?sso=1" : "/";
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
  el("status").textContent = "Loading monitoring data…";
  el("detail").replaceChildren(); el("health").replaceChildren(); el("target").replaceChildren();
  el("behaviorControls").hidden = true;
  el("behaviorList").replaceChildren();
  el("behaviorDetail").replaceChildren();
  try {
    const session = await api("session");
    if (current !== generation) return;
    role = session.role;
    const limited = role === "project_auditor";
    const [health, targets, settings] = await Promise.all([
      limited ? null : api("health"),
      limited ? session.targets.map(id => ({id, name:"Target " + id})) : api("targets"),
      role === "operator" ? api("profile") : null
    ]);
    if (current !== generation) return;
    el("workspace").hidden = false; el("login").hidden = true;
    el("behaviorControls").hidden = limited;
    el("behaviorImport").hidden = role !== "operator";
    el("health").previousElementSibling.hidden = limited;
    el("inventoryPolicyControls").hidden = true;
    el("registerForm").closest("details").hidden = role !== "operator";
    el("riskForm").closest("details").hidden = role !== "operator";
    showProfile(settings);
    if (health) {
      evidence(el("health"), health.checks_passed ? "Checks passed" : "Checks need attention", health);
      async function auditPage(after, control) {
        const page = await api("audit?after=" + after);
        if (!control.isConnected) return;
        const rows = page.events.map(event => [event.started_at, event.principal,
          event.request_method + " " + event.route_template, event.resource_ids,
          String(event.http_status ?? "Outcome pending")]);
        table(el("health"), "API mutation history", ["Started", "Principal", "Request", "Resource IDs", "HTTP status"], rows);
        control.remove();
        if (page.next_after) button(el("health"), "More audit events", next => auditPage(page.next_after, next));
      }
      button(el("health"), "View audit history", control => auditPage(0, control));
      button(el("health"), "View access grants", async control => {
        const grants = await api("access");
        if (!control.isConnected) return;
        evidence(el("health"), "Project and team access", grants);
        control.remove();
      });
    }
    const options = document.createDocumentFragment();
    for (const target of targets) {
      const option = new Option(target.name, target.id);
      option.dataset.owner = target.owner ?? "";
      options.append(option);
    }
    el("target").append(options);
    if (selected != null) el("target").value = String(selected);
    if (targets.length && !el("target").value) el("target").selectedIndex = 0;
    el("importForm").hidden = el("importNote").hidden = !targets.length || role !== "operator";
    if (targets.length) await detail(); else el("status").textContent = "No targets registered.";
  } catch (error) { if (current === generation) el("status").textContent = error.message; }
}
const deepLink = new URLSearchParams(location.search);
const gatewaySession = document.documentElement?.dataset?.browserAuth === "customer" || deepLink.get("sso") === "1";
const hasEvaluation = deepLink.has("evaluation") || deepLink.has("target");
function connect() {
  if (!hasEvaluation) return refresh();
  if (!/^[1-9][0-9]*$/.test(deepLink.get("target")) || !/^[1-9][0-9]*$/.test(deepLink.get("evaluation"))) {
    el("status").textContent = "Invalid evaluation link.";
    return;
  }
  return openEvaluation();
}
if (gatewaySession) {
  el("login").hidden = true;
  connect();
}
el("login").addEventListener("submit", event => {
  event.preventDefault();
  if (gatewaySession) return;
  token = el("token").value;
  el("token").value = "";
  connect();
});
el("refresh").addEventListener("click", () => refresh(el("target").value || undefined));
el("target").addEventListener("change", detail);
el("disconnect").addEventListener("click", () => {
  generation++;
  el("behaviorImport").reset();
  el("inventoryPolicyForm").reset();
  el("inventoryPolicyResult").textContent = "";
  if (gatewaySession) {
    location.assign("/oauth2/sign_out?rd=/oauth2/sign_in");
    return;
  }
  token = "";
  showProfile(null);
  for (const id of ["routeForm","registerForm","riskForm"]) el(id).reset();
  el("riskResult").textContent = "";
  el("workspace").hidden = true;
  el("login").hidden = false;
  for (const id of ["detail","target","health","behaviorList","behaviorDetail"]) el(id).replaceChildren();
  el("status").textContent = "Disconnected.";
});

onTargetSubmit(el("importForm"), async (form, current) => {
  const file = el("sbom").files[0], target = el("target").value;
  if (!file || !target) return;
  if (file.size > 16 * 1024 * 1024) { el("status").textContent = "Inventory exceeds the 16 MiB limit."; return; }
  await api("targets/" + target + "/inventory", {method:"POST", body:file});
  if (generation === current) await detail();
});

el("registerForm").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget, sessionToken = token, previousTarget = el("target").value, control = form.querySelector("button");
  const input = Object.fromEntries([...new FormData(form)].filter(([, value]) => value.trim()));
  const isCurrent = () => token === sessionToken;
  await withPending(control, isCurrent, async () => {
    const target = await postJson("targets", input);
    if (isCurrent() && el("target").value === previousTarget) { form.reset(); await refresh(target.id); }
  });
});

onTargetSubmit(el("riskForm"), async (form, current) => {
  const result = el("riskResult");
  result.textContent = "";
  const fields = {signals: form.elements.signals.value};
  for (const name of ["policy", "context", "ssvc_record", "govulncheck"]) {
    const file = form.elements[name].files[0];
    if (file) {
      if (file.size > 512 * 1024) throw new Error("Simulation exceeds the 512 KiB request limit.");
      const raw = await file.text();
      fields[name] = name === "govulncheck" ? JSON.stringify(raw) : raw;
    }
  }
  const body = Object.entries(fields).map(([name, raw]) => {
    JSON.parse(raw);
    return JSON.stringify(name) + ":" + raw.trim();
  });
  if (current !== generation) return;
  const report = await api("risk/simulate", {method:"POST", headers:{"Content-Type":"application/json"}, body:"{" + body.join(",") + "}"});
  if (current === generation) result.textContent = JSON.stringify(report, null, 2);
});

function behaviorReview(panel, id) {
  const form = document.createElement("form");
  const label = document.createElement("label"), action = document.createElement("select");
  label.textContent = "Decision";
  action.setAttribute("aria-label", "Decision");
  action.replaceChildren(...[
    ["Escalate", "escalate"], ["Dismiss", "dismiss"], ["Reopen", "reopen"],
    ["Grant notification exception", "except"], ["Revoke exception", "revoke"]
  ].map(([title, value]) => new Option(title, value)));
  label.append(action);
  const reasonLabel = document.createElement("label"), reason = document.createElement("input");
  reasonLabel.textContent = "Reason";
  reason.required = true;
  reason.maxLength = 1024;
  reasonLabel.append(reason);
  const durationLabel = document.createElement("label"), duration = document.createElement("input");
  durationLabel.textContent = "Exception duration in hours";
  duration.type = "number";
  duration.min = "1";
  duration.max = "8760";
  duration.required = true;
  durationLabel.append(duration);
  durationLabel.hidden = duration.disabled = true;
  action.addEventListener("change", () => {
    durationLabel.hidden = duration.disabled = action.value !== "except";
  });
  const save = document.createElement("button");
  save.textContent = "Record decision";
  form.append(label, reasonLabel, durationLabel, save);
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const current = generation, request = behaviorDetailRequest;
    const isCurrent = () => form.isConnected && current === generation && request === behaviorDetailRequest;
    await withPending(save, isCurrent, async () => {
      const input = {action:action.value, reason:reason.value};
      if (!duration.disabled) input.for_seconds = Number(duration.value) * 3600;
      await postJson("package-behavior/" + id + "/review", input);
      if (isCurrent()) await showBehavior(id);
    });
  });
  panel.append(form);
}
async function showBehavior(id, afterTarget = 0, afterEvent = 0) {
  const current = generation, request = ++behaviorDetailRequest;
  const isCurrent = () => current === generation && request === behaviorDetailRequest;
  const report = await api("package-behavior/" + id + "?" +
    new URLSearchParams({after_target:afterTarget, after_event:afterEvent})).catch(error => {
      if (isCurrent()) el("status").textContent = error.message;
      return null;
    });
  if (!report || !isCurrent()) return;
  const panel = el("behaviorDetail");
  panel.replaceChildren();
  table(panel, report.receipt.purl, ["Provider", "Priority", "Maliciousness", "Matching targets", "Deployed targets"], [[
    report.receipt.provider, report.policy.priority, report.policy.maliciousness,
    report.correlation.matched_targets, report.correlation.matched_deployed_targets
  ]]);
  table(panel, "Current inventory matches", ["Target", "Owner", "Context", "Observation", "Eligible destinations"],
    report.correlation.targets.map((target, index) => [
      target.target_id, target.owner, target.context, target.observation_id,
      report.policy.route_preview[index].eligible_destinations.join(", ") || "None"
    ]));
  if (report.correlation.next_after_target !== null) {
    button(panel, "More inventory matches", () => showBehavior(id, report.correlation.next_after_target, afterEvent));
  }
  table(panel, "Review history", ["Time", "Decision", "Actor", "Reason", "Expires"],
    report.events.map(event => [new Date(event.recorded_at * 1000).toISOString(),
      event.action, event.principal, event.reason,
      event.expires_at === null ? "—" : new Date(event.expires_at * 1000).toISOString()]));
  if (report.next_after_event !== null) {
    button(panel, "More review history", () => showBehavior(id, afterTarget, report.next_after_event));
  }
  evidence(panel, "Provider receipt", report.evidence);
  if (report.related_receipts.length) {
    table(panel, "Other receipts for this release", ["Provider", "Receipt"], report.related_receipts.map(row => {
      const control = button(document.createDocumentFragment(), "Open receipt " + row.id, () => showBehavior(row.id));
      return [row.provider, control];
    }));
  }
  evidence(panel, "Policy decision", report.policy);
  table(panel, "Notification deliveries", ["Target", "Destination", "State", "Attempts"],
    report.deliveries.map(item => [item.target_id, item.destination, item.state, item.attempts]));
  if (role === "operator") {
    behaviorReview(panel, id);
    if (report.policy.route_preview.some(route => route.eligible_destinations.length)) {
      button(panel, "Queue notifications for these targets", async control => {
        const current = generation, request = behaviorDetailRequest;
        await api("package-behavior/" + id + "/notifications?after_target=" + afterTarget, {method:"POST"});
        if (control.isConnected && current === generation && request === behaviorDetailRequest) {
          await showBehavior(id, afterTarget, afterEvent);
        }
      });
    }
  }
}
async function listBehavior(after = 0) {
  const current = generation, request = ++behaviorListRequest;
  const isCurrent = () => current === generation && request === behaviorListRequest;
  const page = await api("package-behavior?after=" + after).catch(error => {
    if (isCurrent()) el("status").textContent = error.message;
    return null;
  });
  if (!page || !isCurrent()) return false;
  const panel = el("behaviorList");
  if (!after) panel.replaceChildren();
  table(panel, "Saved receipts", ["Package release", "Provider"], page.evidence.map(row => {
    const control = button(document.createDocumentFragment(), row.purl, () => showBehavior(row.id));
    return [control, row.provider];
  }));
  if (page.next_after !== null) {
    button(panel, "More saved receipts", async control => {
      if (await listBehavior(page.next_after)) control.remove();
    });
  }
  return true;
}
el("behaviorLoad").addEventListener("click", () => {
  const current = generation;
  listBehavior().catch(error => { if (current === generation) el("status").textContent = error.message; });
});
onTargetSubmit(el("behaviorImport"), async (form, current) => {
  const detailRequest = behaviorDetailRequest;
  const {purl, provider, receipt} = form.elements;
  const evidence = await api("package-behavior?" + new URLSearchParams({purl:purl.value, provider:provider.value}),
    {method:"POST", body:receipt.files[0]});
  if (current === generation) {
    await listBehavior();
    if (current === generation && detailRequest === behaviorDetailRequest) await showBehavior(evidence.id);
  }
});
