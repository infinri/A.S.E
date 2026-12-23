"use strict";
function reachabilityRoute(purl) {
  if (purl?.startsWith("pkg:maven/")) return "java-reachability";
  if (/^pkg:(golang|cargo|npm|pypi|composer|nuget|gem)\//.test(purl)) return "function-reachability";
  return null;
}

let role = "";
const el = id => document.getElementById(id);
let generation = 0, profileSettings = null, authMethod = "", csrfToken = "";
let sessionTargets = [], targetRequest, profileRequest, operationsReport = null, connected = false, shownView = "";
const dashboardQuery = new URLSearchParams(location.search);
const positiveId = value => typeof value === "string" && /^[1-9]\d*$/.test(value);
const pages = {
  overview: ["Overview", "Portfolio", "Security posture and monitoring activity across your accessible projects."],
  projects: ["Projects", "Monitoring", "Registered repositories, applications and infrastructure."],
  technologies: ["Technologies", "Monitoring", "Languages, frameworks and packages identified in selected inventories."],
  vulnerabilities: ["Vulnerabilities", "Monitoring", "Findings across your projects. Confirmed deployment exposure means a tracked match on the selected inventory marked deployed. Production context and runtime reachability require separate evidence."],
  evidence: ["Evidence", "Monitoring", "Inventory observations, scanner evaluations and package behavior reviews."],
  remediation: ["Remediation", "Monitoring", "Review verified changes and findings that reopened."],
  activity: ["Activity", "Monitoring", "Review security events and monitoring activity in chronological order."],
  configuration: ["Configuration", "System", "Review effective settings and manage worker permissions."],
  integrations: ["Integrations", "System", "Connect supported services and review how credentials are provisioned."],
  notifications: ["Notifications", "System", "Manage destinations, owner routing and evaluation deliveries."],
  health: ["System Health", "System", "Inspect database, worker, provider and delivery readiness."]
};
const roleNames = {operator:"Operator", auditor:"Instance auditor", project_auditor:"Project auditor"};
let linkedTriage = null;
let publicDashboard = false;
let emailRecoveryEnabled = false, emailRecoveryCode = "";
const gatewaySession = dashboardQuery.get("sso") === "1";

function readRoute() {
  const hash = (location.hash || "").slice(1);
  const delimiter = hash.indexOf("?");
  const name = delimiter < 0 ? hash : hash.slice(0, delimiter);
  const params = new URLSearchParams(hash ? (delimiter < 0 ? "" : hash.slice(delimiter + 1)) : dashboardQuery);
  const target = params.get("target");
  const evaluation = params.get("evaluation");
  let page = Object.hasOwn(pages, name) ? name :
    !hash && positiveId(target) ? (positiveId(evaluation) ? "vulnerabilities" : "projects") : "overview";
  if (publicDashboard && (page !== "vulnerabilities" || !positiveId(target) || !positiveId(evaluation))) {
    page = "projects";
  }
  const finding = params.get("finding"), group = params.get("group");
  const triage = page === "vulnerabilities" && positiveId(target) && positiveId(evaluation) ?
    {target, evaluation, severity: params.get("severity") || (params.get("critical") === "1" || finding ? "critical" : "all"), finding, group} : null;
  if (triage && params.get("review") === "1") triage.review = "1";
  if (triage && (positiveId(group) || (positiveId(finding) && !params.has("severity")))) triage.legacy = true;
  return {page, params, target, triage};
}

function routeHref(page, params = {}) {
  const query = new URLSearchParams(params).toString();
  return "#" + page + (query ? "?" + query : "");
}

function setStatus(message, tone = "") {
  const status = el("status");
  status.textContent = message;
  status.dataset.tone = tone;
}

let behaviorListRequest = 0, behaviorDetailRequest = 0;
async function api(path, options = {}) {
  const requestCsrf = csrfToken;
  const headers = {...options.headers};
  if (requestCsrf && options.method && !["GET", "HEAD"].includes(options.method)) headers["X-ASE-CSRF"] = requestCsrf;
  const redirect = path.startsWith("auth/") && options.method === "POST" ? "error" : options.redirect;
  const prefix = publicDashboard && !path.startsWith("auth/") ? "/view-api/" : "/api/";
  const request = () => fetch(prefix + path, {...options, headers, redirect, credentials: "same-origin"});
  let response = await request();
  if (!publicDashboard && !path.startsWith("auth/") && ["GET", "HEAD"].includes(options.method || "GET")) {
    let remainingDelay = 6000;
    for (const backoff of [200, 400, 800, 1600, 2400]) {
      if (response.status !== 429) break;
      const retryAfter = response.headers.get("Retry-After");
      const requestedDelay = retryAfter && (/^\d+$/.test(retryAfter) ? Number(retryAfter) * 1000 : Date.parse(retryAfter) - Date.now());
      const delay = Math.max(backoff, requestedDelay || 0) + Math.random() * 100;
      if (delay > remainingDelay) break;
      remainingDelay -= delay;
      await new Promise(resolve => setTimeout(resolve, delay));
      response = await request();
    }
  }
  if (options.allowMissing && response.status === 404) return null;
  if (!response.ok) {
    const error = new Error(response.status === 401 ? "Please sign in to continue." :
      response.status === 403 ? "Your access does not permit this action." : "Request failed (HTTP " + response.status + ").");
    if (response.status === 401) {
      if (connected && csrfToken === requestCsrf && !path.startsWith("auth/")) {
        endSession();
        showAuthentication("Your session has expired. Sign in again.");
      }
    }
    error.status = response.status;
    throw error;
  }
  if (response.status === 204) return null;
  return response.json();
}
function postJson(path, input) {
  return api(path, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(input)});
}
async function withPending(control, isCurrent, perform) {
  control.disabled = true;
  try { await perform(); }
  catch (error) { if (isCurrent()) setStatus(error.message, "error"); }
  finally { control.disabled = false; }
}
function button(container, label, perform) {
  const control = document.createElement("button");
  control.textContent = label;
  control.type = "button";
  control.className = "secondary";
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
  if (heading) container.append(element("h3", heading));
  if (!rows.length) {
    const empty = document.createElement("p"); empty.textContent = "No records in this view."; container.append(empty); return;
  }
  const table = document.createElement("table"), header = table.createTHead().insertRow();
  for (const label of columns) { const cell = document.createElement("th"); cell.scope = "col"; cell.textContent = label; header.append(cell); }
  const body = table.createTBody();
  for (const values of rows) { const row = body.insertRow(); for (const value of values) row.insertCell().append(value ?? "Unknown"); }
  const wrap = document.createElement("div");
  wrap.className = "scroll"; wrap.tabIndex = 0; wrap.setAttribute("role", "region");
  wrap.setAttribute("aria-label", heading || "Search results");
  wrap.append(table); container.append(wrap);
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
function triageLink(url, label) {
  const anchor = document.createElement("a");
  anchor.href = url; anchor.textContent = label;
  return anchor;
}
// Previously issued Slack URLs use the saved-evaluation grouping contract.
async function renderLegacyEvidence(container, selected, current) {
  const query = new URLSearchParams({evaluation:selected.evaluation});
  if (selected.group) query.set("group", selected.group);
  else if (selected.finding) query.set("finding", selected.finding);
  else if (selected.severity === "critical") query.set("critical", "1");
  const route = "targets/" + selected.target + "/evaluation-evidence";
  const report = await api(route + "?" + query);
  if (current !== generation) return;
  const row = report.findings[0];
  container.append(element("h2", selected.finding && row
    ? [row.package, row.version, row.advisory].join(" · ")
    : report.project + " · Evaluation #" + report.evaluation));
  async function draw(data) {
    for (const item of data.findings) {
      const section = element("section", null, "panel");
      section.append(element("h3", item.package + " · " + item.version));
      section.append(element("p", [item.advisory, readable(item.severity), item.source].filter(Boolean).join(" · ")));
      if (item.advisory_url) section.append(triageLink(item.advisory_url, "Advisory " + item.advisory));
      if (item.fix) section.append(element("p", "Verified fix " + item.fix));
      const reported = item.reported?.vulnerability?.fix?.versions;
      if (reported?.length) section.append(element("p", "Reported fixes " + reported.join(", ")));
      evidence(section, "Recorded evidence", item);
      container.append(section);
    }
    if (data.next_after != null) button(container, "More matches", async control => {
      query.set("after", data.next_after);
      const next = await api(route + "?" + query);
      if (current === generation) { control.remove(); await draw(next); }
    });
  }
  await draw(report);
}

async function renderTriage(container, selected, current) {
  if (selected.legacy) return renderLegacyEvidence(container, selected, current);
  const query = new URLSearchParams({evaluation:selected.evaluation});
  if (selected.severity === "all") query.set("all", "true");
  else query.set("severity", selected.severity);
  if (selected.finding) query.set("finding", selected.finding);
  if (selected.review) query.set("review", "true");
  const route = "targets/" + selected.target + "/grype-triage";
  const report = await api(route + "?" + query, {allowMissing:true});
  if (current !== generation) return;
  if (!report) return renderLegacyEvidence(container, selected, current);
  const title = document.createElement("h2");
  title.textContent = report.project + " · Grype evaluation #" + report.evaluation;
  const readout = document.createElement("p");
  const level = report.severity;
  const count = selected.review ? report.match_count :
    level ? report.counts[level] : Object.values(report.counts).reduce((sum, value) => sum + value, 0);
  readout.textContent = "Project #" + report.target + " · Scan #" + report.scan + " · " + count +
    (level ? " " + level : "") + " matches" + (report.context ? " · " + report.context + " inventory" : "");
  container.append(title, readout);
  const stack = document.createElement("p");
  stack.textContent = [
    report.languages.length ? "Languages by ecosystem: " + report.languages.join(", ") : "",
    report.frameworks.length ? "Framework packages: " + report.frameworks.join(", ") : ""
  ].filter(Boolean).join(" · ");
  if (stack.textContent) container.append(stack);
  const actions = element("div", null, "detail-actions");
  if (selected.finding) {
    const review = {target:selected.target, evaluation:selected.evaluation, severity:selected.severity};
    actions.append(pageLink("vulnerabilities", review, "Review all " + count + " " + level + " matches", "control-link"));
  }
  actions.append(pageLink("projects", {target:selected.target}, "Open project overview", "control-link"));
  container.append(actions);
  const reports = document.createElement("section");
  container.append(reports);
  function page(data) {
    const rows = data.matches.map(row => {
      const advisory = row.advisory_url ? triageLink(row.advisory_url, row.advisory) : row.advisory;
      const where = document.createElement("span");
      where.append(row.locations.join(" · ") || report.source || "Location unavailable");
      if (row.source_url) where.append(" ", triageLink(row.source_url, "Source file"));
      const proof = document.createElement("div");
      const exact = routeHref("vulnerabilities", {
        target:selected.target, evaluation:selected.evaluation, severity:row.severity, finding:row.id
      });
      if (!selected.finding) proof.append(triageLink(exact, "Finding #" + row.id));
      evidence(proof, "Recorded evidence", row);
      const fix = row.provider_conflict ? "Conflicting provider evidence. Verify the fixed version with the publisher."
        : row.fixed_version || "No verified fix in this scan.";
      return [advisory, row.package, row.ecosystem, row.installed_version, fix,
        readable(row.applicability || "unknown"), where, proof];
    });
    table(reports, selected.finding ? "Individual matches for this finding" : level ? readable(level) + " matches" : "All matches",
      ["Advisory", "Package", "Ecosystem", "Installed", "Verified fix", "Dependency use", "Found in", "Evidence"], rows);
    if (data.next_after !== null) button(reports, "More matches", async control => {
      query.set("after", data.next_after);
      const next = await api(route + "?" + query);
      if (current === generation) { control.remove(); page(next); }
    });
  }
  page(report);
}

function configureSchedule(form, target, project, schedule, inventory, current) {
  const fields = form.elements;
  const {refresh_inventory:refreshInventory, allow_source_lookup:sourceLookup,
    allow_advisory_lookup:advisories, rematch, scan_grype:grype} = fields;
  const remote = /^(github:|container:|git\+)/.test(project?.source || "");
  const savedObservation = inventory?.snapshot?.provenance?.id;
  fields.every_seconds.value = schedule?.interval_seconds ?? 3600;
  refreshInventory.checked = Boolean(schedule?.refresh_inventory);
  grype.checked = Boolean(schedule?.scan_grype);
  sourceLookup.checked = remote && refreshInventory.checked;
  advisories.checked = Boolean(schedule?.evaluate_osv);
  rematch.checked = Boolean(savedObservation && schedule?.rematch_observation_id === savedObservation);
  const explanation = element("p", null, "muted schedule-status");
  form.after(explanation);
  function updateAvailableTasks() {
    sourceLookup.disabled = !remote || !refreshInventory.checked;
    if (sourceLookup.disabled) sourceLookup.checked = false;
    rematch.disabled = !savedObservation || refreshInventory.checked || !advisories.checked;
    if (rematch.disabled) rematch.checked = false;
    explanation.textContent = schedule?.rematch_observation_id && schedule.rematch_observation_id !== savedObservation ?
      "The saved inventory changed. Select upload consent again to let OSV match the new inventory." :
      "To send this saved inventory to OSV, enable public advisory checks and leave source refresh off.";
  }
  form.addEventListener("change", updateAvailableTasks);
  updateAvailableTasks();
  onTargetSubmit(form, async () => {
    if (!grype.checked && !refreshInventory.checked && !advisories.checked) {
      throw new Error("Select at least one monitoring task.");
    }
    if (remote && refreshInventory.checked && !sourceLookup.checked) {
      throw new Error("Allow recurring access to refresh this remote source.");
    }
    if (!inventory && (!refreshInventory.checked || advisories.checked)) {
      throw new Error("Import an inventory first, or schedule a source refresh before adding advisory checks.");
    }
    try {
      await postJson("targets/" + target + "/schedule", {
        every_seconds:Number(fields.every_seconds.value), scan_grype:grype.checked,
        refresh_inventory:refreshInventory.checked, allow_source_lookup:sourceLookup.checked,
        allow_advisory_lookup:advisories.checked, rematch:rematch.checked, allow_provider_upload:rematch.checked
      });
    } catch (error) {
      if (error.status === 422) {
        throw new Error("These monitoring settings are unavailable for this project. Check its source and saved inventory. OSV checks without upload consent also require a saved OSV scan.");
      }
      throw error;
    }
    if (current === generation) await refresh(target, "Monitoring schedule saved.");
  }, current);
}

async function detail(confirmation) {
  el("inventoryPolicyResult").textContent = "";
  const current = ++generation, target = el("target").value, container = el("detail");
  container.replaceChildren();
  el("inventoryPolicyControls").hidden = true;
  el("importForm").hidden = el("importNote").hidden = !target || role !== "operator";
  el("sbom").value = "";
  if (!target) return;
  setStatus("Loading target…");
  try {
    if (linkedTriage?.target === target) {
      el("importForm").hidden = el("importNote").hidden = true;
      await renderTriage(container, linkedTriage, current);
      if (current === generation) setStatus("");
      return;
    }
    const scoped = role === "project_auditor" || publicDashboard;
    const project = sessionTargets.find(row => String(row.id) === target);
    const [life, schedule, inventory, summary] = await Promise.all([
      api("targets/" + target + "/lifecycle"),
      scoped ? null : api("targets/" + target + "/schedule"),
      api("targets/" + target + "/inventory", {allowMissing:true}),
      scoped && !project?.resolved ? api("portfolio/projects?target=" + target).catch(() => null) : null
    ]);
    if (current !== generation) return;
    if (summary?.rows[0]) {
      cacheScopedProject(summary.rows[0]);
      el("target").selectedOptions[0].textContent = project.name;
    }
    const overview = element("section", null, "panel");
    overview.append(element("h2", project?.name || "Project " + target));
    const provenance = inventory?.snapshot?.provenance;
    overview.append(facts([
      ["Source", project?.source], ["Owner", project?.owner],
      ["Inventory", inventory ? inventory.inventory.components.length.toLocaleString() + " components" : "No saved inventory"],
      ["Inventory context", provenance && readable(provenance.context)],
      ["Inventory origin", provenance && readable(provenance.origin)],
      ["Latest evaluation", displayDate(life.evaluation?.evaluated_at) || "No saved evaluation"],
      ["Monitoring", scoped ? null : schedule?.enabled ? "Scheduled" : schedule ? "Paused" : "Unscheduled"]
    ]));
    const projectLinks = element("div", null, "detail-actions");
    for (const page of ["technologies", "vulnerabilities", "evidence", "remediation"]) {
      projectLinks.append(pageLink(page, {target}, pages[page][0], "control-link"));
    }
    if (!publicDashboard) overview.append(projectLinks);
    container.append(overview);
    renderInventory(container, target, inventory, current);
    renderReachability(container, target, inventory, current);
    const findings = document.createElement("section"); container.append(findings);
    const history = document.createElement("section"); container.append(history);
    const updatePlan = element("section");
    let historyRequest = 0;
    let planRequest = 0;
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
        if (role !== "project_auditor" && !publicDashboard) button(action, row.remediation_status || "View history", () => showHistory(row));
        if (role !== "project_auditor" && !publicDashboard) button(action, "Exposure across targets", async () => {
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
          const request = ++planRequest;
          const query = new URLSearchParams({advisory: row.advisory_id, purl: row.purl});
          const plan = await api("targets/" + target + "/remediation-plan?" + query);
          if (current !== generation || request !== planRequest) return;
          if (!updatePlan.isConnected) history.after(updatePlan);
          updatePlan.replaceChildren();
          if (plan.reason === "conflicting_provider_evidence") {
            updatePlan.append(element("h3", "Conflicting provider evidence"), element("p", plan.action));
            const providerValue = value => Array.isArray(value) ? value.join(", ") : readable(value);
            table(updatePlan, null, ["Evidence", "OSV", "Grype"], plan.conflict.differences.map(difference => [
              readable(difference.field), providerValue(difference.osv), providerValue(difference.grype),
            ]));
          }
          evidence(updatePlan, "Dependency update plan", plan);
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
      onTargetSubmit(assignment, async form => {
        await postJson("targets/" + target + "/owner", {owner:form.elements.owner.value});
        if (current === generation) await refresh(target, "Project owner saved.");
      }, current);
      configureSchedule(settings, target, project, schedule, inventory, current);
      const purge = controls.querySelector(".purge");
      purge.querySelector("[data-project-id]").textContent = target;
      onTargetSubmit(purge, async form => {
        if (form.elements.confirm.value !== target) throw new Error("Enter the exact project ID to confirm deletion.");
        try {
          await api("targets/" + target, {method:"DELETE", headers:{"Content-Type":"application/json"},
            body:JSON.stringify({confirm:target})});
        } catch (error) {
          if (error.status === 409) throw new Error("This project has active work. Stop workers and wait for active work to finish or expire.");
          throw error;
        }
        if (current !== generation) return;
        globalThis.history.replaceState(null, "", routeHref("projects"));
        await refresh(null, "Project permanently deleted.");
      }, current);
      container.append(controls);
    }
    if (schedule?.enabled && role === "operator") {
      button(container, "Pause schedule", async () => {
        await api("targets/" + target + "/schedule/pause", {method:"POST"});
      if (current === generation) await detail("Monitoring schedule paused.");
      });
    }
    if (life.evaluation && role !== "project_auditor") {
      const deliveryPanel = element("section");
      container.append(deliveryPanel);
      await evaluationDeliveries(deliveryPanel, life.evaluation.id, () => current === generation);
    }
    if (current === generation) setStatus(confirmation || "Target loaded.", "success");
  } catch (error) { if (current === generation) setStatus(error.message, "error"); }
}

async function evaluationDeliveries(container, evaluation, isCurrent) {
  const path = "evaluations/" + evaluation + "/deliveries";
  const records = element("div");
  const [response] = await Promise.all([api(path), loadProfile(generation)]);
  if (!isCurrent()) return;
  const render = deliveries => {
    records.replaceChildren();
    table(records, "Notification delivery", ["Destination", "State", "Attempts", "Last outcome"],
      deliveries.map(row => [row.destination, badge(row.state), String(row.attempts), row.last_outcome || "—"]));
  };
  container.replaceChildren(records);
  render(response);
  const destinations = profileSettings?.destinations;
  if (role !== "operator" || !destinations?.length) return;
  const form = element("form"), label = element("label", "Notification destination");
  const select = element("select"), submit = element("button", "Queue notification");
  select.replaceChildren(...destinations.map(destination => new Option(destination)));
  label.append(select);
  form.append(label, submit);
  container.append(form);
  onTargetSubmit(form, async () => {
    await postJson(path, {destinations:[select.value]});
    const updated = await api(path);
    if (isCurrent()) {
      render(updated);
      setStatus("Notification queued.", "success");
    }
  });
}

function showRoute() {
  const form = el("routeForm"), owner = form.elements.owner.value;
  const route = profileSettings && Object.hasOwn(profileSettings.routes, owner) ? profileSettings.routes[owner] : null;
  for (const name of ["p0","p1","grype_summary","verified_remediation"]) {
    for (const option of form.elements[name].options) option.selected = Boolean(route?.[name]?.includes(option.value));
  }
  form.elements.remove.disabled = !route;
}
function showProfile(settings) {
  profileSettings = settings;
  el("profileControls").hidden = el("notificationRoutes").hidden = !settings;
  if (!settings) return;
  const providers = Object.entries(settings.providers).filter(([, configured]) => configured).map(([name]) => name);
  el("providerStatus").textContent = "Configured providers: " + (providers.join(", ") || "none");
  el("workerForm").elements.trusted.checked = settings.trusted;
  el("routeOwners").replaceChildren(...Object.keys(settings.routes).map(owner => new Option(owner, owner)));
  for (const name of ["p0","p1","grype_summary","verified_remediation"]) {
    const destinations = name === "grype_summary" ? (settings.slack_destinations || []) : settings.destinations;
    el("routeForm").elements[name].replaceChildren(...destinations.map(dest => new Option(dest, dest)));
    el("routeForm").elements[name].disabled = !destinations.length;
  }
  el("routeForm").hidden = !settings.destinations.length;
  el("noRouteDestinations").hidden = settings.destinations.length > 0;
  showRoute();
}
async function loadProfile(current) {
  if (role !== "operator" || profileSettings !== undefined) return;
  profileRequest ??= api("profile").catch(() => null);
  const settings = await profileRequest;
  if (current === generation && profileSettings === undefined) showProfile(settings);
}

async function saveProfile(change) {
  const request = generation;
  try {
    const saved = await postJson("profile", {revision:profileSettings.revision, change});
    if (request === generation) { showProfile(saved); setStatus("Profile saved.", "success"); }
  } catch (error) {
    if (request === generation) setStatus(error.message + " Refresh to reload the current profile.", "error");
  }
}
el("workerForm").addEventListener("submit", event => {
  event.preventDefault(); saveProfile({action:"worker", trusted:event.currentTarget.elements.trusted.checked});
});
el("routeForm").elements.owner.addEventListener("input", showRoute);
el("routeForm").addEventListener("submit", event => {
  event.preventDefault(); const form = event.currentTarget;
  const selected = name => Array.from(form.elements[name].selectedOptions, option => option.value);
  const p0 = selected("p0"), p1 = selected("p1"), grype_summary = selected("grype_summary"), verified_remediation = selected("verified_remediation");
  if (!p0.length && !p1.length && !grype_summary.length && !verified_remediation.length) { el("status").textContent = "Select a destination to save a route."; return; }
  saveProfile({action:"route", owner:form.elements.owner.value, p0, p1, grype_summary, verified_remediation});
});
el("routeForm").elements.remove.addEventListener("click", () => {
  if (el("routeForm").reportValidity()) saveProfile({action:"route", owner:el("routeForm").elements.owner.value, p0:[], p1:[], grype_summary:[], verified_remediation:[]});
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
async function refresh(selected, confirmation, restoredSession) {
  globalThis.ASESystem?.clearProjectToken();
  const current = ++generation;
  setStatus("Loading monitoring data…");
  for (const id of ["detail", "health", "target", "behaviorList", "behaviorDetail"]) el(id).replaceChildren();
  el("behaviorControls").hidden = true;
  try {
    const session = restoredSession ?? await api("session");
    if (current !== generation) return;
    authMethod = session.auth_method || "gateway";
    csrfToken = session.csrf_token || "";
    role = session.role;
    const limited = role === "project_auditor";
    connected = true;
    sessionTargets = limited ? session.targets.map(id => ({id, name:"Project " + id})) : [];
    targetRequest = profileRequest = undefined;
    operationsReport = null;
    el("workspace").hidden = false;
    el("authentication").hidden = true;
    el("login").hidden = true;
    el("workspaceStatus").append(el("status"));
    const roleName = roleNames[role] || role;
    el("sessionRole").textContent = session.username ? session.username + " · " + roleName : roleName;
    el("accountButton").hidden = authMethod !== "password";
    el("systemNav").hidden = limited;
    el("behaviorImport").hidden = role !== "operator";
    el("riskForm").closest("details").hidden = role !== "operator";
    showProfile(null);
    profileSettings = undefined;
    el("target").replaceChildren(...targetOptions());
    el("deliveryTarget").replaceChildren();
    if (selected != null) {
      const href = routeHref("projects", {target:selected});
      if (location.hash !== href) history.pushState(null, "", href);
    }
    await renderRoute(confirmation);
  } catch (error) { if (current === generation) setStatus(error.message, "error"); }
}

function cacheScopedProject(row) {
  const project = sessionTargets.find(target => String(target.id) === String(row.target_id));
  if (project) Object.assign(project, {name:row.title, source:row.details?.source, resolved:true});
}

function targetOptions() {
  return sessionTargets.map(target => {
    const option = new Option(target.name, String(target.id));
    option.dataset.owner = target.owner ?? "";
    return option;
  });
}

async function loadTargets(current) {
  if (role === "project_auditor") return;
  const request = targetRequest ??= api("targets");
  try {
    const targets = await request;
    if (current !== generation || targets === sessionTargets) return;
    sessionTargets = targets;
    el("target").replaceChildren(...targetOptions());
    el("deliveryTarget").replaceChildren(...targetOptions());
  } catch (error) {
    if (targetRequest === request) targetRequest = undefined;
    throw error;
  }
}
function openProject(target) {
  if (role !== "project_auditor" && !targetRequest ||
      sessionTargets.some(row => String(row.id) === String(target))) {
    location.hash = routeHref("projects", {target});
  } else {
    refresh(target);
  }
}

function endSession() {
  globalThis.ASESystem?.clearProjectToken();
  generation++;
  connected = false;
  closeAccount();
  closeRecovery();
  el("behaviorImport").reset();
  el("inventoryPolicyForm").reset();
  el("inventoryPolicyResult").textContent = "";
  authMethod = "";
  csrfToken = "";
  role = "";
  shownView = "";
  sessionTargets = [];
  targetRequest = profileRequest = undefined;
  operationsReport = null;
  showProfile(null);
  resetCredentialForm(el("login"));
  for (const id of ["routeForm","registerForm","riskForm","workerForm"]) el(id).reset();
  el("riskResult").textContent = "";
  el("workspace").hidden = true;
  el("authentication").hidden = false;
  el("login").hidden = true;
  el("authentication").querySelector(".sign-in").append(el("status"));
  for (const id of ["detail","target","health","behaviorList","behaviorDetail","overviewContent",
    "portfolioData","portfolioFilters","resultDetail","systemPage","deliveryTarget","deliveryPanel"]) el(id).replaceChildren();
}

function setPasswordVisibility(form, visible) {
  const toggle = form.querySelector("[data-show-passwords]");
  if (form.id === "login") {
    toggle.setAttribute("aria-label", visible ? "Hide password" : "Show password");
  } else {
    toggle.checked = visible;
  }
  for (const field of form.querySelectorAll("[data-password]")) field.type = visible ? "text" : "password";
}

function resetCredentialForm(form) {
  form.reset();
  setPasswordVisibility(form, false);
}

function clearAuthDialog(dialogId, formId, statusId) {
  const dialog = el(dialogId);
  if (dialog.open) dialog.close();
  resetCredentialForm(el(formId));
  el(statusId).textContent = "";
}

function closeAccount() { clearAuthDialog("accountSecurity", "changePassword", "accountStatus"); }
function closeRecovery() {
  clearAuthDialog("passwordRecovery", "recoverPassword", "recoveryStatus");
  el("requestRecovery").reset();
  emailRecoveryCode = "";
}

function showRecovery(mode, code = "") {
  const dialog = el("passwordRecovery");
  const request = el("requestRecovery");
  const reset = el("recoverPassword");
  emailRecoveryCode = code;
  request.reset();
  resetCredentialForm(reset);
  request.hidden = mode !== "request";
  reset.hidden = !request.hidden;
  el("recoveryCodeHelp").hidden = mode !== "code";
  el("recoveryCodeField").hidden = mode !== "code";
  reset.elements.code.disabled = mode !== "code";
  const changeMode = el("switchRecovery");
  changeMode.hidden = !emailRecoveryEnabled;
  changeMode.textContent = mode === "request" ? "Use a recovery code" : "Request a reset link";
  const status = el("recoveryStatus");
  status.textContent = "";
  delete status.dataset.tone;
  if (!dialog.open) dialog.showModal();
  (mode === "request" ? request.elements.login :
    mode === "code" ? reset.elements.code : reset.elements.new_password).focus();
}

async function showAuthentication(feedback = "", tone = "") {
  const current = generation;
  el("login").hidden = true;
  el("localSignIn").hidden = true;
  el("gatewaySignIn").hidden = true;
  el("retryAuthentication").hidden = true;
  el("authHeading").textContent = "Sign in to A.S.E.";
  el("authDescription").textContent = "";
  setStatus("Checking sign-in options…");
  try {
    const options = await api("auth/status");
    if (generation !== current || connected) return;
    emailRecoveryEnabled = Boolean(options.email_recovery_enabled);
    if (options.public_dashboard && !gatewaySession && !feedback) {
      publicDashboard = true;
      role = "project_auditor";
      authMethod = "public";
      sessionTargets = (await api("targets")).map(target => ({...target, resolved:true}));
      if (generation !== current || connected) return;
      connected = true;
      el("workspace").hidden = false;
      el("authentication").hidden = true;
      el("workspaceStatus").append(el("status"));
      el("sessionRole").textContent = "Read-only dashboard";
      el("accountButton").hidden = true;
      el("disconnect").hidden = true;
      el("systemNav").hidden = true;
      el("target").replaceChildren(...targetOptions());
      return renderRoute();
    }
    if (options.setup_required) {
      el("authHeading").textContent = "Set up A.S.E.";
      el("authDescription").replaceChildren("Run ", element("code", "ase auth init"),
        " with the service profile on the host to create the first administrator. Then retry sign-in.");
      el("retryAuthentication").hidden = false;
    } else if (options.enabled) {
      el("authDescription").textContent = "Use your username or email and password.";
      el("login").hidden = false;
    } else {
      el("authDescription").textContent = "Browser sign-in requires a configured administrator account or an organization sign-in gateway.";
      el("retryAuthentication").hidden = false;
    }
    el("localSignIn").hidden = !options.trusted_local_enabled;
    const gateway = el("gatewaySignIn");
    gateway.hidden = !(gatewaySession || options.sso_enabled);
    if (!gateway.hidden) {
      gateway.href = "/oauth2/sign_in?" + new URLSearchParams({rd: location.pathname + location.search + location.hash});
    }
    setStatus(feedback, tone);
  } catch (error) {
    if (generation !== current || connected) return;
    el("retryAuthentication").hidden = false;
    setStatus(feedback || "Could not load sign-in options. Try again.", "error");
  }
}

async function openRecoveryLink() {
  const fragment = location.hash || "";
  if (!fragment.startsWith("#reset=")) return false;
  const code = fragment.match(/^#reset=([a-f0-9]{64})$/)?.[1];
  history.replaceState(null, "", location.pathname + location.search);
  if (connected) endSession();
  if (!code) {
    await showAuthentication("This reset link is invalid. Request a new one.", "error");
  } else {
    await showAuthentication();
    if (!el("login").hidden) showRecovery("link", code);
  }
  return true;
}

async function restoreSession() {
  if (await openRecoveryLink()) return;
  const fragment = location.hash || "";
  const localProof = fragment.match(/^#local=([a-f0-9]{64})$/)?.[1];
  if (fragment.startsWith("#local=")) history.replaceState(null, "", location.pathname + location.search);
  try {
    if (localProof && ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)) {
      const options = await api("auth/status");
      if (options.trusted_local_enabled) await postJson("auth/local", {proof:localProof});
    }
    const session = await api("session");
    await refresh(undefined, undefined, session);
  } catch (error) {
    if (localProof) {
      await showAuthentication("Trusted local sign-in could not be verified.", "error");
    } else if (error.status === 401) {
      await showAuthentication();
    } else if (error.status === 403) {
      await showAuthentication("This session cannot be used here. Sign in again.", "error");
    } else {
      el("retryAuthentication").hidden = false;
      setStatus(error.message, "error");
    }
  }
}

el("retryAuthentication").addEventListener("click", restoreSession);
el("login").querySelector("[data-show-passwords]").addEventListener("click", () => {
  const form = el("login");
  setPasswordVisibility(form, form.elements.password.type === "password");
});
for (const id of ["changePassword", "recoverPassword"]) {
  const form = el(id);
  form.querySelector("[data-show-passwords]").addEventListener("change", event => {
    setPasswordVisibility(form, event.currentTarget.checked);
  });
}
el("login").addEventListener("submit", event => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = new FormData(form);
  form.elements.password.value = "";
  setPasswordVisibility(form, false);
  setStatus("Signing in…");
  withPending(form.querySelector('button[type="submit"]'), () => !connected, async () => {
    try {
      await postJson("auth/login", {
        username:values.get("username"), password:values.get("password"), remember_me:values.has("remember_me")
      });
      await refresh();
    } catch (error) {
      setStatus(error.status === 401 ? "The username or password is incorrect." :
        error.status === 429 ? "Too many sign-in attempts. Wait and try again." : error.message, "error");
      form.elements.password.focus();
    }
  });
});
el("forgotPassword").addEventListener("click", () => {
  el("login").elements.password.value = "";
  setPasswordVisibility(el("login"), false);
  showRecovery(emailRecoveryEnabled ? "request" : "code");
});
el("switchRecovery").addEventListener("click", () => {
  showRecovery(el("requestRecovery").hidden ? "request" : "code");
});
el("closeRecovery").addEventListener("click", closeRecovery);
el("passwordRecovery").addEventListener("cancel", event => {
  event.preventDefault();
  closeRecovery();
});
el("requestRecovery").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const control = form.querySelector('button[type="submit"]');
  const feedback = el("recoveryStatus");
  control.disabled = true;
  feedback.textContent = "Requesting a reset link…";
  delete feedback.dataset.tone;
  const isCurrent = () => el("passwordRecovery").open && !form.hidden;
  try {
    await postJson("auth/request-password-recovery", {login:form.elements.login.value});
    if (isCurrent()) {
      feedback.textContent = "If the account has a registered email address, a reset link will be sent.";
      feedback.dataset.tone = "success";
    }
  } catch (error) {
    if (isCurrent()) {
      feedback.textContent = error.status === 429 ? "Too many requests. Wait and try again." :
        error.status === 422 ? "Enter a valid username or email address." : "Could not request a reset link. Try again or use a recovery code.";
      feedback.dataset.tone = "error";
    }
  } finally {
    control.disabled = false;
  }
});
el("recoverPassword").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = new FormData(form);
  const code = emailRecoveryCode || values.get("code");
  const feedback = el("recoveryStatus");
  if (values.get("new_password") !== values.get("confirmation")) {
    feedback.textContent = "The new passwords must match.";
    feedback.dataset.tone = "error";
    return;
  }
  const control = form.querySelector('button[type="submit"]');
  resetCredentialForm(form);
  control.disabled = true;
  feedback.textContent = "Resetting password…";
  delete feedback.dataset.tone;
  try {
    await postJson("auth/recover-password", { code, new_password:values.get("new_password") });
    closeRecovery();
    await showAuthentication("Password reset. Sign in with your new password.", "success");
  } catch (error) {
    feedback.textContent = error.status === 401 ? "This reset link or recovery code is invalid or expired. Request a new one." :
      error.status === 429 ? "Too many recovery attempts. Wait and try again." :
      error.status === 422 ? "Choose a password with at least 15 characters." : error.message;
    feedback.dataset.tone = "error";
  } finally {
    control.disabled = false;
  }
});
el("refresh").addEventListener("click", () => {
  if (publicDashboard) return renderRoute();
  return refresh();
});
el("target").addEventListener("change", event => openProject(event.currentTarget.value));
el("disconnect").addEventListener("click", async event => {
  const control = event.currentTarget;
  if (authMethod === "gateway") {
    endSession();
    location.assign("/oauth2/sign_out?rd=/oauth2/sign_in");
    return;
  }
  await withPending(control, () => connected, async () => {
    try {
      await api("auth/logout", {method:"POST"});
    } catch (error) {
      if (error.status !== 401) throw error;
    }
    endSession();
    await showAuthentication("You signed out.", "success");
  });
});
el("accountButton").addEventListener("click", () => el("accountSecurity").showModal());
el("closeAccount").addEventListener("click", closeAccount);
el("accountSecurity").addEventListener("cancel", event => {
  event.preventDefault();
  closeAccount();
});
el("accountSecurity").addEventListener("close", () => {
  resetCredentialForm(el("changePassword"));
  el("accountStatus").textContent = "";
});
el("changePassword").addEventListener("submit", event => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = new FormData(form);
  const feedback = el("accountStatus");
  if (values.get("new_password") !== values.get("confirmation")) {
    feedback.textContent = "The new passwords must match.";
    feedback.dataset.tone = "error";
    return;
  }
  const control = form.querySelector("button");
  control.disabled = true;
  feedback.textContent = "Changing password…";
  delete feedback.dataset.tone;
  resetCredentialForm(form);
  postJson("auth/password", {current_password:values.get("current_password"), new_password:values.get("new_password")})
    .then(async () => {
      endSession();
      await showAuthentication("Password changed. Sign in with your new password.", "success");
    })
    .catch(error => {
      feedback.textContent = error.status === 401 ? "The current password is incorrect." : error.status === 422 ?
        "Choose a different password with at least 15 characters." : error.message;
      feedback.dataset.tone = "error";
    })
    .finally(() => { control.disabled = false; });
});
globalThis.addEventListener?.("pagehide", event => {
  if (event.persisted) endSession();
});
globalThis.addEventListener?.("pageshow", event => {
  if (event.persisted) restoreSession();
});
restoreSession();

onTargetSubmit(el("importForm"), async (form, current) => {
  const file = el("sbom").files[0], target = el("target").value;
  if (!file || !target) return;
  if (file.size > 16 * 1024 * 1024) { el("status").textContent = "Inventory exceeds the 16 MiB limit."; return; }
  await api("targets/" + target + "/inventory", {method:"POST", body:file});
  if (generation === current) await detail();
});

el("registerForm").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget, current = generation, control = form.querySelector("button");
  const input = Object.fromEntries([...new FormData(form)].filter(([, value]) => value.trim()));
  const isCurrent = () => current === generation;
  await withPending(control, isCurrent, async () => {
    const target = await postJson("targets", input);
    if (isCurrent()) { form.reset(); await refresh(target.id, "Project registered."); }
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
  table(panel, report.receipt.purl, ["Provider", "Review priority", "Maliciousness", "Matching targets", "Deployed targets", "Eligible deployed targets"], [[
    report.receipt.provider, report.policy.priority, report.policy.maliciousness,
    report.correlation.matched_targets, report.correlation.matched_deployed_targets,
    report.correlation.eligible_deployed_targets
  ]]);
  table(panel, "Current inventory matches", ["Target", "Owner", "Context", "Dependency use", "Observation", "Eligible destinations"],
    report.correlation.targets.map((target, index) => [
      target.target_id, target.owner, target.context, readable(target.applicability || target.dependency_scope || "unknown"), target.observation_id,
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

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function readable(value) {
  if (!value) return "Unknown";
  return String(value).replaceAll("_", " ").replace(/^./, first => first.toUpperCase());
}

function displayDate(value) {
  if (value == null) return null;
  const date = new Date(typeof value === "number" ? value * 1000 : value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString(undefined, {
    dateStyle:"medium", timeStyle:"short"
  });
}

function badge(value) {
  const key = String(value || "").toLowerCase();
  const tone = {
    critical:"critical", failed:"critical", failing:"critical", "confirmed deployment exposure":"critical",
    high:"high", degraded:"high", overdue:"high", "needs attention":"high",
    medium:"medium", due:"medium", pending:"medium", retry_wait:"medium",
    scheduled:"healthy", active:"healthy", verified:"healthy", idle:"healthy",
    delivered:"healthy", current:"healthy", ready:"healthy", "verified remediation":"healthy"
  }[key];
  const node = element("span", readable(value), "badge");
  if (tone) node.dataset.tone = tone;
  return node;
}

function facts(entries) {
  const list = element("dl", null, "fact-list");
  for (const [label, value] of entries) {
    if (value == null || value === "") continue;
    const pair = element("div");
    pair.append(element("dt", label), element("dd", String(value)));
    list.append(pair);
  }
  return list;
}

function pageLink(page, params, label, className) {
  const link = element("a", label, className);
  link.href = routeHref(page, params);
  return link;
}

function message(panel, text) {
  panel.replaceChildren(element("p", text, "empty-state"));
}

const metricGroups = [
  ["Project coverage", [
    ["projects", "Registered projects", "projects"], ["active_projects", "Actively monitored", "projects", "active"],
    ["monitored_repositories", "Monitored repositories", "projects", "active-repositories"],
    ["monitored_applications", "Monitored applications", "projects", "active-applications"],
    ["monitored_infrastructure", "Monitored infrastructure", "projects", "active-infrastructure"],
    ["attention_projects", "Requiring attention", "projects", "attention", "high"]
  ], "Monitoring is active when a project has an enabled schedule."],
  ["Technology inventory", [
    ["languages", "Languages", "technologies", "language"], ["frameworks", "Frameworks", "technologies", "framework"],
    ["technologies", "Technologies", "technologies", "technology"], ["packages", "Software packages", "technologies", "package"]
  ]],
  ["Security outcomes", [
    ["new_vulnerabilities", "New in the last 7 days", "vulnerabilities", "new", "high"],
    ["distinct_advisories", "Distinct advisories", "vulnerabilities", "advisory"],
    ["provider_matches", "Saved Grype match records", "vulnerabilities", "provider-match"],
    ["remediations", "Verified remediations", "remediation", "verified", "healthy"]
  ]]
];

function metricSection(title, specs, counts, note) {
  const section = element("section", null, "overview-section");
  section.append(element("h2", title));
  if (note) section.append(element("p", note));
  const grid = element("div", null, "metric-grid");
  for (const [key, label, page, filter, tone] of specs) {
    const count = counts[key];
    const card = count == null ? element("div", null, "metric") :
      pageLink(page, filter ? {filter} : {}, null, "metric");
    card.dataset.stat = key;
    if (tone) card.dataset.tone = tone;
    card.append(element("span", label, "metric-label"));
    if (count == null) card.append(element("span", "Unavailable", "muted"));
    else card.append(element("strong", count.toLocaleString(), "metric-value"));
    grid.append(card);
  }
  section.append(grid);
  return section;
}

function operationsHealth() {
  if (!operationsReport) {
    const pending = api("health/operations").catch(() => {
      if (operationsReport === pending) operationsReport = null;
      return null;
    });
    operationsReport = pending;
  }
  return operationsReport;
}

function renderOverviewHealth(strip, health) {
  const operations = health?.operations;
  const fallback = health === undefined ? "Loading" : "Unavailable";
  strip.replaceChildren(...[
    ["health", "Monitoring health", operations?.monitoring_status || fallback],
    ["notifications", "Notification health", operations?.notifications?.status || fallback]
  ].map(([page, label, value]) => {
    const link = pageLink(page, {}, label);
    link.append(badge(value));
    return link;
  }));
}

function renderOverview(panel, report) {
  panel.replaceChildren();
  const strip = role === "project_auditor" ? null : element("div", null, "health-strip");
  if (strip) {
    renderOverviewHealth(strip);
    panel.append(strip);
  }
  if (report.limited) panel.append(element("p", "Large or incomplete result sets may show partial counts.", "muted"));
  const counts = report.counts;
  for (const [title, metrics, note] of metricGroups) panel.append(metricSection(title, metrics, counts, note));
  const severity = element("div", null, "severity-grid");
  renderUnassessedProjects(panel, report);
  for (const [prefix, title, note] of [
    ["current", "Current findings by severity", "Each project, advisory and package is counted once at its highest recorded severity."],
    ["historical", "Historical findings by severity", "Earlier assessments count once per project, advisory and package at the highest recorded severity. The same finding may also appear under Current."]
  ]) {
    const metrics = ["critical", "high", "medium", "low", "negligible", "unknown"].map(level =>
      [prefix + "_" + level, readable(level), "vulnerabilities", prefix + "-" + level, level]);
    severity.append(metricSection(title, metrics, counts, note));
  }
  panel.append(severity);
  const recent = element("section", null, "panel");
  const heading = element("div", null, "section-heading");
  heading.append(element("h2", "Recent security activity"), pageLink("activity", {}, "View activity"));
  recent.append(heading);
  if (!report.recent_activity?.length) {
    recent.append(element("p", "No security activity has been recorded.", "muted"));
  } else {
    const list = element("ul", null, "recent-list");
    for (const row of report.recent_activity.slice(0, 6)) {
      const item = element("li"), content = element("div");
      const link = pageLink("activity", {item:row.id}, row.title);
      link.append(" ", badge(row.status));
      content.append(link);
      if (row.description) content.append(element("p", row.description));
      item.append(content);
      if (row.date) item.append(element("time", displayDate(row.date)));
      list.append(item);
    }
    recent.append(list);
  }
  panel.append(recent);
  return strip;
}

function resultLink(route, row, label) {
  if (route.page === "projects") return pageLink("projects", {target:row.target_id}, label, "data-row-link");
  const params = new URLSearchParams(route.params);
  params.set("item", row.id);
  return pageLink(route.page, params, label, "data-row-link");
}

function triageParams(row) {
  const report = row.details || {};
  if (row.kind !== "Grype provider match" && report.provider !== "grype") return null;
  if (!row.target_id || !report.evaluation) return null;
  const params = {target:row.target_id, evaluation:report.evaluation};
  if (report.severity) params.severity = report.severity;
  if (report.finding) params.finding = report.finding;
  return params;
}

function showPortfolioDetail(row, route) {
  const holder = el("resultDetail");
  const panel = element("article", null, "panel result-details");
  const header = element("div", null, "section-heading");
  const params = new URLSearchParams(route.params);
  params.delete("item");
  header.append(element("h2", row.title), pageLink(route.page, params, "Close detail"));
  panel.append(header);
  if (row.description) panel.append(element("p", row.description));
  const detail = row.details || {};
  const decision = detail.decision;
  if (decision) {
    panel.append(facts([
      ["Required action", decision.action],
      ["Priority", /^p[01]$/.test(decision.priority) ? decision.priority.toUpperCase() : readable(decision.priority)],
      ["Reason", decision.reason],
      ["Matched policy rule", decision.matched_rule],
      ["Possible higher priority", decision.possible_higher_priority?.toUpperCase()],
      ["Reachability evidence", readable(decision.reachability_status)],
      ["Reachability record", decision.reachability_evidence_id],
      ["Applicability conflict", decision.applicability_conflict]
    ]));
  }
  if (detail.current && detail.assessment_current === false) {
    panel.append(element("p", "Earlier assessment. Review the latest scan coverage before changing this finding.", "muted"));
  }
  panel.append(facts([
    ["Type", readable(row.kind)], ["Status", readable(row.status)],
    ["Project", row.target_name], ["Recorded", displayDate(row.date)],
    ["First matching scan", detail.first_seen && displayDate(detail.first_seen)],
    ["Last matching scan", detail.last_seen && displayDate(detail.last_seen)],
    ["Last matching assessment", detail.last_evaluated_at && displayDate(detail.last_evaluated_at)],
    ["Provider", detail.provider], ["Package", detail.purl || detail.package], ["Version", detail.version],
    ["Severity", detail.severity && readable(detail.severity)],
    ["Provider state", detail.state && readable(detail.state)],
    ["Period", typeof detail.current === "boolean" ? (detail.current ? "Current" : "Historical") : null],
    ["Inventory context", detail.context && readable(detail.context)],
    ["Dependency scope", detail.dependency_scope && readable(detail.dependency_scope)],
    ["Dependency use", detail.applicability && detail.applicability !== detail.dependency_scope
      ? readable(detail.applicability) : null],
    ["Exposure", detail.exposure && detail.exposure !== row.status ? readable(detail.exposure) : null],
    ["Advisory", detail.advisory || detail.advisory_id],
    [row.kind === "Tracked occurrence" ? "Provider-reported fixed version" : "Fixed version",
      detail.fixed_version], ["Evaluation", detail.evaluation]
  ]));
  const actions = element("div", null, "detail-actions");
  if (row.target_id) actions.append(pageLink("projects", {target:row.target_id}, "Open project", "control-link"));
  const triage = ["vulnerabilities", "evidence"].includes(route.page) ? triageParams(row) : null;
  if (triage) actions.append(pageLink("vulnerabilities", triage, "Review scanner evidence", "control-link"));
  if (route.page === "evidence" && row.target_id) {
    actions.append(pageLink("vulnerabilities", {target:row.target_id}, "Project vulnerabilities", "control-link"));
  }
  if (actions.childElementCount) panel.append(actions);
  if (["vulnerabilities", "evidence"].includes(route.page) && row.target_id) showSavedEvidence(panel, row);
  if (route.page === "vulnerabilities" && row.target_id && detail.occurrence) {
    showOccurrenceHistory(panel, row.target_id, detail.occurrence);
  }
  if (row.kind === "Remediation" && role !== "project_auditor" && row.target_id && detail.occurrence) {
    showVerificationHistory(panel, row.target_id, detail.occurrence);
  }
  evidence(panel, "Technical record", detail);
  holder.replaceChildren(panel);
  header.querySelector("h2").tabIndex = -1;
  header.querySelector("h2").focus({preventScroll:true});
  holder.scrollIntoView({block:"start"});
}

function showOccurrenceHistory(panel, target, occurrence) {
  const records = element("section");
  const current = generation;
  panel.append(records);
  async function readPage(after) {
    const query = new URLSearchParams({occurrence, after});
    const report = await api("targets/" + target + "/lifecycle?" + query);
    if (current !== generation) return;
    records.replaceChildren();
    if (report.states.length) {
      table(records, "Finding state history", ["Recorded", "State", "Evaluation", "Record"],
        report.states.map(record => [displayDate(record.evaluated_at), badge(record.state),
          "#" + record.evaluation_id, record.baseline ? "State at upgrade" : "State change"]));
    } else {
      records.append(element("p", "No finding state history has been recorded.", "muted"));
    }
    if (after) button(records, "First state records", () => readPage(0));
    if (report.next_after) button(records, "More state records", () => readPage(report.next_after));
  }
  button(records, "View finding state history", () => readPage(0));
}

function showVerificationHistory(panel, target, occurrence, open = false) {
  const records = element("section");
  const current = generation;
  panel.append(records);
  async function readPage(after) {
    const report = await api("targets/" + target + "/remediations/" + occurrence + "?after=" + after);
    if (current !== generation) return;
    records.replaceChildren();
    table(records, "Verification history", ["Verified on", "Fixed packages", "Verification scan", "Status"],
      report.remediations.map(record => [
        displayDate(record.resolved_at), record.fixed_purls?.join(", ") || "—",
        record.fixed_scan_id ? "#" + record.fixed_scan_id : "—",
        badge(record.reopened_evaluation_id ? "Reopened after verification" : "Verified remediation")
      ]));
    if (report.next_after) button(records, "More verification history", () => readPage(report.next_after));
  }
  if (open) return readPage(0);
  button(records, "View verification history", () => readPage(0));
}

function showSavedEvidence(panel, row, open = false) {
  const details = row.details || {};
  const kind = details.evaluation ? "evaluation" : details.observation ? "inventory" : null;
  if (!kind) return;
  const record = kind === "evaluation" ? details.evaluation : details.observation;
  const records = element("section");
  panel.append(records);
  const current = generation;
  async function readPage(page) {
    const query = new URLSearchParams({target:row.target_id, page});
    const report = await api("portfolio/evidence/" + kind + "/" + record + "?" + query);
    if (current !== generation) return;
    records.replaceChildren();
    if (report.description) records.append(element("p", report.description, "muted"));
    if (kind === "evaluation") {
      if (report.details.coverage) evidence(records, "Matching coverage", report.details.coverage);
      else records.append(element("p", "This evaluation has no recorded coverage details.", "muted"));
    }
    table(records, kind === "inventory" ? "Saved inventory components" : "Saved evaluation records",
      ["Record", "Type", "Status", "Evidence"], report.rows.map(entry => {
        const title = element("div", entry.title);
        if (entry.description) title.append(element("small", entry.description, "cell-description"));
        const raw = element("div");
        evidence(raw, "Details", entry.details);
        return [title, readable(entry.kind), badge(entry.status), raw];
      }));
    if (report.pages > 1) {
      const controls = element("div", null, "pagination");
      if (report.page > 1) button(controls, "Previous evidence page", () => readPage(report.page - 1));
      controls.append(element("span", "Page " + report.page + " of " + report.pages));
      if (report.page < report.pages) button(controls, "Next evidence page", () => readPage(report.page + 1));
      records.append(controls);
    }
  }
  if (open) return readPage(1);
  button(records, kind === "inventory" ? "View recorded components" : "View saved evaluation", () => readPage(1));
}

function renderFilters(route, filters) {
  const form = element("form"), searchLabel = element("label", "Search");
  form.setAttribute("role", "search");
  const search = element("input");
  search.id = "portfolioSearch";
  search.type = "search";
  search.maxLength = 120;
  search.placeholder = "Search " + pages[route.page][0].toLowerCase();
  search.value = route.params.get("q") || "";
  searchLabel.append(search);
  form.append(searchLabel);
  const filter = element("select"), target = element("select");
  filter.id = "portfolioFilter";
  filter.append(new Option("All records", ""));
  for (const {value, label} of filters) filter.append(new Option(label, value));
  filter.value = route.params.get("filter") || "";
  const filterLabel = element("label", "Filter");
  filterLabel.append(filter);
  form.append(filterLabel);
  target.id = "portfolioTarget";
  if (route.page !== "projects" && sessionTargets.length) {
    target.append(new Option("All accessible projects", ""), ...targetOptions());
    target.value = route.target || "";
    const targetLabel = element("label", "Project");
    targetLabel.append(target);
    form.append(targetLabel);
  }
  form.append(element("button", "Apply filters"));
  const applyFilters = () => {
    const params = {};
    if (search.value.trim()) params.q = search.value.trim();
    if (filter.value) params.filter = filter.value;
    if (target.value) params.target = target.value;
    location.hash = routeHref(route.page, params);
  };
  form.addEventListener("submit", event => { event.preventDefault(); applyFilters(); });
  filter.addEventListener("change", applyFilters);
  target.addEventListener("change", applyFilters);
  el("portfolioFilters").replaceChildren(form);
}

function renderPortfolio(route, report) {
  const panel = el("portfolioData");
  renderFilters(route, report.filters || []);
  panel.replaceChildren();
  if (report.limited) panel.append(element("p", "Large or incomplete result sets may show partial counts.", "muted"));
  renderUnassessedProjects(panel, report);
  if (!report.rows.length) {
    const activeFilter = route.params.has("q") || route.params.has("filter") || route.params.has("target");
    const empty = element("p", activeFilter ? "No records match these filters." : "No records have been saved in this view.", "empty-state");
    panel.append(empty);
    return;
  }
  panel.append(element("p", new Intl.NumberFormat().format(report.total) + " records", "list-meta"));
  const vulnerabilityList = route.page === "vulnerabilities";
  const projectList = route.page === "projects";
  if (projectList && role === "project_auditor") {
    for (const row of report.rows) cacheScopedProject(row);
    el("target").replaceChildren(...targetOptions());
  }
  const columns = projectList ? ["Project", "Category", "Monitoring", "Registered"] :
    vulnerabilityList ? ["Advisory or provider match", "Project", "Severity", "Record type", "Status and exposure", "Recorded"] :
    ["Name", "Project", "Type", "Status", "Recorded"];
  const rows = report.rows.map(row => {
    const title = element("div");
    title.append(resultLink(route, row, row.title));
    if (row.description) title.append(element("small", row.description, "cell-description"));
    const project = row.target_id && row.target_name ?
      pageLink("projects", {target:row.target_id}, row.target_name) : "—";
    const date = displayDate(row.date) || "—";
    if (projectList) return [title, readable(row.kind), badge(row.status), date];
    if (vulnerabilityList) return [title, project, badge(row.details?.severity), readable(row.kind), badge(row.status), date];
    return [title, project, readable(row.kind), badge(row.status), date];
  });
  table(panel, null, columns, rows);
  if (report.pages > 1) {
    const controls = element("nav", null, "pagination");
    controls.setAttribute("aria-label", "Search result pages");
    const pageControl = (label, page) => {
      const params = new URLSearchParams(route.params);
      params.delete("item");
      params.set("page", page);
      return pageLink(route.page, params, label, "control-link");
    };
    if (report.page > 1) controls.append(pageControl("Previous", report.page - 1));
    controls.append(element("span", "Page " + report.page + " of " + report.pages));
    if (report.page < report.pages) controls.append(pageControl("Next", report.page + 1));
    panel.append(controls);
  }
  if (route.params.has("item")) {
    const selected = report.rows.find(row => String(row.id) === route.params.get("item"));
    if (selected) showPortfolioDetail(selected, route);
    else el("resultDetail").append(element("p", "That record is no longer on this page. Search for it to view the latest detail.", "empty-state"));
  }
}

function renderUnassessedProjects(panel, report) {
  const count = report.unassessed_projects;
  if (count > 0) {
    const label = count === 1 ? "project has" : "projects have";
    panel.append(element("p", count.toLocaleString() + " " + label + " no current advisory evaluation for the selected inventory.", "muted"));
  }
}

function projectedFilters(route) {
  const params = new URLSearchParams();
  for (const name of ["q", "filter", "target", "page"]) {
    const value = route.params.get(name);
    if (value && (name !== "target" || positiveId(value))) params.set(name, value);
  }
  return params;
}

function renderAudit(panel) {
  async function fetchPage(after, control) {
    const report = await api("audit?after=" + after);
    if (!control.isConnected) return;
    control.remove();
    const rows = report.events.map(event => [displayDate(event.started_at), event.principal,
      event.request_method + " " + event.route_template, event.resource_ids,
      String(event.http_status ?? "Outcome pending")]);
    table(panel, "API mutation history", ["Started", "Principal", "Request", "Resource IDs", "HTTP status"], rows);
    if (report.next_after) button(panel, "More audit events", next => fetchPage(report.next_after, next));
  }
  button(panel, "View audit history", control => fetchPage(0, control));
}

function renderAccess(panel) {
  button(panel, "View access grants", async control => {
    const grants = await api("access");
    if (!control.isConnected) return;
    evidence(panel, "Project and team access", grants);
    control.remove();
  });
}

let deliveryRequest = 0;
async function showNotificationProject() {
  const current = generation, request = ++deliveryRequest;
  const panel = el("deliveryPanel"), target = el("deliveryTarget").value;
  const isCurrent = () => current === generation && request === deliveryRequest;
  if (!target) { message(panel, "Register a project to view evaluation deliveries."); return; }
  message(panel, "Loading deliveries…");
  try {
    const life = await api("targets/" + target + "/lifecycle?report=false");
    if (!isCurrent()) return;
    if (life.evaluation) await evaluationDeliveries(panel, life.evaluation.id, isCurrent);
    else message(panel, "This project has no saved evaluation.");
  } catch (error) { if (isCurrent()) message(panel, error.message); }
}

function closeNavigation() {
  el("workspace").dataset.navOpen = "false";
  el("toggleNavigation").setAttribute("aria-expanded", "false");
}

async function renderRoute(confirmation) {
  const current = ++generation;
  setStatus("");
  const route = readRoute();
  const {page, target, triage} = route;
  const [title, group, description] = pages[page];
  const limited = role === "project_auditor", isSystem = group === "System";
  const projectView = page === "projects" && positiveId(target);
  const portfolioView = page !== "overview" && !isSystem && !projectView && !triage;
  el("pageHeading").textContent = title;
  el("pageGroup").textContent = group;
  el("breadcrumb").textContent = title;
  el("pageDescription").textContent = description;
  document.title = title + " | A.S.E.";
  for (const anchor of el("sidebar").querySelectorAll("a[data-page]")) {
    const name = anchor.dataset.page;
    anchor.hidden = (limited && pages[name][1] === "System") || (publicDashboard && name !== "projects");
    if (name === page) anchor.setAttribute("aria-current", "page");
    else anchor.removeAttribute("aria-current");
  }
  const view = triage ? routeHref(page, triage) : projectView ? routeHref(page, {target}) : page;
  if (shownView !== view) {
    if (shownView) el("pageHeading").focus({preventScroll:true});
    globalThis.scrollTo(0, 0);
  }
  shownView = view;
  closeNavigation();
  linkedTriage = triage;
  el("overviewContent").hidden = page !== "overview";
  el("portfolioContent").hidden = !portfolioView;
  el("projectRegistration").hidden = page !== "projects" || projectView || role !== "operator";
  el("projectDetail").hidden = !projectView && !triage;
  el("behaviorControls").hidden = page !== "evidence" || limited;
  el("systemExtras").hidden = !isSystem || limited;
  el("configurationExtras").hidden = page !== "configuration";
  el("notificationExtras").hidden = page !== "notifications";
  el("health").hidden = page !== "health";
  for (const id of ["portfolioData","portfolioFilters","resultDetail","systemPage","health"]) el(id).replaceChildren();
  if (limited && isSystem) {
    setStatus("This session does not include system access.", "error");
    return;
  }
  try {
    if (page === "overview") {
      const panel = el("overviewContent");
      message(panel, "Loading overview…");
      const report = await api("portfolio/overview");
      if (current !== generation) return;
      const strip = renderOverview(panel, report);
      if (strip) {
        const health = await operationsHealth();
        if (current === generation) renderOverviewHealth(strip, health);
      }
    } else if (projectView || triage) {
      if (targetRequest && !sessionTargets.some(row => String(row.id) === target)) targetRequest = undefined;
      await loadTargets(current);
      if (current !== generation) return;
      const toolbar = el("projectDetail").querySelector(".detail-toolbar");
      const link = toolbar.querySelector("a");
      link.textContent = triage ? "All vulnerabilities" : "All projects";
      link.href = routeHref(triage ? "vulnerabilities" : "projects");
      toolbar.querySelector("label").hidden = Boolean(triage);
      el("target").value = target;
      if (!el("target").value) {
        el("projectDetail").hidden = true;
        setStatus("This session cannot open the linked project.", "error");
        return;
      }
      await detail(confirmation);
    } else if (portfolioView) {
      const panel = el("portfolioData");
      if (publicDashboard) {
        table(panel, "Projects", ["Project"], sessionTargets.map(project => [
          pageLink("projects", {target:project.id}, project.name),
        ]));
        return;
      }
      const evaluation = route.params.get("evaluation");
      const occurrence = route.params.get("occurrence");
      const behavior = route.params.get("behavior");
      if (page === "evidence" && positiveId(target) && positiveId(evaluation)) {
        panel.append(pageLink("evidence", {}, "All evidence", "control-link"));
        await showSavedEvidence(panel, {target_id:target, details:{evaluation}}, true);
        return;
      }
      if (page === "evidence" && positiveId(behavior)) {
        panel.append(pageLink("evidence", {}, "All evidence", "control-link"));
        if (limited) {
          setStatus("This session cannot open the linked package review.", "error");
          return;
        }
        el("behaviorControls").open = true;
        await showBehavior(behavior);
        return;
      }
      if (page === "remediation" && positiveId(target) && positiveId(occurrence)) {
        panel.append(pageLink("remediation", {}, "All remediations", "control-link"));
        await showVerificationHistory(panel, target, occurrence, true);
        return;
      }
      message(panel, "Loading " + title.toLowerCase() + "…");
      const [report] = await Promise.all([
        api("portfolio/" + page + "?" + projectedFilters(route)),
        page !== "projects" ? loadTargets(current) : null
      ]);
      if (current !== generation) return;
      renderPortfolio(route, report);
      if (page === "activity" && !limited) renderAudit(panel);
      if (confirmation) setStatus(confirmation, "success");
    } else if (isSystem) {
      const mount = el("systemPage");
      const view = element("div");
      mount.append(view);
      const system = globalThis.ASESystem;
      if (system) {
        const usesProfile = page === "configuration" || page === "notifications";
        const [health] = await Promise.all([
          page === "notifications" ? operationsHealth() : null,
          usesProfile ? loadTargets(current) : null,
          usesProfile ? loadProfile(current) : null
        ]);
        if (current !== generation) return;
        await system.render(view, page, {
          api, postJson, role, table, evidence, button, health, targets:sessionTargets,
          refreshProfile:settings => { if (current === generation) showProfile(settings); },
          openProject:target => { if (current === generation) openProject(target); }
        });
      }
      if (current !== generation) return;
      if (page === "health") renderAccess(el("health"));
      if (page === "notifications") {
        if (positiveId(target)) el("deliveryTarget").value = target;
        await showNotificationProject();
      }
    }
  } catch (error) {
    if (current !== generation) return;
    const panel = page === "overview" ? el("overviewContent") : portfolioView ? el("portfolioData") : null;
    if (panel) {
      message(panel, error.message);
      const retry = element("div", null, "detail-actions");
      button(retry, "Try again", () => renderRoute());
      if (portfolioView) retry.append(pageLink(page, {}, "Clear filters", "control-link"));
      panel.append(retry);
    } else setStatus(error.message, "error");
  }
}

globalThis.addEventListener?.("hashchange", async () => {
  if (!(await openRecoveryLink()) && connected) renderRoute();
});
globalThis.addEventListener?.("keydown", event => {
  if (event.key === "Escape" && el("workspace").dataset.navOpen === "true") {
    closeNavigation();
    el("toggleNavigation").focus();
  }
});
el("sidebar").addEventListener("click", event => {
  const link = event.target.closest("a[data-page]");
  if (!link) return;
  if (el("workspace").dataset.navOpen === "true" && link.hash === location.hash) {
    el("toggleNavigation").focus();
  }
  closeNavigation();
});
el("toggleNavigation").addEventListener("click", event => {
  const open = el("workspace").dataset.navOpen !== "true";
  el("workspace").dataset.navOpen = String(open);
  event.currentTarget.setAttribute("aria-expanded", String(open));
  if (open) (el("sidebar").querySelector("[aria-current='page']:not([hidden])") || el("sidebar").querySelector("nav a")).focus();
});
el("deliveryTarget").addEventListener("change", showNotificationProject);
