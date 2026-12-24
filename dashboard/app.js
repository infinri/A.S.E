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
  overview: ["Security overview", "Portfolio", "Find what needs attention across the projects you can access."],
  projects: ["Projects", "Monitoring", "Review assessment health, security findings and monitoring settings across your projects."],
  technologies: ["Technologies", "Monitoring", "Explore the languages, frameworks and software packages recorded for each project."],
  vulnerabilities: ["Vulnerabilities", "Monitoring", "Review reported severity, saved action priorities and evidence of deployment exposure."],
  evidence: ["Evidence", "Monitoring", "See what software was recorded, how it was checked and what evidence was saved."],
  remediation: ["Remediation", "Monitoring", "Review affected software, check available updates, and track verification and reopening."],
  activity: ["Activity", "Monitoring", "Review recorded security changes, assessments, inventory updates and administrative requests."],
  configuration: ["Configuration", "System", "Review service settings, access grants, risk policies and worker permissions."],
  integrations: ["Integrations", "System", "Connect repositories and configure destinations for security notifications."],
  notifications: ["Notifications", "System", "Review delivery outcomes and choose where each project owner’s alerts go."],
  health: ["System Health", "System", "Check what is working and what needs attention across the service and its projects."]
};
const roleNames = {operator:"Operator", auditor:"Instance auditor", project_auditor:"Project auditor"};
let linkedTriage = null;
let technologyRequest, vulnerabilityRequest, evidenceRequest, activityRequest, remediationRequest, systemRequest, evidenceListReturn;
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

let behaviorDetailRequest = 0;
async function api(path, options = {}) {
  const {responseType, ...requestOptions} = options;
  const requestCsrf = csrfToken;
  const headers = {...options.headers};
  if (requestCsrf && options.method && !["GET", "HEAD"].includes(options.method)) headers["X-ASE-CSRF"] = requestCsrf;
  const redirect = path.startsWith("auth/") && options.method === "POST" ? "error" : options.redirect;
  const prefix = publicDashboard && !path.startsWith("auth/") ? "/view-api/" : "/api/";
  const request = () => fetch(prefix + path, {...requestOptions, headers, redirect, credentials: "same-origin"});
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
  return responseType === "blob" ? response.blob() : response.json();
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
function evidence(container, label, value, render = data => element("pre", JSON.stringify(data, null, 2))) {
  const details = element("details", null, "technical-evidence");
  details.append(element("summary", label));
  const status = element("p", null, "muted");
  status.setAttribute("role", "status");
  let pending = false;
  async function show() {
    if (!details.open || pending) return;
    const current = generation;
    pending = true;
    if (typeof value === "function") {
      status.textContent = "Loading evidence…";
      details.append(status);
    }
    try {
      const data = typeof value === "function" ? await value() : value;
      if (current !== generation || !details.isConnected) return;
      const preview = render(data);
      if (preview.tagName === "PRE") preview.tabIndex = 0;
      status.remove();
      details.append(preview);
      details.removeEventListener("toggle", show);
    } catch (error) {
      if (current === generation && details.isConnected) {
        status.textContent = error.message + " Close and reopen to retry.";
      }
    } finally {
      pending = false;
    }
  }
  details.addEventListener("toggle", show);
  container.append(details);
  return details;
}
function table(container, heading, columns, rows, {label, stacked = false, emptyMessage = "No records in this view."} = {}) {
  if (heading) container.append(element("h3", heading));
  if (!rows.length) {
    container.append(element("p", emptyMessage, "empty-state")); return;
  }
  const table = document.createElement("table"), header = table.createTHead().insertRow();
  for (const label of columns) { const cell = document.createElement("th"); cell.scope = "col"; cell.textContent = label; header.append(cell); }
  const body = table.createTBody();
  function append(values) {
    for (const cells of values) {
      const row = body.insertRow();
      if (stacked) row.setAttribute("role", "row");
      for (const [index, value] of cells.entries()) {
        const cell = row.insertCell();
        if (stacked) {
          cell.setAttribute("role", "cell");
          const caption = element("span", columns[index], "mobile-column-label");
          caption.setAttribute("aria-hidden", "true");
          cell.append(caption, element("div", null, "mobile-column-value"));
          cell.lastElementChild.append(value ?? "Unknown");
        } else {
          cell.append(value ?? "Unknown");
        }
      }
    }
  }
  const wrap = document.createElement("div");
  wrap.className = stacked ? "scroll stacked-table" : "scroll";
  wrap.tabIndex = 0;
  if (stacked) {
    table.setAttribute("role", "table");
    table.tHead.setAttribute("role", "rowgroup");
    body.setAttribute("role", "rowgroup");
    header.setAttribute("role", "row");
    for (const cell of header.cells) cell.setAttribute("role", "columnheader");
  }
  wrap.setAttribute("role", "region");
  wrap.setAttribute("aria-label", heading || label || "Search results");
  append(rows);
  wrap.append(table); container.append(wrap);
  return {append, body, wrap};
}
function exceptionForm(container, row, target, afterChange = detail) {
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
    const receipt = await postJson(path, input);
    if (current !== generation) return;
    row.active_exception_id = active ? null : receipt.id;
    if (form.isConnected) await afterChange();
  });
}
function projectRecordPages(container, heading, columns, records, row, emptyMessage) {
  const panel = element("section", null, "project-records");
  container.append(panel);
  const limit = 25;
  let offset = 0;
  function render() {
    panel.replaceChildren();
    table(panel, heading, columns, records.slice(offset, offset + limit).map(row), {stacked:true, emptyMessage});
    if (records.length <= limit) return;
    const controls = element("div", null, "pagination");
    const status = element("span", (offset + 1) + "–" + Math.min(offset + limit, records.length) +
      " of " + records.length.toLocaleString());
    status.setAttribute("role", "status");
    const move = amount => {
      offset += amount;
      render();
      panel.querySelector(".scroll")?.focus({preventScroll:true});
    };
    const previous = button(controls, "Previous", () => move(-limit));
    previous.disabled = offset === 0;
    controls.append(status);
    const next = button(controls, "Next", () => move(limit));
    next.disabled = offset + limit >= records.length;
    panel.append(controls);
  }
  render();
}

function dependencyGraph(container, target, snapshot, current, initial, signal) {
  const panel = element("section", null, "project-records");
  container.append(panel);
  const content = element("div"), status = element("p", null, "muted");
  status.setAttribute("role", "status");
  panel.append(status, content);
  let pending = false;
  async function draw(parameters, previous = []) {
    if (pending) return;
    pending = true;
    content.setAttribute("aria-busy", "true");
    status.textContent = "Loading dependency references…";
    try {
      const data = await api("targets/" + target + "/graph?" + new URLSearchParams(parameters), {signal});
      if (current !== generation || !panel.isConnected) return;
      content.replaceChildren();
      if (data.snapshot.id !== snapshot.id || data.snapshot.provenance.id !== snapshot.provenance.id) {
        status.textContent = "The selected inventory changed. Reload the project to inspect its dependency graph.";
        return;
      }
      status.textContent = "";
      const graph = data.graph, summary = graph.summary;
      content.append(element("h3", "Dependency graph"), element("p",
        summary.references.toLocaleString() + " references, " + summary.dependency_edges.toLocaleString() +
        " declared dependencies, " + summary.cyclic_groups.toLocaleString() + " cycle groups. Runtime reachability is unknown."));
      if (!summary.relationship_data_present || summary.unresolved_references || summary.components_without_reference ||
          summary.missing_outgoing_declarations || summary.unmapped_dependency_relationships) {
        content.append(facts([
          ["Dependency data", summary.relationship_data_present ? "Recorded" : "Unavailable"],
          ["Components without a reference", summary.components_without_reference],
          ["References without definitions", summary.unresolved_references],
          ["References without dependency declarations", summary.missing_outgoing_declarations],
          ["Unmapped relationships", summary.unmapped_dependency_relationships]
        ]));
      }
      const direct = graph.nodes.map(() => []);
      for (const [from,to] of graph.edges) direct[from].push(graph.nodes[to].reference);
      const rows = graph.nodes.map((node,index) => {
        const actions = element("span");
        for (const direction of ["dependencies","dependents"]) {
          button(actions, direction === "dependencies" ? "Dependencies" : "Dependents",
            () => draw({root:node.reference,direction}));
        }
        const route = node.path?.map(index => graph.nodes[index].reference).join(" → ");
        return [node.reference, [node.name ?? node.kind, node.version].filter(Boolean).join(" "),
          direct[index].join(", "), route ?? "", node.cycle_group ?? "", actions];
      });
      table(content, parameters.root ? "Paths from " + parameters.root + " (" + parameters.direction + ")" : "References",
        ["Reference","Component","Dependencies in view","Path","Cycle group","Explore"], rows, {stacked:true});
      if (graph.depth_limited || graph.node_limited || graph.edges_truncated) {
        content.append(element("p", "The display reached a graph limit. Select another reference to continue exploring.", "muted"));
      }
      if (parameters.root) button(content, "Graph overview", () => draw({}));
      if (previous.length) button(content, "Previous references", () => draw(previous.at(-1), previous.slice(0, -1)));
      if (graph.next_after) button(content, "Next references", () => draw({after:graph.next_after}, [...previous, parameters]));
    } catch (error) {
      if (current === generation && panel.isConnected) status.textContent = error.message;
    } finally {
      content.removeAttribute("aria-busy");
      pending = false;
    }
  }
  if (initial) return draw(initial);
  button(content, "Explore dependency graph", () => draw({}));
}

function componentEvidence(component) {
  const details = element("details"), summary = element("summary", "Component details");
  details.append(summary);
  details.addEventListener("toggle", () => {
    const methods = component.identification_evidence || [];
    details.append(facts([
      ["Package identity", component.purl],
      ["Component reference", component.bom_ref],
      ["Parent reference", component.parent_ref],
      ["Dependency scope", component.lockfile?.scope || component.scope],
      ["Lockfile", component.lockfile?.path],
      ["Installed at", component.lockfile?.installed_path],
      ["Recorded locations", component.syft_evidence?.filter(property =>
        /^syft:location:.*:(path|virtualPath)$/.test(property.name)).map(property => property.value).join(", ")],
      ["Identification", methods.map(item =>
        [readable(item.field), item.concluded_value, item.methods?.map(method => readable(method.technique)).join(", ")]
          .filter(Boolean).join(" · ")).join("; ")],
      ["Coverage", component.coverage_warning]
    ]));
    evidence(details, "Advanced component evidence", component);
  }, {once:true});
  return details;
}

function renderInventory(container, target, inventory, current) {
  if (!inventory) {
    container.append(element("p", "This project has no saved software inventory.", "muted"));
    return;
  }
  const {components, subject, binary_identification:binary} = inventory.inventory;
  projectRecordPages(container, "Software inventory (" + components.length.toLocaleString() + " components)",
    ["Component","Version","Coverage","Evidence"], subject ? [subject, ...components] : components,
    c => [c.name, c.version, c.coverage_warning || (c.purl ? "Package identified" : "Identifier missing"), componentEvidence(c)],
    "The selected inventory contains no component records.");
  if (binary) evidence(container, "Advanced binary signature evidence", binary);
  dependencyGraph(container, target, inventory.snapshot, current);
}

function renderProjectEvidence(container, target, current) {
  const comparison = element("section", null, "panel");
  comparison.append(element("h3", "Provider comparison"));
  container.append(comparison);
  button(comparison, "Compare provider evidence", async control => {
    const report = await api("targets/" + target + "/correlation");
    if (current !== generation || !comparison.isConnected) return;
    control.remove();
    comparison.append(facts([
      ["Result", report.status === "compared" ? "Compared scans for the selected inventory" : "Two current provider reports are needed"],
      ...[["OSV", report.scans.osv], ["Grype", report.scans.grype]].map(([name, scan]) =>
        [name, scan ? [scan.current ? "Selected inventory" : "Earlier inventory", displayDate(scan.completed_at)].filter(Boolean).join(" · ") : "No saved scan"]),
      ["OSV coverage", report.coverage?.osv?.status && readable(report.coverage.osv.status)],
      ["OSV findings without a shared match", report.comparison?.unmatched_finding_indexes.osv.length],
      ["Grype findings without a shared match", report.comparison?.unmatched_finding_indexes.grype.length]
    ]));
    const compared = report.comparison;
    if (compared) {
      projectRecordPages(comparison, "Shared advisory matches", ["Software","Advisory","OSV records","Grype records"],
        compared.correlations, row => [packageLabel(row.purl), row.shared_advisory_id, String(row.finding_indexes.osv.length),
          String(row.finding_indexes.grype.length)], "No shared advisory matches were recorded.");
      if (compared.differences?.length) {
        const display = value => Array.isArray(value) ? value.join(", ") : readable(value);
        projectRecordPages(comparison, "Differences to review", ["Software","Advisory","Difference","OSV","Grype"],
          compared.differences, row => [packageLabel(row.purl), row.shared_advisory_id, readable(row.field), display(row.osv), display(row.grype)]);
      }
    }
    evidence(comparison, "Advanced provider records", report);
  });

  const history = element("section", null, "panel project-records");
  const policyResults = element("div");
  history.append(element("h3", "Business policy decisions"), policyResults);
  container.append(history);
  let pending = false;
  async function policyHistory(after, previous = []) {
    if (pending) return;
    pending = true;
    policyResults.setAttribute("aria-busy", "true");
    try {
      const report = await api("targets/" + target + "/risk-history?after=" + after);
      if (current !== generation || !history.isConnected) return;
      policyResults.replaceChildren();
      const reviews = element("div");
      table(policyResults, null, ["Assessment","Recorded","Advisories reviewed","Decisions"],
        report.evaluations.map(saved => {
          const action = element("span");
          if (saved.reviews.length) button(action, "Review decisions", () => {
            reviews.replaceChildren();
            projectRecordPages(reviews, "Decisions for assessment " + saved.evaluation,
              ["Advisory","Scope","Priority","Reason","Evidence"],
              saved.reviews.flatMap(row => [
                ...(row.business_policy ? [{advisory:row.advisory, assessment:row.assessment, policy:row.business_policy}] : []),
                ...Object.entries(row.package_policies || {}).map(([purl, policy]) =>
                  ({advisory:row.advisory, purl, assessment:policy.assessment, policy:policy.business_policy || policy}))
              ]),
              row => {
                const raw = element("div");
                evidence(raw, "Technical policy record", row.policy);
                return [row.advisory, row.purl ? packageLabel(row.purl) : "Project", priorityLabel(row.assessment?.priority),
                  row.policy.reason || (row.assessment?.reason && priorityReason(row.assessment.reason)), raw];
              });
          });
          return [
            pageLink("evidence", {target, evaluation:saved.evaluation}, "Assessment " + saved.evaluation),
            displayDate(saved.observed_at_unix_seconds), String(saved.reviews.length), action
          ];
        }), {label:"Business policy history", stacked:true, emptyMessage:"No OSV assessments have been saved."});
      const controls = element("div", null, "pagination");
      if (previous.length) button(controls, "Previous assessments", () => policyHistory(previous.at(-1), previous.slice(0, -1)));
      if (report.next_after) button(controls, "Next assessments", () => policyHistory(report.next_after, [...previous, after]));
      if (controls.childElementCount) policyResults.append(controls);
      policyResults.append(reviews);
      evidence(policyResults, "Advanced business policy records", report);
    } finally {
      policyResults.removeAttribute("aria-busy");
      pending = false;
    }
  }
  button(policyResults, "View business policy history", () => policyHistory(0));
  evidence(container, "Advanced JSON for the latest evaluation", async () => {
    const report = await api("targets/" + target + "/lifecycle?limit=1");
    return report.evaluation;
  });
}
function reachabilityReport(target, advisory, purl, signal) {
  const query = new URLSearchParams({advisory, purl});
  return api("targets/" + target + "/" + reachabilityRoute(purl) + "?" + query, {signal});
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

function assessmentMatchPages(container, initial, load, render, current) {
  const records = element("section", null, "project-records");
  const results = element("div"), controls = element("div", null, "pagination");
  const status = element("p", null, "muted");
  status.setAttribute("role", "status");
  const cursors = [0];
  let page = 0, next, pending = false;
  const previous = button(controls, "Previous matches", () => open(page - 1, cursors[page - 1]));
  const more = button(controls, "More matches", () => open(page + 1, next));
  records.append(status, results, controls);
  container.append(records);
  function draw(data, index, cursor) {
    page = index;
    cursors[page] = cursor;
    next = data.next_after > cursor ? data.next_after : null;
    results.replaceChildren();
    render(results, data);
    previous.hidden = page === 0;
    more.hidden = next == null;
    controls.hidden = previous.hidden && more.hidden;
  }
  async function open(index, cursor) {
    if (pending || cursor == null) return;
    pending = true;
    previous.disabled = more.disabled = true;
    results.setAttribute("aria-busy", "true");
    status.textContent = "Loading matches…";
    try {
      const data = await load(cursor);
      if (current !== generation || !records.isConnected) return;
      draw(data, index, cursor);
      status.textContent = "";
      results.querySelector(".scroll")?.focus({preventScroll:true});
    } catch (error) {
      if (current === generation && records.isConnected) status.textContent = error.message;
    } finally {
      pending = false;
      previous.disabled = more.disabled = false;
      results.removeAttribute("aria-busy");
    }
  }
  draw(initial, 0, 0);
}

// Previously issued Slack URLs use the saved-evaluation grouping contract.
async function renderLegacyEvidence(container, selected, current, signal) {
  const query = new URLSearchParams({evaluation:selected.evaluation});
  if (selected.group) query.set("group", selected.group);
  else if (selected.finding) query.set("finding", selected.finding);
  else if (selected.severity === "critical") query.set("critical", "1");
  const route = "targets/" + selected.target + "/evaluation-evidence";
  const report = await api(route + "?" + query, {signal});
  if (current !== generation) return;
  projectHeading(report.project, "vulnerabilities");
  const row = report.findings[0];
  container.append(element("h2", selected.finding && row
    ? [row.package, row.version, row.advisory].join(" · ")
    : report.project + " · Saved assessment"));
  evidence(container, "Assessment reference", {evaluation:report.evaluation});
  assessmentMatchPages(container, report, after => {
    const params = new URLSearchParams(query);
    params.set("after", after);
    return api(route + "?" + params, {signal});
  }, (results, data) => table(results, "Saved matches", ["Package", "Advisory", "Severity", "Source", "Fix", "Evidence"],
    data.findings.map(item => {
      const advisory = item.advisory_url ? triageLink(item.advisory_url, "Advisory " + item.advisory) : item.advisory;
      const proof = element("div");
      const reported = item.reported?.vulnerability?.fix?.versions;
      if (reported?.length) proof.append(element("p", "Reported fixes " + reported.join(", ")));
      evidence(proof, "Recorded evidence", item);
      return [[item.package, item.version].filter(Boolean).join(" "), advisory, badge(item.severity),
        item.source, item.fix ? "Verified fix " + item.fix : "Unverified", proof];
    }), {stacked:true}), current);
}

async function renderTriage(container, selected, current, signal) {
  if (selected.legacy) return renderLegacyEvidence(container, selected, current, signal);
  const query = new URLSearchParams({evaluation:selected.evaluation});
  if (selected.severity === "all") query.set("all", "true");
  else query.set("severity", selected.severity);
  if (selected.finding) query.set("finding", selected.finding);
  if (selected.review) query.set("review", "true");
  const route = "targets/" + selected.target + "/grype-triage";
  const report = await api(route + "?" + query, {allowMissing:true, signal});
  if (current !== generation) return;
  if (!report) return renderLegacyEvidence(container, selected, current, signal);
  projectHeading(report.project, "vulnerabilities");
  const title = document.createElement("h2");
  title.textContent = report.project + " · Grype assessment";
  const readout = document.createElement("p");
  const level = report.severity;
  const count = selected.review ? report.match_count :
    level ? report.counts[level] : Object.values(report.counts).reduce((sum, value) => sum + value, 0);
  readout.textContent = count.toLocaleString() + (level ? " " + level : "") + " recorded " +
    (count === 1 ? "match" : "matches") + (report.context ? " · " + readable(report.context) + " inventory" : "");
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
    actions.append(pageLink("vulnerabilities", review, level ? "View all " + level + " matches" : "View all matches", "control-link"));
  }
  actions.append(pageLink("projects", {target:selected.target}, "Open project overview", "control-link"));
  container.append(actions);
  evidence(container, "Assessment references", {target:report.target, evaluation:report.evaluation, scan:report.scan, observation:report.observation});
  assessmentMatchPages(container, report, after => {
    const params = new URLSearchParams(query);
    params.set("after", after);
    return api(route + "?" + params, {signal});
  }, (results, data) => {
    const rows = data.matches.map(row => {
      const advisory = row.advisory_url ? triageLink(row.advisory_url, row.advisory) : row.advisory;
      const where = document.createElement("span");
      where.append(row.locations.join(" · ") || report.source || "Location unavailable");
      if (row.source_url) where.append(" ", triageLink(row.source_url, "Source file"));
      const proof = document.createElement("div");
      const exact = routeHref("vulnerabilities", {
        target:selected.target, evaluation:selected.evaluation, severity:row.severity, finding:row.id
      });
      if (!selected.finding) {
        const link = triageLink(exact, "Open exact match");
        link.setAttribute("aria-label", "Open exact match for " + row.advisory + " in " + row.package + " " + row.installed_version);
        proof.append(link);
      }
      evidence(proof, "Recorded evidence", row);
      const fix = row.provider_conflict ? "Conflicting provider evidence. Verify the fixed version with the publisher."
        : row.fixed_version || "No verified fix in this scan.";
      return [advisory, row.package + " " + row.installed_version, badge(row.severity), priorityLabel(row.priority),
        fix, readable(row.applicability), where, proof];
    });
    table(results, selected.finding ? "Individual matches for this finding" : level ? readable(level) + " matches" : "All matches",
      ["Advisory", "Package", "Severity", "Action priority", "Verified fix", "Dependency use", "Found in", "Evidence"],
      rows, {stacked:true});
  }, current);
}

async function showFindingPlan(panel, target, row, active, signal) {
  const query = new URLSearchParams({advisory:row.advisory_id, purl:row.purl});
  const plan = await api("targets/" + target + "/remediation-plan?" + query, {signal});
  if (!active()) return;
  panel.replaceChildren();
  renderFindingPlan(panel, plan);
}

function renderFindingPlan(panel, plan, review = false) {
  const reasons = {
    no_stored_grype_scan:"This project has no saved Grype scan.",
    inventory_selection_changed:"The latest Grype scan covers an earlier inventory.",
    catalog_date_unconfirmed:"A current Grype catalog could not be confirmed.",
    package_not_in_snapshot:"The selected inventory does not contain this exact package release.",
    conflicting_provider_evidence:"The saved providers disagree about this fix.",
    no_unambiguous_supported_fix:"The saved finding does not identify a single supported repository update."
  };
  panel.append(facts([
    ["Plan status", review ? plan.status === "candidate_for_review" ? "Recommended update, pending review" :
      "Plan unavailable" : readable(plan.status)], ["Suggested version", plan.fixed_version],
    ["Compatibility", readable(plan.repository_compatibility)],
    ["Reason", plan.reason && (review ? reasons[plan.reason] : readable(plan.reason))], ["Next step", plan.action]
  ]));
  if (plan.conflict?.differences?.length) {
    const providerValue = value => Array.isArray(value) ? value.join(", ") : readable(value);
    table(panel, "Conflicting provider evidence", ["Evidence", "OSV", "Grype"], plan.conflict.differences.map(difference => [
      readable(difference.field), providerValue(difference.osv), providerValue(difference.grype),
    ]), {stacked:true});
  }
  evidence(panel, "Advanced update plan", plan);
}

async function showFindingReachability(panel, target, row, active, signal) {
  const report = await reachabilityReport(target, row.advisory_id, row.purl, signal);
  if (!active()) return;
  const finding = report.report?.function_reachability || report.function_reachability;
  panel.replaceChildren(facts([
    ["Result", readable(finding?.status)], ["Analysis scope", finding?.scope && readable(finding.scope)],
    ["Reason", finding?.reason && readable(finding.reason)]
  ]));
  evidence(panel, "Advanced reachability evidence", report);
}

function findingInvestigation(container, target, current) {
  const dialog = element("dialog", null, "investigation-dialog");
  const heading = element("h2");
  heading.id = "findingInvestigationHeading";
  dialog.setAttribute("aria-labelledby", heading.id);
  const header = element("div", null, "section-heading");
  header.append(heading);
  button(header, "Close finding", () => dialog.close());
  const summary = element("section");
  const controls = element("div", null, "detail-actions");
  const result = element("section");
  result.setAttribute("aria-live", "polite");
  dialog.append(header, summary, controls, result);
  container.append(dialog);
  let selection = 0;
  dialog.addEventListener("close", () => {
    if (!dialog.open) {
      selection++;
      result.replaceChildren();
    }
  });
  return row => {
    heading.textContent = row.advisory_id;
    summary.replaceChildren(facts([
      ["Affected software", packageLabel(row.purl)],
      ["Provider", row.provider === "grype" ? "Grype" : row.provider],
      ["Tracking state", readable(row.state)],
      ["Verification", row.remediation_status && readable(row.remediation_status)]
    ]));
    if (!publicDashboard) summary.append(pageLink("vulnerabilities",
      {target, q:row.advisory_id}, "Review severity, priority and deployment evidence", "control-link"));
    evidence(summary, "Advanced finding record", row);
    controls.replaceChildren();
    result.replaceChildren();
    function tool(label, render) {
      button(controls, label, async control => {
        const request = ++selection;
        const active = () => current === generation && dialog.open && selection === request;
        for (const item of controls.children) item.setAttribute("aria-pressed", String(item === control));
        const panel = element("div");
        result.replaceChildren(panel);
        message(panel, "Loading " + label.toLowerCase() + "…");
        try { await render(panel, active); }
        catch (error) { if (active()) message(panel, error.message); }
      }).setAttribute("aria-pressed", "false");
    }
    function records(panel, active, load, key, label, columns, cells) {
      const cursors = [0];
      let pending = false;
      async function read(page = 0, after = 0) {
        if (pending) return;
        pending = true;
        panel.setAttribute("aria-busy", "true");
        try {
          const report = await load(after);
          if (!active()) return;
          cursors[page] = after;
          panel.replaceChildren();
          table(panel, label, columns, report[key].map(cells), {stacked:true});
          evidence(panel, "Advanced " + label.toLowerCase() + " record", report);
          if (page) button(panel, "Previous " + label.toLowerCase() + " records", () => read(page - 1, cursors[page - 1]));
          if (report.next_after > after) button(panel, "More " + label.toLowerCase() + " records", () => read(page + 1, report.next_after));
        } catch (error) {
          if (active()) message(panel, error.message);
        } finally {
          pending = false;
          panel.removeAttribute("aria-busy");
        }
      }
      return read();
    }
    tool("Finding history", async panel => {
      panel.replaceChildren();
      await showOccurrenceHistory(panel, target, row.id, true);
      if (panel.isConnected && role !== "project_auditor" && !publicDashboard) {
        showVerificationHistory(panel, target, row.id);
      }
    });
    if (role !== "project_auditor" && !publicDashboard) tool("Exposure across projects", (panel, active) =>
      records(panel, active, after => api("exposure?" + new URLSearchParams({advisory:row.advisory_id, after})),
        "findings", "Project exposure", ["Project", "Package", "Evidence", "Review due"], record => {
          const match = record.occurrence;
          const project = sessionTargets.find(item => item.id === match.target_id);
          return [pageLink("projects", {target:match.target_id}, project?.name || "Project " + match.target_id),
            packageLabel(match.purl), badge(match.evidence), displayDate(record.due_at)];
        }));
    if (row.purl) tool("Plan update", (panel, active) => showFindingPlan(panel, target, row, active));
    const route = reachabilityRoute(row.purl);
    if (route) tool(route === "java-reachability" ? "Java reachability" : "Function reachability",
      (panel, active) => showFindingReachability(panel, target, row, active));
    if (role !== "project_auditor") tool("Exceptions", panel => {
      panel.replaceChildren();
      return showExceptionHistory(panel, target, row, true);
    });
    dialog.showModal();
  };
}

async function renderTrackedFindings(container, target, current) {
  const section = element("section");
  section.append(element("h2", "Tracked findings"));
  const list = element("div");
  const controls = element("div", null, "pagination");
  const status = element("p", null, "muted");
  status.setAttribute("role", "status");
  const inspect = findingInvestigation(section, target, current);
  section.append(list, controls, status);
  container.append(section);
  const cursors = [0];
  const sizes = [];
  const retainedRows = new Set();
  const retainedPages = 3;
  let view, loading = false, first = 0, last = -1;
  const previous = button(controls, "Previous findings", () => load(first - 1, true));
  const more = button(controls, "More findings", () => load(last + 1));
  previous.hidden = more.hidden = true;
  async function load(index, replace = false) {
    const after = cursors[index];
    if (loading || after == null) return;
    loading = true;
    previous.disabled = more.disabled = true;
    list.setAttribute("aria-busy", "true");
    status.textContent = "Loading findings…";
    try {
      const report = await api("targets/" + target + "/lifecycle?report=false&after=" + after);
      if (current !== generation || !section.isConnected) return;
      if (replace) {
        view?.body.replaceChildren();
        retainedRows.clear();
        sizes.length = 0;
        first = index;
      }
      const fresh = report.occurrences.filter(row => {
        if (row.id <= after || retainedRows.has(row.id)) return false;
        retainedRows.add(row.id);
        return true;
      });
      const rows = fresh.map(row => {
        const action = element("div");
        button(action, "View finding", () => inspect(row));
        return [row.advisory_id, packageLabel(row.purl), row.provider === "grype" ? "Grype" : row.provider,
          badge(row.state), action];
      });
      const oldCount = view?.body.rows.length || 0;
      if (view) view.append(rows);
      else {
        list.replaceChildren();
        view = table(list, null, ["Advisory", "Package", "Provider", "State", "Details"], rows,
          {label:"Tracked findings", stacked:true, emptyMessage:"No tracked findings have been recorded for this project."});
        view?.wrap.classList.add("tracked-findings-scroll");
      }
      if (view) {
        fresh.forEach((row, offset) => { view.body.rows[oldCount + offset].dataset.findingId = row.id; });
        sizes.push(rows.length);
        if (sizes.length > retainedPages) {
          const scrollTop = view.wrap.scrollTop, height = view.wrap.scrollHeight;
          for (let count = sizes.shift(); count > 0; count--) {
            retainedRows.delete(Number(view.body.rows[0].dataset.findingId));
            view.body.deleteRow(0);
          }
          view.wrap.scrollTop = Math.max(0, scrollTop - (height - view.wrap.scrollHeight));
          first++;
        }
        if (replace) view.wrap.scrollTop = 0;
      }
      last = index;
      const next = report.next_after > after ? report.next_after : null;
      if (cursors[index + 1] !== next) cursors.splice(index + 1, cursors.length, next);
      const focused = document.activeElement;
      previous.hidden = first === 0;
      more.hidden = next == null;
      more.textContent = "More findings";
      status.textContent = view ? "Page " + (first + 1) + (last > first ? "–" + (last + 1) : "") +
        " · " + view.body.rows.length.toLocaleString() + " findings shown" : "";
      if ((focused === previous || focused === more) && focused.hidden) view?.wrap.focus({preventScroll:true});
    } catch (error) {
      if (current !== generation || !section.isConnected) return;
      status.textContent = error.message;
      if (last < 0) {
        more.textContent = "Retry findings";
        more.hidden = false;
      }
    } finally {
      loading = false;
      previous.disabled = more.disabled = false;
      list.setAttribute("aria-busy", "false");
    }
  }
  await load(0);
}

function configureSchedule(form, target, project, schedule, savedObservation, current) {
  const fields = form.elements;
  const {refresh_inventory:refreshInventory, allow_source_lookup:sourceLookup,
    allow_advisory_lookup:advisories, rematch, scan_grype:grype} = fields;
  const remote = /^(github:|container:|git\+)/.test(project?.source || "");
  fields.every_seconds.value = schedule?.interval_seconds ?? 3600;
  refreshInventory.checked = Boolean(schedule?.refresh_inventory);
  grype.checked = Boolean(schedule?.scan_grype);
  sourceLookup.checked = remote && refreshInventory.checked;
  advisories.checked = Boolean(schedule?.evaluate_osv);
  rematch.checked = Boolean(savedObservation && schedule?.rematch_observation_id === savedObservation);
  if (schedule?.enabled === false) form.querySelector("button").textContent = "Save and resume schedule";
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
    if (!savedObservation && (!refreshInventory.checked || advisories.checked)) {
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
    if (current === generation) await refresh(target,
      schedule?.enabled === false ? "Monitoring schedule resumed." : "Monitoring schedule saved.");
  }, current);
}

const projectSections = {
  overview:"Overview", vulnerabilities:"Vulnerabilities", technologies:"Technologies",
  evidence:"Evidence", monitoring:"Monitoring", settings:"Settings"
};
const projectPortfolioSections = {
  vulnerabilities:"vulnerabilities", technologies:"technologies", evidence:"evidence",
  remediation:"vulnerabilities", activity:"monitoring"
};

function projectSection(route) {
  if (route.page !== "projects") return projectPortfolioSections[route.page];
  const section = route.params.get("section");
  if (Object.hasOwn(projectSections, section)) return section;
  return ({inventory:"technologies", schedule:"monitoring", configuration:"settings", delete:"settings"})[
    route.params.get("check")] || "overview";
}

function projectLink(target, section, label, extra = {}) {
  return pageLink("projects", {target, ...(section === "overview" ? {} : {section}), ...extra}, label, "control-link");
}

function projectHeading(name, section) {
  el("pageHeading").textContent = name;
  el("breadcrumb").textContent = name + " / " + projectSections[section];
  document.title = name + " | " + projectSections[section] + " | A.S.E.";
}

function renderProjectContext(target, section, triage) {
  const toolbar = el("projectContext").querySelector(".detail-toolbar");
  const back = toolbar.querySelector("a");
  back.textContent = triage ? "All vulnerabilities" : "All projects";
  back.href = routeHref(triage ? "vulnerabilities" : "projects");
  toolbar.querySelector("label").hidden = Boolean(triage);
  el("target").value = target;
  const project = sessionTargets.find(row => String(row.id) === target);
  projectHeading(project?.name || "Project " + target, section);
  el("pageDescription").textContent = project?.owner ? "Owner · " + project.owner : "";
  el("pageDescription").hidden = !el("pageDescription").textContent;
  const nav = el("projectNav");
  nav.hidden = Boolean(triage);
  nav.replaceChildren();
  if (triage) return;
  for (const [key, label] of Object.entries(projectSections)) {
    if (publicDashboard && ["monitoring", "settings"].includes(key)) continue;
    const link = projectLink(target, key, label);
    if (key === section) link.setAttribute("aria-current", "page");
    nav.append(link);
  }
}

function registrationNextStep(container, project, record, target) {
  const source = project?.source || "";
  const canRefresh = /^(github:|git\+|ase-directory:)/.test(source) ||
    (source.startsWith("container:") && source.includes("@"));
  const inventory = record?.observation;
  const panel = element("section", null, "panel");
  const actions = element("div", null, "detail-actions");
  panel.append(element("h2", "Next step"), element("p", inventory ?
    "The software inventory is saved. Set up a scan and have an authorized worker run it to get assessment results." :
    canRefresh ?
      "Set up monitoring to collect software inventory and scan it with an authorized worker, or import an inventory you already have." :
      "Import a software inventory file (SBOM) before setting up vulnerability scans."), actions);
  if (inventory || canRefresh) actions.append(projectLink(target, "monitoring", "Set up monitoring", {check:"schedule"}));
  if (!inventory) actions.append(projectLink(target, "settings", "Import software inventory", {check:"import"}));
  container.prepend(panel);
}

function renderProjectOverview(container, target, record) {
  const assessment = record.assessment;
  const security = overviewPanel("Security posture");
  const metrics = element("div", null, "overview-stats project-overview-stats");
  metrics.append(
    overviewStat(null, "Recorded components", record.component_count),
    overviewStat(null, "Critical findings", assessment?.critical, "vulnerabilities", {target, filter:"current-critical"}),
    overviewStat(null, "High findings", assessment?.high, "vulnerabilities", {target, filter:"current-high"}),
    overviewStat(null, "Urgent priorities", assessment?.p0, "vulnerabilities", {target, filter:"priority-p0"}),
    overviewStat(null, "High priorities", assessment?.p1, "vulnerabilities", {target, filter:"priority-p1"})
  );
  security.append(metrics);
  if (assessment?.partial) security.append(element("p", "Coverage is incomplete. Counts reflect the available evidence.", "muted"));
  if (assessment) {
    security.append(facts([["Deployment", assessment.confirmed_deployment != null
      ? assessment.confirmed_deployment.toLocaleString() + " confirmed findings"
      : assessment.deployment_assessed ? "Unknown exposure" : "Deployment not assessed"]]));
  }
  const monitoring = overviewPanel("Assessment health");
  monitoring.append(projectAssessmentStatus(assessment), facts([
    ["Inventory refreshed", displayDate(record.inventory_updated)],
    ["Schedule", record.monitoring_configuration && monitoringLabel(record.monitoring_configuration)],
    ["Next run", record.enabled ? displayDate(record.next_due) : null]
  ]));
  if (!publicDashboard) monitoring.append(projectLink(target, "evidence", "Review evidence"));
  container.append(security, monitoring);
  const issues = record.issues || [];
  if (issues.length || assessment?.reason) {
    const attention = overviewPanel("Recommended actions");
    if (assessment?.reason && !issues.some(issue => issue.reason === assessment.reason)) {
      attention.append(element("p", assessment.reason));
    }
    const assessmentActions = [...new Set(Object.values(assessment?.providers || {})
      .map(check => check.action).filter(Boolean))];
    for (const action of assessmentActions) attention.append(element("p", action, "muted"));
    for (const issue of issues) {
      attention.append(element("p", issue.reason + ". " + issue.action));
    }
    container.append(attention);
  }
}

function renderProjectMonitoring(container, target, project, record, schedule, current, check) {
  const panel = overviewPanel("Monitoring schedule");
  panel.append(facts([
    ["Schedule", record.monitoring_configuration && monitoringLabel(record.monitoring_configuration)],
    ["Status", record.schedule_status && monitoringLabel(record.schedule_status)],
    ["Tasks", record.configured_tasks?.join(", ")],
    ["Last successful run", role === "project_auditor" ? null :
      displayDate(schedule?.last_succeeded_at) || "No successful run recorded"],
    ["Last failed run", displayDate(schedule?.last_failed_at)],
    ["Consecutive failed runs", schedule?.consecutive_failures || null],
    ["Next run", schedule?.enabled ? displayDate(schedule.next_due_at) : null]
  ]));
  const issue = record.issues?.find(item => item.check === "schedule");
  if (issue) panel.append(element("p", issue.reason + ". " + issue.action));
  if (schedule) evidence(panel, "Technical schedule record", schedule);
  if (role === "operator") {
    const form = el("targetControls").content.querySelector(".schedule").closest("details").cloneNode(true);
    configureSchedule(form.querySelector("form"), target, project, schedule, record.observation, current);
    panel.append(form);
    if (check === "schedule" && !schedule) form.open = true;
    if (schedule?.enabled) button(panel, "Pause schedule", async () => {
      await api("targets/" + target + "/schedule/pause", {method:"POST"});
      if (current === generation) await renderRoute("Monitoring schedule paused.");
    });
  }
  container.append(panel);
  const history = overviewPanel("Monitoring history", pageLink("activity", {target, filter:"evaluation"}, "View assessment history"));
  if (role !== "project_auditor") {
    const deliveries = element("div");
    button(history, "View assessment deliveries", async control => {
      const life = await api("targets/" + target + "/lifecycle?report=false&limit=1");
      if (current !== generation) return;
      if (life.evaluation) await evaluationDeliveries(deliveries, life.evaluation.id, () => current === generation);
      else message(deliveries, "This project has no saved assessment to send.");
      if (current === generation) control.remove();
    });
    history.append(deliveries);
  }
  container.append(history);
}

function renderProjectSettings(container, target, project, record, current, check) {
  const settings = overviewPanel("Project settings");
  settings.append(facts([["Source", project?.source], ["Owner", project?.owner || record.owner],
    ["Source category", record.source_category]]));
  container.append(settings);
  if (role !== "operator") return;
  const controls = el("targetControls").content;
  const assignment = controls.querySelector(".assignment").cloneNode(true);
  assignment.elements.owner.value = project?.owner ?? "";
  onTargetSubmit(assignment, async form => {
    await postJson("targets/" + target + "/owner", {owner:form.elements.owner.value});
    if (current === generation) await refresh(target, "Project owner saved.");
  }, current);
  settings.append(assignment);
  el("importForm").hidden = el("importNote").hidden = false;
  el("inventoryPolicyControls").hidden = !record.observation;
  const deletion = controls.querySelector("dialog").cloneNode(true);
  const purge = deletion.querySelector(".purge");
  purge.querySelector("[data-project-id]").textContent = target;
  deletion.querySelector("[data-close]").addEventListener("click", () => deletion.close());
  const feedback = deletion.querySelector("[role=status]");
  deletion.addEventListener("close", () => { purge.reset(); feedback.textContent = ""; });
  onTargetSubmit(purge, async form => {
    if (form.elements.confirm.value !== target) {
      feedback.textContent = "Enter the exact project ID to confirm deletion.";
      return;
    }
    feedback.textContent = "";
    try {
      await api("targets/" + target, {method:"DELETE", headers:{"Content-Type":"application/json"},
        body:JSON.stringify({confirm:target})});
    } catch (error) {
      feedback.textContent = error.status === 409
        ? "This project has active work. Stop workers and wait for active work to finish or expire." : error.message;
      return;
    }
    if (current !== generation) return;
    deletion.close();
    globalThis.history.replaceState(null, "", routeHref("projects"));
    await refresh(null, "Project permanently deleted.");
  }, current);
  button(settings, "Delete project", () => deletion.showModal());
  container.append(deletion);
  if (check === "delete") deletion.showModal();
  if (check === "import") {
    el("sbom").scrollIntoView({block:"center"});
    el("sbom").focus({preventScroll:true});
  }
}

async function detail(route, current, confirmation, signal) {
  const {target, triage} = route, container = el("detail");
  const section = projectSection(route), check = route.params.get("check");
  const project = sessionTargets.find(row => String(row.id) === target);
  setStatus("Loading project…");
  if (triage) {
    await renderTriage(container, triage, current, signal);
    if (current === generation) setStatus("");
    return;
  }
  const needsSummary = ["overview", "monitoring", "settings"].includes(section) ||
    (role === "project_auditor" && !project?.resolved);
  const [summary, schedule, inventory, publicLifecycle] = await Promise.all([
    !publicDashboard && needsSummary ? api("portfolio/projects?target=" + target +
      (section === "overview" ? "" : "&assessment=false")) : null,
    section === "monitoring" && role !== "project_auditor" && !publicDashboard ? api("targets/" + target + "/schedule") : null,
    section === "technologies" ? api("targets/" + target + "/inventory", {allowMissing:true}) : null,
    publicDashboard && section === "overview" ? api("targets/" + target + "/lifecycle?report=false&limit=1") : null
  ]);
  if (current !== generation) return;
  const projectRow = summary?.rows[0];
  if (projectRow) {
    if (role === "project_auditor") cacheScopedProject(projectRow);
    projectHeading(projectRow.title, section);
    el("target").selectedOptions[0].textContent = projectRow.title;
  }
  const record = projectRow?.details || (publicLifecycle ? {
    assessment:{last_success:publicLifecycle.evaluation?.evaluated_at}
  } : {});
  if (section === "overview") {
    renderProjectOverview(container, target, record);
    if (confirmation?.registration && role === "operator") registrationNextStep(container, project, record, target);
  } else if (section === "vulnerabilities") {
    if (!publicDashboard) {
      const links = element("div", null, "detail-actions");
      links.append(pageLink("vulnerabilities", {target, filter:"current"}, "Browse vulnerability evidence", "control-link"),
        pageLink("remediation", {target}, "Remediation", "control-link"));
      container.append(links);
    }
    await renderTrackedFindings(container, target, current);
  } else if (section === "technologies") {
    if (!publicDashboard) container.append(pageLink("technologies", {target}, "Browse project technologies", "control-link"));
    renderInventory(container, target, inventory, current);
    renderReachability(container, target, inventory, current);
  } else if (section === "evidence") {
    if (!publicDashboard) container.append(pageLink("evidence", {target}, "Browse saved evidence", "control-link"));
    renderProjectEvidence(container, target, current);
  } else if (section === "monitoring" && !publicDashboard) {
    renderProjectMonitoring(container, target, project, record, schedule, current, check);
  } else if (section === "settings" && !publicDashboard) {
    renderProjectSettings(container, target, project, record, current, check);
  }
  if (current === generation) setStatus(confirmation?.registration ? "Project registered successfully." : confirmation || "", confirmation ? "success" : "");
}

async function evaluationDeliveries(container, evaluation, isCurrent, signal) {
  const path = "evaluations/" + evaluation + "/deliveries";
  const records = element("div");
  const [response] = await Promise.all([api(path, {signal}), loadProfile(generation)]);
  if (!isCurrent()) return;
  const render = deliveries => {
    records.replaceChildren();
    table(records, "Notification delivery", ["Destination", "Status", "Attempts", "Last outcome"],
      deliveries.map(row => [pageLink("notifications", {delivery:"delivery-" + row.id}, row.destination, "data-row-link"),
        badge(deliveryLabel(row.state)), String(row.attempts),
        row.last_outcome ? readable(row.last_outcome) : "No outcome recorded"]),
      {stacked:true, emptyMessage:"No deliveries are recorded for this assessment."});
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
    const destination = select.value;
    if (!window.confirm("Queue assessment #" + evaluation + " for " + destination +
        "? The destination can receive assessment details according to its configuration.")) return;
    await postJson(path, {destinations:[destination]});
    operationsReport = null;
    const updated = await api(path, {signal});
    if (isCurrent()) {
      render(updated);
      setStatus("Notification queued.", "success");
    }
  });
}

function showProfile(settings) {
  profileSettings = settings;
  const worker = el("workerForm");
  worker.hidden = !settings || role !== "operator";
  worker.elements.trusted.checked = Boolean(settings?.trusted);
  const providers = Object.entries(settings?.providers || {}).filter(([, configured]) => configured).map(([name]) => name);
  el("providerStatus").textContent = settings ? (providers.length ? "Configured providers: " + providers.join(", ") :
    "No pinned providers are configured.") : role === "operator" ?
    "Dashboard changes require an operator-editable deployment profile. Use the host configuration if browser editing is unavailable." :
    "An operator or host administrator can change worker permissions.";
  if (!settings) return;
  const readiness = el("workerPermissionReadiness");
  if (readiness) {
    readiness.textContent = settings.trusted ? "Enabled" : "Disabled";
    if (settings.trusted) readiness.dataset.tone = "healthy";
    else delete readiness.dataset.tone;
  }
}
async function loadProfile(current) {
  if (role !== "operator" || profileSettings !== undefined) return;
  profileRequest ??= api("profile").catch(() => null);
  const settings = await profileRequest;
  if (current === generation && profileSettings === undefined) showProfile(settings);
}

onTargetSubmit(el("workerForm"), async (form, current) => {
  const status = el("workerStatus");
  status.textContent = "Saving permission…";
  delete status.dataset.tone;
  try {
    const saved = await postJson("profile", {revision:profileSettings.revision,
      change:{action:"worker", trusted:form.elements.trusted.checked}});
    if (current !== generation) return;
    showProfile(saved);
    status.textContent = "Worker permission saved.";
    status.dataset.tone = "success";
  } catch (error) {
    if (current !== generation) return;
    status.textContent = error.status === 422 ?
      "Permission could not be saved. Check that the profile is writable and its pinned providers can be verified." :
      error.status === 409 ? "The profile changed. Refresh before retrying." : error.message;
    status.dataset.tone = "error";
  }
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
  technologyRequest?.abort();
  vulnerabilityRequest?.abort();
  evidenceRequest?.abort();
  systemRequest?.abort();
  const current = ++generation;
  setStatus("Loading monitoring data…");
  for (const id of ["detail", "target"]) el(id).replaceChildren();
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
    el("riskTools").hidden = role !== "operator";
    showProfile(null);
    profileSettings = undefined;
    el("target").replaceChildren(...targetOptions());
    if (selected != null) {
      const route = readRoute();
      const section = route.page === "projects" && route.target === String(selected) ? projectSection(route) : "overview";
      const href = projectLink(selected, section).hash;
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
    for (const target of targets) target.name = target.display_name || target.name;
    sessionTargets = targets;
    el("target").replaceChildren(...targetOptions());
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
  technologyRequest?.abort();
  vulnerabilityRequest?.abort();
  evidenceRequest?.abort();
  activityRequest?.abort();
  remediationRequest?.abort();
  systemRequest?.abort();
  listReturns.clear();
  vulnerabilityListReturn = null;
  evidenceListReturn = null;
  generation++;
  connected = false;
  closeAccount();
  closeRecovery();
  if (el("projectRegistration").open) el("projectRegistration").close();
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
  for (const id of ["registerForm","riskForm","workerForm"]) el(id).reset();
  showRiskInputMode();
  el("riskResult").replaceChildren();
  el("riskStatus").textContent = "";
  el("workerStatus").textContent = "";
  el("workspace").hidden = true;
  el("authentication").hidden = false;
  el("login").hidden = true;
  el("authentication").querySelector(".sign-in").append(el("status"));
  for (const id of ["detail","target","overviewContent",
    "portfolioData","portfolioFilters","resultDetail","systemPage"]) el(id).replaceChildren();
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
el("target").addEventListener("change", event => {
  const target = event.currentTarget.value;
  if (target) location.hash = projectLink(target, projectSection(readRoute()) || "overview").hash;
});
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
  if (generation === current) await renderRoute("Software inventory imported.");
});

const registerForm = el("registerForm");
const registerFields = registerForm.elements;
const repositoryProviders = {
  ...window.ASESystem.repositories,
  https: ["Other HTTPS Git", "https://git.example.com/team/repository.git"]
};
for (const [key, [label]] of Object.entries(repositoryProviders)) {
  registerFields.provider.add(new Option(label, key));
}

function showProjectSource() {
  const type = registerFields.sourceType.value;
  const isRepository = type === "repository", isTechnology = type === "technology";
  el("repositoryProvider").hidden = registerFields.provider.disabled = !isRepository;
  el("projectVersion").hidden = registerFields.version.disabled = !isTechnology;
  registerFields.version.required = isTechnology;
  const https = registerFields.provider.value === "https";
  const provider = repositoryProviders[registerFields.provider.value];
  const [label, example, help] = {
    repository: [https ? "Repository URL" : "Repository URL or path", provider[1],
      (https ? "Example: https://git.example.com/team/repository.git." :
        "Paste the complete HTTPS URL or use the path shown for the selected provider.") +
      " Private repositories require authorized worker access."],
    local: ["Worker path", "/srv/projects/customer-portal",
      "Use an absolute path on the A.S.E. worker. Register a directory for source refresh, or import software inventory for an artifact after registration."],
    container: ["Container image", "registry.example.com/team/portal:2.4",
      "Use an image tag or digest. Recurring source refresh requires a digest and authorized registry access."],
    technology: ["Product name", "OpenSSL",
      "Declare the exact installed product and version. The declaration creates an inventory record."]
  }[type];
  el("projectSourceLabel").textContent = label;
  registerFields.source.placeholder = example;
  registerFields.source.maxLength = isTechnology ? 255 : 1024;
  el("projectSourceHelp").textContent = help;
}

function changeProjectSource() {
  registerFields.source.value = "";
  registerFields.source.setCustomValidity("");
  el("projectRegistrationStatus").textContent = "";
  showProjectSource();
}
for (const select of [registerFields.sourceType, registerFields.provider]) {
  select.addEventListener("change", changeProjectSource);
}
registerFields.source.addEventListener("input", () => registerFields.source.setCustomValidity(""));
el("addProject").addEventListener("click", () => {
  showProjectSource();
  el("projectRegistration").showModal();
});
el("closeProjectRegistration").addEventListener("click", () => el("projectRegistration").close());

function registrationSource(type, provider, value) {
  if (!value) throw new Error("Enter a source for this project.");
  if (type === "repository") return window.ASESystem.repositorySource(provider, value);
  if (type === "local" && !/^(\/|[a-z]:[\\/]|\\\\)/i.test(value)) {
    throw new Error("Enter an absolute path on the A.S.E. worker.");
  }
  if (type === "container") {
    if (value.includes("://") || /\s/.test(value)) throw new Error("Enter a container image such as registry.example.com/team/portal:2.4.");
    return "container:" + value;
  }
  return value;
}

registerForm.addEventListener("submit", async event => {
  event.preventDefault();
  const current = generation;
  const modal = el("projectRegistration"), result = el("projectRegistrationStatus");
  const control = registerForm.querySelector("button");
  const {sourceType, provider, source, name, owner, version} = registerFields;
  const type = sourceType.value;
  let normalized;
  try {
    normalized = registrationSource(type, provider.value, source.value.trim());
  } catch (error) {
    source.setCustomValidity(error.message);
    source.reportValidity();
    return;
  }
  if (type === "technology" && !version.value.trim()) {
    result.dataset.tone = "error";
    result.textContent = "Enter the installed version.";
    version.focus();
    return;
  }
  control.disabled = true;
  result.dataset.tone = "";
  result.textContent = "Registering project…";
  try {
    const target = await postJson("targets", {
      source:normalized, name:name.value.trim() || null, owner:owner.value.trim() || null,
      version:type === "technology" ? version.value.trim() : null
    });
    if (current === generation) {
      if (modal.open) modal.close();
      registerForm.reset();
      showProjectSource();
      result.textContent = "";
      await refresh(target.id, {registration:true});
    }
  } catch (error) {
    if (current === generation) {
      result.dataset.tone = "error";
      result.textContent = error.status === 422 ? "Registration was rejected. Check the source format and project details, then try again." : error.message;
      if (!modal.open) setStatus(result.textContent, "error");
    }
  } finally { control.disabled = false; }
});

function showRiskInputMode() {
  const guided = el("riskForm").elements.mode.value === "guided";
  el("riskSignals").hidden = el("riskSignals").disabled = !guided;
  el("riskContext").hidden = el("riskContext").disabled = !guided;
  el("riskAdvanced").hidden = el("riskAdvanced").disabled = guided;
}

function guidedRiskValues(group) {
  const values = {};
  for (const control of group.elements) {
    const value = control.value.trim();
    if (!value) continue;
    values[control.name] = control.type === "number" ? control.valueAsNumber :
      value === "true" || value === "false" ? value === "true" : value;
  }
  return values;
}

el("riskForm").elements.mode.addEventListener("change", showRiskInputMode);
onTargetSubmit(el("riskForm"), async (form, current) => {
  const result = el("riskResult"), status = el("riskStatus"), controls = form.elements;
  const signal = systemRequest?.signal;
  const limit = 512 * 1024;
  result.replaceChildren();
  status.textContent = "Simulating priority…";
  delete status.dataset.tone;
  try {
    const advanced = controls.mode.value === "advanced";
    const fields = {};
    if (advanced) fields.signals = controls.signals.value;
    else {
      const signals = guidedRiskValues(el("riskSignals"));
      if (signals.cvss != null && signals.vector) throw new Error("Enter either a CVSS score or a vector.");
      fields.signals = JSON.stringify(signals);
      fields.context = JSON.stringify(guidedRiskValues(el("riskContext")));
    }
    const inputs = {signals:"Priority signals", policy:"Business risk policy", context:"Deployment context",
      ssvc_record:"CISA CVE record", govulncheck:"govulncheck stream"};
    for (const name of advanced ? ["policy", "context", "ssvc_record", "govulncheck"] : ["policy"]) {
      const file = controls[name].files[0];
      if (!file) continue;
      if (file.size > limit) throw new Error(inputs[name] + " exceeds the 512 KiB simulation request limit.");
      const raw = await file.text();
      fields[name] = name === "govulncheck" ? JSON.stringify(raw) : raw;
    }
    const parts = Object.entries(fields).map(([name, raw]) => {
      try { JSON.parse(raw); }
      catch { throw new Error(inputs[name] + " must contain valid JSON."); }
      return JSON.stringify(name) + ":" + raw.trim();
    });
    const body = "{" + parts.join(",") + "}";
    if (new TextEncoder().encode(body).length > limit) throw new Error("The combined inputs exceed the 512 KiB simulation request limit.");
    if (current !== generation) return;
    const report = await api("risk/simulate", {method:"POST", headers:{"Content-Type":"application/json"}, body, signal});
    if (current !== generation) return;
    const priority = value => /^(p0|p1)$/.test(value) ? value.toUpperCase() : readable(value);
    result.append(facts([
      ["Effective priority", priority(report.priority)], ["Baseline priority", priority(report.baseline.priority)],
      ["Baseline reason", report.baseline.reason], ["Policy version", report.policy_version],
      ["Matched rules", report.rules.filter(rule => rule.status === "matched").map(rule => rule.name).join(", ") || "None"],
      ["Possible higher priority", report.possible_higher_policy_priority && priority(report.possible_higher_policy_priority)]
    ]));
    evidence(result, "Technical simulation report", report);
    status.textContent = "Simulation complete.";
  } catch (error) {
    if (current !== generation) return;
    status.textContent = error.status === 422 ?
      "The evaluator rejected these inputs. Check CVSS formatting, the policy rules and the evidence required by each attached record." : error.message;
    status.dataset.tone = "error";
  }
});

function behaviorReview(panel, id, reload) {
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
      if (isCurrent()) await reload();
    });
  });
  panel.append(form);
}
function behaviorPageControls(panel, label, cursors, next, load) {
  if (cursors.length === 1 && next == null) return;
  const controls = element("nav", null, "pagination");
  controls.setAttribute("aria-label", label + " pages");
  if (cursors.length > 1) button(controls, "Previous " + label, () => load(cursors.slice(0, -1)));
  controls.append(element("span", "Page " + cursors.length));
  if (next != null) button(controls, "Next " + label, () => load([...cursors, next]));
  panel.append(controls);
}

function renderBehaviorResults(panel, report, id, listParams, reload, afterTargets, afterEvents) {
  const {receipt, policy, correlation, evidence:source} = report;
  const status = ({
    heuristic_signals:"Heuristic signals reported",
    no_signals_in_reported_rules:"No signals in reported rules",
    dynamic_observations:"Dynamic observations reported",
    unknown:"Provider result unavailable"
  })[policy.provider_status] || "Provider result unavailable";
  const overview = overviewPanel("Review summary");
  const badges = element("div", null, "detail-actions");
  const priority = policy.priority === "unknown" ? "Review priority undetermined" : policy.priority;
  badges.append(badge(status), badge(priority));
  const result = element("p", "Provider observations are review inputs. Maliciousness and artifact identity remain unconfirmed.", "muted");
  overview.append(badges, result, facts([
    ["Receipt", "#" + id, "technical-id"], ["Provider", evidenceProviderLabel(receipt.provider)],
    ["Imported", displayDate(receipt.recorded_at)], ["Imported by", receipt.principal],
    ["Package identity", source.subject_scope === "operator_asserted_package_release"
      ? "Release supplied by the operator" : "Provider-reported release identifier"],
    ["Original receipt SHA-256", source.report_sha256, "technical-id"],
    ["Last decision", policy.review && readable(policy.review.action)],
    ["Notification exception expires", displayDate(policy.active_exception?.expires_at)]
  ]));
  if (source.signals) {
    overview.append(facts([
      ["GuardDog rules reported", source.rules_reported], ["Failed rules", source.failed_rules?.length]
    ]));
    if (source.failed_rules?.length) {
      overview.append(element("p", "Rule failures leave coverage incomplete.", "muted"));
    }
    if (source.signals.length) projectRecordPages(overview, "Heuristic signals", ["Rule", "Type", "Matches"],
      source.signals, signal => [signal.rule, readable(signal.kind), signal.matches]);
  }
  if (source.phases) table(overview, "Observed analysis phases",
    ["Phase", "Provider status", "Files", "Sockets", "Commands", "DNS records"],
    Object.entries(source.phases).map(([phase, result]) => [
      readable(phase), result ? readable(result.status) : "Unavailable",
      result?.file_records, result?.socket_records, result?.command_records, result?.dns_records
    ]), {stacked:true});
  const correlationPanel = overviewPanel("Inventory relationships");
  const metrics = element("div", null, "overview-stats project-overview-stats");
  metrics.append(overviewStat(null, "Inventories checked", correlation.selected_inventories),
    overviewStat(null, "Projects with matching releases", correlation.matched_targets),
    overviewStat(null, "Matches in deployed inventories", correlation.matched_deployed_targets));
  correlationPanel.append(metrics, element("p",
    "Matches use the exact registry release in currently selected inventories. The receipt does not establish a match to the deployed artifact.", "muted"));
  const routeDestinations = new Map(policy.route_preview.map(route => [route.target_id, route.eligible_destinations]));
  const projectNames = new Map(sessionTargets.map(project => [project.id, project.name]));
  table(correlationPanel, null, ["Project", "Owner", "Inventory context", "Dependency use", "Inventory", "Eligible destinations"],
    correlation.targets.map(target => [
      pageLink("projects", {target:target.target_id}, projectNames.get(target.target_id) || "Project #" + target.target_id),
      target.owner, readable(target.context), readable(target.applicability || target.dependency_scope),
      pageLink("evidence", {target:target.target_id, inventory:target.observation_id}, "Inventory #" + target.observation_id),
      routeDestinations.get(target.target_id)?.join(", ") || "None"
    ]), {stacked:true, label:"Current inventory matches", emptyMessage:"No selected inventory matches this release."});
  behaviorPageControls(correlationPanel, "inventory matches", afterTargets, correlation.next_after_target,
    cursors => reload(cursors, afterEvents));
  const history = overviewPanel("Review history");
  table(history, null, ["Recorded", "Decision", "Actor", "Reason", "Expires"],
    report.events.map(event => [displayDate(event.recorded_at), readable(event.action), event.principal, event.reason,
      displayDate(event.expires_at)]), {stacked:true, label:"Review decisions", emptyMessage:"No review decision is recorded."});
  behaviorPageControls(history, "review decisions", afterEvents, report.next_after_event,
    cursors => reload(afterTargets, cursors));
  if (role === "operator") {
    behaviorReview(history, id, reload);
    if (policy.route_preview.some(route => route.eligible_destinations.length)) {
      button(correlationPanel, "Queue notifications for these projects", async control => {
        if (!window.confirm("Queue package review #" + id +
            " for the eligible projects and destinations shown on this page?")) return;
        const current = generation, request = behaviorDetailRequest;
        await api("package-behavior/" + id + "/notifications?after_target=" + afterTargets.at(-1), {method:"POST"});
        operationsReport = null;
        if (control.isConnected && current === generation && request === behaviorDetailRequest) {
          await reload(afterTargets, afterEvents);
        }
      });
    }
  }
  const technical = overviewPanel("Receipt and notifications");
  evidence(technical, "Saved provider receipt", source);
  evidence(technical, "Policy decision", policy);
  technical.append(element("p", "A.S.E. stores a minimized receipt and the digest of the original file. The original stays with its custodian.", "muted"));
  if (report.related_receipts.length) {
    projectRecordPages(technical, "Other receipts for this release", ["Provider", "Receipt", "Imported"],
      report.related_receipts, row => {
        const params = new URLSearchParams(listParams);
        params.set("behavior", row.id);
        params.set("from_list", "1");
        if (params.has("target")) params.set("list_target", params.get("target"));
        return [evidenceProviderLabel(row.provider), pageLink("evidence", params, "Receipt #" + row.id),
          displayDate(row.recorded_at)];
      });
  }
  table(technical, "Notification deliveries", ["Project", "Destination", "State", "Attempts"],
    report.deliveries.map(item => [
      pageLink("projects", {target:item.target_id}, projectNames.get(item.target_id) || "Project #" + item.target_id),
      role === "project_auditor" ? item.destination :
        pageLink("notifications", {delivery:"package-delivery-" + item.id}, item.destination, "data-row-link"),
      badge(deliveryLabel(item.state)), item.attempts
    ]), {stacked:true, emptyMessage:"No notifications are recorded for this receipt."});
  panel.replaceChildren(overview, correlationPanel, history, technical);
}

async function showBehavior(panel, id, listParams, signal, afterTargets = [0], afterEvents = [0]) {
  const current = generation, request = ++behaviorDetailRequest;
  const query = new URLSearchParams({after_target:afterTargets.at(-1), after_event:afterEvents.at(-1)});
  const report = await api("package-behavior/" + id + "?" + query, {signal});
  if (signal.aborted || current !== generation || request !== behaviorDetailRequest || !panel.isConnected) return;
  if (afterTargets.length === 1 && afterEvents.length === 1) {
    evidenceHeading(report.receipt.purl, "Package review #" + id);
  }
  renderBehaviorResults(panel, report, id, listParams,
    (targets, events) => showBehavior(panel, id, listParams, signal, targets, events), afterTargets, afterEvents);
}

function renderBehaviorImport(panel, listParams, signal) {
  const title = "Import Evidence";
  evidenceHeading(title, "Package behavior reviews");
  if (role !== "operator") {
    message(panel, "Importing a provider receipt requires operator access.");
    return;
  }
  const form = element("form", null, "evidence-import");
  const provider = element("select");
  provider.name = "provider";
  provider.append(new Option("GuardDog", "guarddog"), new Option("OpenSSF Package Analysis", "openssf"));
  const purl = element("input");
  purl.name = "purl";
  purl.maxLength = 2048;
  purl.required = true;
  purl.placeholder = "pkg:npm/example@1.2.3";
  purl.setAttribute("aria-describedby", "behavior-purl-help");
  const receipt = element("input");
  receipt.name = "receipt";
  receipt.type = "file";
  receipt.accept = ".json,application/json";
  receipt.required = true;
  receipt.setAttribute("aria-describedby", "behavior-receipt-help");
  const providerLabel = element("label", "Provider");
  const purlLabel = element("label", "Exact package URL");
  const receiptLabel = element("label", "Provider JSON receipt");
  const purlHelp = element("small", "Include the ecosystem, package name and exact version. Leave out qualifiers and subpaths.", "cell-description");
  purlHelp.id = "behavior-purl-help";
  const receiptHelp = element("small", null, "cell-description");
  receiptHelp.id = "behavior-receipt-help";
  const describeProvider = () => {
    receiptHelp.textContent = provider.value === "guarddog"
      ? "Use single-package GuardDog JSON for PyPI, npm, Go, Cargo or RubyGems."
      : "Use an OpenSSF Package Analysis strace JSON report for Cargo, npm, Packagist, PyPI or RubyGems.";
  };
  provider.addEventListener("change", describeProvider);
  describeProvider();
  providerLabel.append(provider);
  purlLabel.append(purl, purlHelp);
  receiptLabel.append(receipt, receiptHelp);
  const status = element("p", null, "status");
  status.setAttribute("role", "alert");
  status.dataset.tone = "error";
  form.append(providerLabel, purlLabel, receiptLabel, element("button", title), status);
  panel.append(element("p", "Upload an existing provider report up to 16 MiB. Import validates the receipt and saves its digest and a minimized record.", "muted"), form);
  onTargetSubmit(form, async () => {
    status.textContent = "";
    try {
      const selected = purl.value.trim();
      if (receipt.files[0].size > 16 * 1024 * 1024) throw new Error("The provider report exceeds 16 MiB.");
      const query = new URLSearchParams({purl:selected, provider:provider.value});
      const saved = await api("package-behavior?" + query, {method:"POST", body:receipt.files[0]});
      if (signal.aborted || !form.isConnected) return;
      const params = new URLSearchParams(listParams);
      params.set("behavior", saved.id);
      params.set("from_list", "1");
      if (params.has("target")) params.set("list_target", params.get("target"));
      location.hash = routeHref("evidence", params);
    } catch (error) {
      if (signal.aborted || !form.isConnected) return;
      status.textContent = error.status === 422
        ? "The receipt failed validation. Use a versioned package URL without qualifiers or a subpath, and confirm that the selected provider, JSON format, package name and version match the report."
        : error.message;
    }
  });
}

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

function monitoringLabel(value) {
  return ({
    current:"Current", stale:"Out of date", missing:"No record", unknown:"Unknown",
    invalid_timestamp:"Invalid timestamp", unconfigured:"Unscheduled",
    provider_unconfigured:"Required provider is unconfigured",
    consent_outdated:"Upload approval needs renewal", failing:"Last run failed",
    expired_lease:"Previous run expired"
  })[value] || readable(value);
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
    high:"high", degraded:"high", overdue:"high", "needs attention":"high", "checks need attention":"high",
    medium:"medium", low:"low", negligible:"negligible", due:"medium", pending:"medium", retry_wait:"medium",
    scheduled:"healthy", active:"healthy", verified:"healthy", idle:"healthy",
    delivered:"healthy", current:"healthy", ready:"healthy", "verified remediation":"healthy"
  }[key];
  const node = element("span", readable(value), "badge");
  if (tone) node.dataset.tone = tone;
  return node;
}

function facts(entries) {
  const list = element("dl", null, "fact-list");
  for (const [label, value, className] of entries) {
    if (value == null || value === "") continue;
    const pair = element("div");
    pair.append(element("dt", label), element("dd", String(value), className));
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

const severityLevels = ["critical", "high", "medium", "low", "negligible", "unknown"];
const overviewNumber = value => typeof value === "number" ? value.toLocaleString() : "Unknown";

function overviewPanel(title, link) {
  const panel = element("section", null, "panel");
  const heading = element("div", null, "section-heading");
  heading.append(element("h2", title));
  if (link) heading.append(link);
  panel.append(heading);
  return panel;
}

function overviewStat(key, label, value, page, params = {}) {
  const stat = page && value != null ? pageLink(page, params, null, "overview-stat") :
    element("div", null, "overview-stat");
  if (key) stat.dataset.stat = key;
  const number = element("strong", overviewNumber(value), "metric-value");
  if (value == null) number.classList.add("unknown-value");
  stat.append(element("span", label), number);
  return stat;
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

function renderOverviewHealth(holder, health) {
  const operations = health?.operations;
  const status = operations?.monitoring_status;
  const labels = {
    degraded:"Checks need attention", no_targets:"No projects", manual_only:"Manual checks only",
    partially_scheduled:"Some projects scheduled", scheduled:"Scheduled"
  };
  const summary = element("p", null, "overview-health");
  summary.append(element("span", "Monitoring health"), badge(labels[status] ||
    (health === undefined ? "Loading" : "Unavailable")));
  holder.replaceChildren(summary);
  if (!operations) {
    if (health !== undefined) holder.append(element("p", "The health check could not be loaded. Refresh to try again.", "muted"));
    return;
  }

  const excluded = (operations.targets || []).reduce((count, target) =>
    count + (target.providers?.grype?.tracking_scope?.excluded_matches ?? 0), 0);
  if (excluded > 0) {
    const note = element("p", overviewNumber(excluded) +
      " saved Grype matches are outside supported lifecycle tracking. ", "muted");
    note.append(pageLink("health", {check:"assessment"}, "Review assessment scope"));
    holder.append(note);
  }

  if (status === "degraded") {
    const assessmentReasons = [...new Set((operations.targets || []).flatMap(target =>
      Object.values(target.providers || {}).filter(check => check.part_of_health !== false)
        .map(check => check.reason).filter(Boolean)))];
    const reasons = {
      inventory:"Software inventory needs review",
      schedule:"Scheduled checks need review",
      assessment:assessmentReasons.length === 1 ? assessmentReasons[0] : "Assessment coverage or freshness needs review",
      notification:"Notification delivery needs review"
    };
    const list = element("ul", null, "overview-health-reasons");
    for (const issue of operations.issues || []) {
      if (!reasons[issue]) continue;
      const link = issue === "notification" ? pageLink("notifications", {}, reasons[issue]) :
        pageLink("health", {check:issue}, reasons[issue]);
      const item = element("li");
      item.append(link);
      list.append(item);
    }
    if (list.childElementCount) holder.append(list);
  }
}

const overviewFindingLimits = new Set([
  "project_limit", "finding_row_limit", "evaluation_count_limit", "evaluation_size_limit",
  "unreadable_finding_evidence", "tracked_finding_limit"
]);

function overviewReportingNotes(report) {
  const reasons = {
    project_limit:"The report could review only part of the accessible project list.",
    technology_evidence:"The report could review only part of the saved software inventory.",
    activity_project_scope:"Recent activity covers part of the accessible project list.",
    finding_row_limit:"The report reached its limit for distinct finding groups or saved advisory records.",
    evaluation_count_limit:"The report could review only part of the saved assessments.",
    evaluation_size_limit:"Some assessment evidence was too large for the summary to process.",
    unreadable_finding_evidence:"Some saved assessment evidence could not be read.",
    tracked_finding_limit:"The report could review only part of the tracked findings.",
    remediation_limit:"The report could review only part of the saved verification history.",
    change_history_limit:"The report could review only part of the saved event history."
  };
  const notes = (report.partial_reasons || []).map(reason => reasons[reason]).filter(Boolean);
  if (!notes.length && !report.limited) return null;
  const details = element("details", null, "overview-reporting");
  const list = element("ul");
  details.append(element("summary", "Some reported counts are incomplete"));
  for (const note of notes) list.append(element("li", note));
  if (notes.length) details.append(list);
  details.append(pageLink("evidence", {filter:"evaluation"}, "Review saved assessments"));
  return details;
}

function renderOverviewSummary(report) {
  const counts = report.counts;
  const summary = element("section", null, "overview-summary");
  summary.setAttribute("aria-label", "Security and monitoring summary");
  const stats = element("div", null, "overview-stats");
  const scheduled = overviewStat("active_projects", "Scheduled projects", counts.active_projects,
    "projects", {filter:"active"});
  if (counts.active_projects != null) scheduled.append(element("small", "of " + overviewNumber(counts.projects) + " registered"));
  const issueLabel = counts.active_projects == null ? "Inventory issues" : "Schedule and inventory issues";
  const attention = overviewStat(null, issueLabel, counts.attention_projects, "projects", {filter:"attention"});
  attention.append(element("small", counts.attention_projects === 1 ? "Project to review" : "Projects to review"));
  const critical = overviewStat(null, "Recorded critical findings", counts.current_critical,
    "vulnerabilities", {filter:"current-critical"});
  critical.dataset.severity = "critical";
  critical.append(element("small", (report.partial_reasons || []).some(reason => overviewFindingLimits.has(reason)) ? "Coverage may be incomplete" : "Recorded severity"));
  const resolved = overviewStat("remediations", "Verified fixes", counts.remediations, "remediation", {filter:"verified"});
  resolved.append(element("small", "Recorded verification"));
  stats.append(scheduled, attention, critical, resolved);
  summary.append(stats);
  return summary;
}

function renderAttention(report) {
  const count = report.counts.attention_projects;
  const scoped = report.counts.active_projects == null;
  const panel = overviewPanel(scoped ? "Inventory issues" : "Schedule and inventory issues",
    count > 0 ? pageLink("projects", {filter:"attention"}, "View affected projects") : null);
  panel.classList.add("attention-panel");
  if (count > 0) panel.dataset.attention = "true";
  const projects = report.attention_projects || [];
  if (!projects.length) {
    panel.append(element("p", count === 0 ?
      (scoped ? "No inventory issues were reported for the accessible projects." :
        "No schedule or inventory issues were recorded.") :
      "Open the affected projects to review the recorded issues.", "muted"));
    return panel;
  }
  const list = element("ul", null, "attention-list");
  for (const project of projects) {
    const item = element("li");
    const copy = element("div");
    copy.append(element("strong", project.title));
    const issues = project.issues?.length ? project.issues : [{reason:project.reason, action:project.action}];
    for (const issue of issues) {
      if (issue.reason) copy.append(element("p", issue.reason, "muted"));
      if (issue.action) {
        const next = element("p", issue.action);
        if (issues.length > 1 && issue.check) next.append(" ", pageLink("projects",
          {target:project.target_id, check:issue.check}, "Open " + issue.check + " details"));
        copy.append(next);
      }
    }
    if (project.consecutive_failures > 0 && issues.some(issue => issue.code === "last_run_failed")) {
      const failed = displayDate(project.last_failure);
      const count = overviewNumber(project.consecutive_failures) +
        (project.consecutive_failures === 1 ? " failed run" : " consecutive failed runs");
      copy.append(element("p", failed ? count + " · Last failure " + failed : count, "muted"));
    }
    const params = {target:project.target_id};
    if (issues[0].check) params.check = issues[0].check;
    const action = pageLink("projects", params, "Open project", "control-link");
    action.setAttribute("aria-label", "Open project: " + project.title);
    item.append(copy, action);
    list.append(item);
  }
  panel.append(list);
  return panel;
}

function renderSeverity(counts, prefix, includeBars = true) {
  const max = Math.max(1, ...severityLevels.map(level => counts[prefix + "_" + level] ?? 0));
  const list = element("ul", null, "severity-list");
  for (const level of severityLevels) {
    const key = prefix + "_" + level;
    const item = element("li");
    const link = overviewStat(key, readable(level), counts[key], "vulnerabilities", {filter:prefix + "-" + level});
    link.dataset.severity = level;
    if (includeBars) {
      const track = element("span", null, "severity-track"), bar = element("span", null, "severity-bar");
      track.setAttribute("aria-hidden", "true");
      bar.style.width = (100 * (counts[key] ?? 0) / max) + "%";
      track.append(bar);
      link.insertBefore(track, link.lastElementChild);
    }
    item.append(link);
    list.append(item);
  }
  return list;
}

function renderOverviewRisk(panel, report) {
  const risk = report.risk || {};
  const stats = element("div", null, "overview-stats risk-stats");
  const priorityCount = key => risk.priority_assessed > 0 ? risk[key] : null;
  stats.append(
    overviewStat(null, "Highest priority (P0)", priorityCount("p0"), "vulnerabilities", {filter:"priority-p0"}),
    overviewStat(null, "High priority (P1)", priorityCount("p1"), "vulnerabilities", {filter:"priority-p1"})
  );
  panel.append(stats);
  if (risk.priority_assessed != null) {
    const coverage = risk.priority_assessed > 0 ?
      overviewNumber(risk.priority_assessed) + " current findings have a saved action priority." : ({
        not_assessed:"The current assessments contain no saved policy decisions.",
        no_policy_assessment:"No saved OSV policy assessment covers the selected inventories. A.S.E. uses this evidence to assign action priority.",
        undetermined:"Saved policy decisions need more evidence to determine action priority.",
        partial:"Some current evidence could not be reviewed for policy priority.",
        assessed:"The recorded policy decisions yielded no determinate action priority."
      })[risk.priority_status] || "No saved action priority was found in the current assessment records.";
    const note = element("p", coverage + " ", "muted");
    note.append(pageLink("vulnerabilities", {filter:"current"}, "Review current findings"));
    panel.append(note);
  }
  const exposure = element("div", null, "overview-exposure");
  exposure.append(
    overviewStat(null, "Confirmed production exposure", risk.production_exposure, null),
    overviewStat(null, "Confirmed deployment matches", risk.deployment_status === "not_assessed" ?
      null : risk.confirmed_deployment, "vulnerabilities", {filter:"deployment-confirmed"})
  );
  const explanation = risk.deployment_status === "not_assessed" ?
    "No saved assessment covers a selected inventory marked as deployed. Confirming production exposure requires evidence of where the affected software runs. " :
    "Confirming production exposure requires evidence of where the affected software is deployed. ";
  const evidenceNote = element("p", explanation, "muted");
  evidenceNote.append(pageLink("vulnerabilities", {filter:"deployment-potential"}, "Review potential exposure"));
  panel.append(exposure, evidenceNote);
  if (risk.limited) panel.append(element("p", "The records reviewed may not cover all saved priority or exposure evidence.", "muted"));
  if (!risk.priorities?.length) return;
  const list = element("ul", null, "attention-list");
  for (const finding of risk.priorities) {
    const item = element("li"), content = element("div");
    const params = {target:finding.target_id, filter:"priority-" + finding.priority, item:finding.id};
    content.append(badge(finding.priority.toUpperCase()), " ", element("strong", finding.title));
    const context = [finding.target_name, finding.action].filter(Boolean).join(" · ");
    if (context) content.append(element("p", context, "muted"));
    if (finding.reason) content.append(element("p", priorityReason(finding.reason), "muted"));
    item.append(content, pageLink("vulnerabilities", params, "Review finding", "control-link"));
    list.append(item);
  }
  panel.append(list);
}

const changeSeries = [
  ["new", "Newly tracked", "new"],
  ["changed", "State changed", "changed"],
  ["reopened", "Reopened after resolution", "reopened"],
  ["verified_resolved", "Verified resolved", "resolved"]
];

function renderOverviewChanges(panel, report) {
  const days = report.changes?.days || [];
  if (!days.length) {
    panel.append(element("p", "Change history is unavailable.", "muted"));
    return;
  }
  panel.append(element("p", "Recorded events for tracked findings by day (UTC).", "muted"));
  const controls = element("div", null, "trend-controls");
  controls.setAttribute("role", "group");
  controls.setAttribute("aria-label", "Security change period");
  const plot = element("div", null, "trend-plot");
  const announcement = element("p", null, "visually-hidden");
  announcement.setAttribute("role", "status");
  panel.append(controls, plot, announcement);
  const dateLabel = new Intl.DateTimeFormat(undefined, {month:"short", day:"numeric", timeZone:"UTC"});

  function selectRange(size, announce = false) {
    const window = days.slice(-size);
    const dates = window.map(day => dateLabel.format(new Date(day.date)));
    const scale = Math.max(1, ...window.flatMap(day => changeSeries.map(([key]) => day[key] ?? 0)));
    const details = element("details", null, "trend-values");
    const tableNode = element("table");
    tableNode.className = "trend-table";
    const head = element("thead"), headRow = element("tr");
    const body = element("tbody");
    for (const label of ["Date (UTC)", ...changeSeries.map(([, label]) => label)]) {
      const cell = element("th", label);
      cell.scope = "col";
      headRow.append(cell);
    }
    head.append(headRow);
    tableNode.append(head, body);
    details.append(element("summary", "Daily counts"), tableNode);
    plot.replaceChildren();
    const totals = [];
    for (const [key, label, tone] of changeSeries) {
      const values = window.map(day => day[key]);
      const count = values.some(value => value == null) ? null : values.reduce((sum, value) => sum + value, 0);
      const row = element("div", null, "trend-row");
      row.dataset.series = key;
      row.dataset.tone = tone;
      row.append(element("span", label), element("strong", overviewNumber(count), "metric-value"));
      totals.push(label + " " + overviewNumber(count));
      if (count != null) {
        const bars = element("div", null, "trend-bars");
        bars.setAttribute("aria-hidden", "true");
        for (const value of values) {
          const bar = element("span");
          bar.style.height = (100 * value / scale) + "%";
          bars.append(bar);
        }
        row.append(bars);
      }
      plot.append(row);
    }
    for (const [index, day] of window.entries()) {
      const tr = element("tr");
      const cell = element("th", dates[index]);
      cell.scope = "row";
      tr.append(cell);
      for (const [key] of changeSeries) tr.append(element("td", overviewNumber(day[key])));
      body.append(tr);
    }
    const axis = element("p", null, "trend-axis");
    axis.append(element("span", dates[0]), element("span", dates.at(-1)));
    plot.append(axis, details);
    if (announce) announcement.textContent = totals.join(", ");
    for (const control of controls.children) control.setAttribute("aria-pressed", String(Number(control.dataset.days) === size));
  }

  for (const size of [7, 30, 90]) {
    const control = element("button", size + " days", "secondary");
    control.type = "button";
    control.dataset.days = size;
    control.addEventListener("click", () => selectRange(size, true));
    controls.append(control);
  }
  selectRange(7);
  const previous = element("p", "The earlier Overview counted distinct advisory IDs first recorded in seven days. ", "muted");
  previous.append(pageLink("vulnerabilities", {filter:"new"},
    "New advisory IDs in 7 days: " + overviewNumber(report.counts.new_vulnerabilities)));
  const guide = element("details", null, "trend-values");
  guide.append(element("summary", "How events are counted"), previous,
    element("p", "The chart covers dated events for individual tracked findings. One advisory can affect several packages or projects.", "muted"));
  const links = element("div", null, "detail-actions");
  links.append(pageLink("vulnerabilities", {filter:"occurrence"}, "Tracked findings"),
    pageLink("remediation", {}, "Verification and reopening records"));
  guide.append(links);
  panel.append(guide);
  if (role === "project_auditor") panel.append(element("p",
    "This access level does not include verification and reopening history.", "muted"));
  if (report.changes.limited) panel.append(element("p", "Some finding events may be missing from the date range.", "muted"));
}

function renderOverview(panel, report) {
  const counts = report.counts;
  panel.replaceChildren(renderOverviewSummary(report));
  const reporting = overviewReportingNotes(report);
  if (reporting) panel.append(reporting);
  const grid = element("div", null, "overview-grid");
  const risk = overviewPanel("Risk priorities");
  renderOverviewRisk(risk, report);
  grid.append(renderAttention(report), risk);

  const total = severityLevels.reduce((sum, level) => sum + counts["current_" + level], 0);
  const severity = overviewPanel("Current findings", pageLink("vulnerabilities", {filter:"current"}, "View findings"));
  severity.append(element("p", overviewNumber(total) + (total === 1 ? " finding" : " findings") +
    " by highest recorded severity." +
    ((report.partial_reasons || []).some(reason => overviewFindingLimits.has(reason)) ? " Counts may be partial." : ""),
    "muted"), renderSeverity(counts, "current"));
  grid.append(severity);

  const changes = overviewPanel("Security changes", pageLink("activity", {}, "View activity"));
  renderOverviewChanges(changes, report);
  grid.append(changes);

  const monitoring = overviewPanel("Assessment coverage", counts.active_projects == null ?
    pageLink("projects", {}, "View projects") : pageLink("health", {}, "View health checks"));
  const coverage = element("div", null, "overview-stats inventory-stats");
  const unassessed = overviewStat(null, "Without a saved assessment", report.unassessed_projects,
    "evidence", {filter:"evaluation"});
  unassessed.append(element("small", "Projects’ selected inventories"));
  coverage.append(overviewStat("projects", "Registered projects", counts.projects, "projects"),
    unassessed);
  const latest = displayDate(report.assessment?.latest_assessment_at);
  monitoring.append(coverage);
  const assessmentNote = latest ? (report.assessment?.limited ? "Latest assessment in the available records · " :
    "Latest saved assessment for a selected inventory · ") + latest + ". " : report.assessment?.limited ?
    "The available records could not establish the date of the latest assessment. " :
    "The selected inventories have no saved assessment. ";
  const assessment = element("p", assessmentNote, "muted");
  assessment.append(pageLink("evidence", {filter:"evaluation"}, "Review saved assessments"));
  monitoring.append(assessment);
  const health = counts.active_projects == null ? null : element("div", null, "overview-health-detail");
  if (health) {
    renderOverviewHealth(health);
    monitoring.append(health);
  }
  grid.append(monitoring);

  const inventory = overviewPanel("Technology and dependency coverage", pageLink("technologies", {}, "View inventory"));
  inventory.append(element("p", "Identified in the selected inventories.", "muted"));
  const technology = element("div", null, "overview-stats inventory-stats");
  for (const [key, label, filter] of [
    ["languages", "Languages", "language"], ["frameworks", "Frameworks", "framework"],
    ["technologies", "Other technologies", "technology"], ["packages", "Software packages", "package"]
  ]) technology.append(overviewStat(key, label, counts[key], "technologies", {filter}));
  inventory.append(technology);
  grid.append(inventory);

  const history = element("details", null, "overview-history");
  const historicalTotal = severityLevels.reduce((sum, level) => sum + (counts["historical_" + level] ?? 0), 0);
  history.append(element("summary", "Historical findings · " + overviewNumber(historicalTotal)),
    element("p", "Findings from earlier assessments. A finding may also appear in the current view.", "muted"),
    renderSeverity(counts, "historical", false), pageLink("vulnerabilities", {filter:"history"}, "View historical findings"));
  panel.append(grid, history);
  return health;
}

function resultLink(route, row, label) {
  if (route.page === "projects") return pageLink("projects", {target:row.target_id}, label, "data-row-link");
  if (route.page === "vulnerabilities") return vulnerabilityDetailLink(route, row, label);
  const params = new URLSearchParams(route.params);
  params.set("item", row.id);
  return pageLink(route.page, params, label, "data-row-link");
}

function triageParams(row) {
  const report = row.details || {};
  if (row.kind !== "Grype provider match" && report.provider !== "grype") return null;
  if (!row.target_id || !report.evaluation) return null;
  const params = {target:row.target_id, evaluation:report.evaluation, scanner:"1"};
  if (report.severity) params.severity = report.severity;
  if (report.finding) params.finding = report.finding;
  return params;
}

function priorityLabel(value) {
  return {
    p0:"P0 · Highest", p1:"P1 · High", below_threshold:"Below urgent threshold",
    undetermined:"Undetermined"
  }[value] || "No saved decision";
}

function priorityReason(reason) {
  return ({
    "listed in CISA KEV":"CISA lists this vulnerability as known to be exploited.",
    "critical severity and high EPSS":"The assessment recorded critical severity and an elevated likelihood of exploitation.",
    "high severity and high EPSS":"The assessment recorded high severity and an elevated likelihood of exploitation.",
    "known ransomware association":"The assessment recorded a known association with ransomware.",
    "high severity on an installed component":"The assessment recorded high severity on installed software.",
    "matched approved deployment risk policy":"An approved deployment risk rule matched this finding.",
    "OSV reports malicious package activity for the matched version":"OSV reports malicious activity for the matched software version.",
    "supplied signals fall below urgent policy":"The available signals fell below the policy’s urgent threshold.",
    "supplied signals are insufficient for urgent policy":"The saved assessment lacked enough information to determine urgent priority."
  })[reason] || reason;
}

function deliveryLabel(value) {
  return ({
    pending:"Queued", leased:"Sending", retry_wait:"Retry scheduled",
    accepted:"Accepted by destination", delivered:"Accepted by destination"
  })[String(value).toLowerCase()] || readable(value);
}

function portfolioRecord(row) {
  const detail = row.details || {};
  const status = row.kind === "Notification" ? deliveryLabel(row.status) : row.status;
  if (row.kind === "Inventory") {
    return {title:"Inventory observation", description:detail.context ? "Context · " + readable(detail.context) : "", status};
  }
  if (row.kind === "Evaluation") {
    const provider = detail.provider === "grype" ? "Grype" : detail.provider;
    const description = detail.context ? "Inventory context · " + readable(detail.context) : "";
    return {title:provider ? provider + " assessment" : "Vulnerability assessment", description, status};
  }
  if (row.kind === "Notification") {
    return {title:row.title, description:detail.remediation != null ? "Verified fix update" : "Assessment update", status};
  }
  return {title:row.title, description:row.description, status};
}

function packageLabel(value) {
  const label = value?.replace(/^pkg:[^/]+\//, "").split(/[?#]/, 1)[0].replace(/@([^@]+)$/, " $1");
  if (!label) return label;
  try { return decodeURIComponent(label); }
  catch { return label; }
}

function priorityEvidenceGap(detail) {
  if (detail.decision?.priority !== "undetermined") return null;
  const signals = new Set(detail.missing_priority_signals || []);
  const gaps = [
    [signals.has("cvss"), "a CVSS severity score"],
    [signals.has("kev") || signals.has("epss") || signals.has("ransomware"), "complete exploitation intelligence"],
    [signals.has("installed"), "evidence of installation in the assessed environment"]
  ].filter(([missing]) => missing).map(([, label]) => label);
  if (!gaps.length) return null;
  const list = new Intl.ListFormat(undefined, {style:"long", type:"conjunction"}).format(gaps);
  return "The saved assessment lacks " + list + ".";
}

function findingSummary(panel, row, detail) {
  const decision = detail.decision;
  const exposure = detail.exposure || row.status;
  const matters = {
    "Confirmed deployment exposure":"A tracked finding matched the selected inventory marked as deployed. Production and runtime use require separate evidence.",
    "Potential deployment exposure":"The affected software was reported, and deployment exposure needs verification.",
    "Provider match on deployment inventory":"The scanner matched software in an inventory marked as deployed. A tracked deployment match needs separate verification.",
    "Test fixture location reported":"The scanner reported this software in a test fixture. Check where the software is used before assigning deployment impact.",
    "Inactive test data":"The saved assessment identified this match as inactive test data.",
    "Development dependency match":"The saved assessment places the dependency in development or build scope.",
    "Excluded dependency match":"The saved assessment places the dependency outside the included scope.",
    "Verified remediation":"A follow-up assessment verified the recorded fix.",
    "Advisory withdrawn":"The advisory was withdrawn in the saved evidence.",
    "No longer observed":"A later check stopped reporting the match. Fix verification is a separate recorded outcome.",
    "Open finding with earlier assessment":"This finding remains open. Its assessment predates the latest check.",
    "Historical match":"This finding was recorded against earlier evidence.",
    "Historical evidence":"This finding was recorded against earlier evidence.",
    "Historical provider match":"This scanner match comes from an earlier inventory."
  }[exposure];
  const reason = priorityEvidenceGap(detail) || priorityReason(decision?.reason);
  let review = decision?.action || "Review the recorded match and verify where the software is used.";
  if (detail.assessment_current === false) {
    review = "Review the latest assessment coverage before acting.";
  } else if (exposure === "Verified remediation") {
    review = "Review the verification history for the saved evidence.";
  } else if (!detail.current) {
    review = "Review the latest project evidence before acting on this record.";
  } else if (detail.fixed_version && (!decision || decision.action === "Review and plan remediation")) {
    review = "Review the published fixed version with the project owner and confirm where the dependency is used.";
  } else if (decision?.priority === "undetermined" && decision.action === "Review and plan remediation") {
    review = "Confirm where the dependency is used and check the saved advisory for a publisher-reported fix.";
  }
  const software = vulnerabilitySoftware(detail);
  const provider = findingProviderLabel(detail.provider) || "The saved assessment";
  const summary = element("dl", null, "record-summary");
  for (const [label, value] of [
    ["What happened", provider + " recorded this advisory" + (software ? " for " + software : "") +
      (row.target_name ? " in " + row.target_name : "") + "."],
    ["Why it matters", [matters, reason].filter(Boolean).join(" ") || "Review the saved evidence for this advisory’s scope."],
    ["Next step", review]
  ]) {
    const pair = element("div");
    pair.append(element("dt", label), element("dd", value));
    summary.append(pair);
  }
  panel.append(summary);
}

function vulnerabilityListParams(route) {
  const params = new URLSearchParams(route.params);
  for (const key of ["detail", "finding_target", "item", "legacy_source"]) params.delete(key);
  return params;
}

function vulnerabilityDetailLink(route, row, label) {
  const params = vulnerabilityListParams(route);
  params.set("detail", row.id);
  if (row.target_id != null) params.set("finding_target", row.target_id);
  return pageLink("vulnerabilities", params, label, "data-row-link");
}

function findingProviderLabel(provider) {
  return {osv:"OSV", grype:"Grype"}[provider?.toLowerCase()] || provider;
}

function vulnerabilitySoftware(detail) {
  return packageLabel(detail.purl) || detail.package ||
    [detail.package_name, detail.version].filter(Boolean).join(" ");
}

function vulnerabilityDisclosure(panel, label, signal, render) {
  const disclosure = element("details", null, "vulnerability-disclosure");
  disclosure.setAttribute("name", "vulnerability-detail-sections");
  const records = element("div", null, "vulnerability-disclosure-content");
  disclosure.append(element("summary", label), records);
  panel.append(disclosure);
  let pending = false, loaded = false;
  const active = () => !signal.aborted && disclosure.isConnected;
  async function load() {
    if (pending || loaded || !disclosure.open || !active()) return;
    pending = true;
    const status = element("p", "Loading " + label.toLowerCase() + "…", "muted");
    status.setAttribute("role", "status");
    records.replaceChildren(status);
    records.setAttribute("aria-busy", "true");
    try {
      const content = element("div");
      records.append(content);
      await render(content, active);
      loaded = active();
    } catch (error) {
      if (!active()) return;
      message(records, error.message);
      button(records, "Retry", load);
    } finally {
      pending = false;
      records.removeAttribute("aria-busy");
      status.remove();
    }
  }
  disclosure.addEventListener("toggle", load);
  return disclosure;
}

function findingSavedEvidenceLink(target, reference) {
  if (!target || !reference.evaluation) return "Reference unavailable";
  const triage = triageParams({target_id:target, details:reference});
  if (triage) return pageLink("vulnerabilities", triage, "Open scanner evidence");
  return pageLink("evidence", {target, evaluation:reference.evaluation,
    ...(reference.advisory ? {advisory:reference.advisory} : {})}, "Open saved advisory");
}

function renderVulnerabilityDetail(panel, route, report, signal) {
  const {row} = report, detail = row.details || {};
  const target = row.target_id, occurrence = detail.occurrence;
  const advisory = detail.advisory || row.title;
  const software = vulnerabilitySoftware(detail);
  const title = detail.advisory_title || (row.title !== advisory ? row.title : software || advisory);
  const decision = detail.decision;
  const priority = decision?.priority || detail.priority || "undetermined";
  const earlier = detail.assessment_current === false || detail.assessment_status === "outdated";
  const lifecycle = detail.lifecycle || detail.state;
  const exposure = detail.exposure || row.status;
  const locations = detail.locations || [];
  const shownLocations = locations.slice(0, 10).join(" · ") || "Location not recorded in this summary";
  const investigation = {id:occurrence, advisory_id:advisory, purl:detail.purl, state:detail.state};
  if (Object.hasOwn(detail, "active_exception_id")) investigation.active_exception_id = detail.active_exception_id;
  const heading = el("pageHeading");
  heading.textContent = title;
  el("breadcrumb").textContent = "Vulnerabilities / " + advisory;
  const meta = [advisory !== title ? advisory : "", software !== title ? software : ""].filter(Boolean).join(" · ");
  el("pageDescription").textContent = meta;
  el("pageDescription").hidden = !meta;
  document.title = title + " | Vulnerabilities | A.S.E.";
  const article = element("article", null, "panel vulnerability-detail");
  const badges = element("div", null, "detail-actions");
  const severity = badge(detail.severity && detail.severity !== "unknown" ? detail.severity : "Severity unknown");
  if (detail.severity && detail.severity !== "unknown") severity.append(" severity");
  const action = badge(priority === "undetermined" ? "Priority undetermined" : priorityLabel(priority));
  if (priority === "p0") action.dataset.tone = "critical";
  if (priority === "p1") action.dataset.tone = "high";
  if (earlier && decision) action.append(" · Earlier decision");
  badges.append(severity, action, badge(lifecycle || row.kind));
  article.append(badges);
  if (report.limited) article.append(element("p", "Only part of the saved reporting evidence could be reviewed.", "muted"));
  if (earlier) article.append(element("p", "The saved assessment is out of date. Review the latest project evidence before acting.", "muted"));
  if (detail.assessment_status === "partial") article.append(element("p", "The saved assessment has partial evidence.", "muted"));
  if (detail.assessment_status === "missing") article.append(element("p", "An assessment is missing for this finding.", "muted"));
  if (detail.advisory_summary) article.append(element("p", detail.advisory_summary));
  findingSummary(article, row, detail);
  article.append(element("h2", "Affected software and project"), facts([
    ["Software", software || "Package identity unavailable"],
    ["Version", detail.version, "technical-id"],
    ["Project", row.target_name || "Project unavailable"],
    ["Component locations", shownLocations + (locations.length > 10 ? " · More in the advanced finding record" : "")],
    ["Dependency scope", detail.dependency_scope && readable(detail.dependency_scope)],
    ["Dependency use", detail.applicability && detail.applicability !== detail.dependency_scope
      ? readable(detail.applicability) : null]
  ]));
  const links = element("div", null, "detail-actions");
  if (target) links.append(pageLink("projects", {target}, "Open project", "control-link"));
  if (target && detail.observation) links.append(pageLink("evidence", {target, inventory:detail.observation}, "Open saved inventory", "control-link"));
  if (links.childElementCount) article.append(links);
  article.append(element("h2", "Deployment and reachability"), facts([
    ["Applicability", exposure || "Deployment evidence unavailable"],
    ["Inventory context", detail.context && readable(detail.context)],
    ["Runtime reachability", decision?.reachability_status && ({
      reachable:"A path was found in the checked scope", scoped_negative:"No path found within the checked scope",
      unsupported:"The current check does not cover this case"
    }[decision.reachability_status] || readable(decision.reachability_status)) || "Unknown"]
  ]));
  if (target && detail.purl && reachabilityRoute(detail.purl)) {
    vulnerabilityDisclosure(article, "Saved dependency and reachability evidence", signal, async (records, active) => {
      await showFindingReachability(records, target, investigation, active, signal);
      if (active()) records.append(pageLink("projects", {target, section:"technologies"}, "Explore the project dependency graph"));
    });
  } else if (target) {
    article.append(pageLink("projects", {target, section:"technologies"}, "Explore the project dependency graph"));
  }
  article.append(element("h2", "Remediation"), facts([
    ["Fix availability", vulnerabilityFix[detail.fix_availability] ||
      (detail.fixed_version ? vulnerabilityFix.available : vulnerabilityFix.unknown)],
    [detail.provider === "OSV" ? "Publisher-reported fixed version" : "Provider-reported fixed version", detail.fixed_version],
    ["Verification", exposure === "Verified remediation" ? exposure : detail.remediation_status && readable(detail.remediation_status)]
  ]));
  if (target && detail.purl) vulnerabilityDisclosure(article, "Saved update plan", signal,
    (records, active) => showFindingPlan(records, target, investigation, active, signal));
  if (target && occurrence && role !== "project_auditor") vulnerabilityDisclosure(article, "Verification history", signal,
    records => showVerificationHistory(records, target, occurrence, true, signal));
  article.append(element("h2", "Finding lifecycle"), facts([
    ["Lifecycle", lifecycle ? readable(lifecycle) : "No tracked occurrence linked"],
    ["First detected", displayDate(detail.first_seen || detail.first_recorded)],
    ["Recorded on", !detail.first_seen && !detail.first_recorded ? displayDate(row.date) : null],
    ["Last matching scan", displayDate(detail.last_seen)],
    ["Last matching assessment", displayDate(detail.last_evaluated_at)],
    ["Recorded assessment", detail.evaluation && "#" + detail.evaluation, "technical-id"],
    ["State assessment", detail.state_evaluation && "#" + detail.state_evaluation, "technical-id"]
  ]));
  if (target && occurrence) vulnerabilityDisclosure(article, "Detection, resolution and reopening history", signal,
    records => showOccurrenceHistory(records, target, occurrence, true, signal, detail.first_evaluation));
  article.append(element("h2", "Provider and risk evidence"), facts([
    ["Providers", detail.providers?.map(findingProviderLabel).join(", ") ||
      findingProviderLabel(detail.provider) || "Provider unavailable"],
    [earlier && decision ? "Previous evaluated priority" : "Evaluated priority", priorityLabel(priority)],
    ["Risk reasoning", decision ? priorityReason(decision.reason) : "No saved policy decision"],
    ["Known exploitation", ({
      known:"Listed in saved CISA KEV evidence", not_listed:"No listing in saved CISA KEV evidence",
      unknown:"Evidence unavailable"
    })[detail.exploitation]],
    ["Missing evidence", priorityEvidenceGap(detail)],
    ["Possible higher policy priority", decision?.possible_higher_priority && priorityLabel(decision.possible_higher_priority)]
  ]));
  vulnerabilityDisclosure(article, "Advisory and correlated provider records", signal, records => {
    const related = detail.correlated_evidence || [];
    if (related.length) {
      projectRecordPages(records, "Correlated evidence", ["Provider", "Advisory", "Severity", "Saved record"],
        related, reference => [findingProviderLabel(reference.provider), reference.advisory, badge(reference.severity),
          findingSavedEvidenceLink(target, reference)]);
      if (detail.correlated_evidence_count > related.length) records.append(element("p",
        related.length.toLocaleString() + " of " + detail.correlated_evidence_count.toLocaleString() +
        " evidence references are shown here. Open the saved assessments to review original records.", "muted"));
    } else {
      records.append(element("p", "No linked provider correlation is recorded for this finding.", "muted"));
    }
    if (target) showSavedEvidence(records, row, false, 1, signal);
  });
  if (target && occurrence && role !== "project_auditor") vulnerabilityDisclosure(article, "Exception history", signal,
    records => showExceptionHistory(records, target, investigation, true, signal,
      Object.hasOwn(investigation, "active_exception_id")));
  vulnerabilityDisclosure(article, "Advanced technical records", signal, records => {
    if (target && detail.evaluation) records.append(pageLink("evidence", {target, evaluation:detail.evaluation},
      "Open full saved assessment", "control-link"));
    const triage = triageParams(row);
    if (triage) records.append(pageLink("vulnerabilities", triage, "Review scanner evidence", "control-link"));
    evidence(records, "Finding record", detail);
  });
  panel.replaceChildren(pageLink("vulnerabilities", vulnerabilityListParams(route), "Back to vulnerabilities", "back-link"), article);
  heading.focus({preventScroll:true});
}

function showPortfolioDetail(row, route) {
  const holder = el("resultDetail");
  const panel = element("article", null, "panel result-details");
  const header = element("div", null, "section-heading");
  const params = new URLSearchParams(route.params);
  params.delete("item");
  const record = portfolioRecord(row);
  header.append(element("h2", record.title), pageLink(route.page, params, "Close detail"));
  panel.append(header);
  const detail = row.details || {};
  if (row.kind === "Remediation") {
    panel.append(element("p", detail.reopened_evaluation
      ? "The finding was verified as fixed and matched again in a later assessment. Review the current finding and its verification history."
      : "A follow-up assessment verified the fix. Open the verification history for the recorded evidence."));
  } else if (record.description) {
    panel.append(element("p", record.description));
  }
  if (detail.current && detail.assessment_current === false) {
    panel.append(element("p", "Earlier assessment. The priority below reflects the last recorded decision.", "muted"));
  }
  panel.append(facts([
    ["Status", record.status], ["Project", row.target_name],
    [row.kind === "Remediation" ? "Verified on" : "Recorded", displayDate(row.date)],
    ["First matching scan", detail.first_seen && displayDate(detail.first_seen)],
    ["Last matching scan", detail.last_seen && displayDate(detail.last_seen)],
    ["Last matching assessment", detail.last_evaluated_at && displayDate(detail.last_evaluated_at)],
    ["Provider", detail.provider === "grype" ? "Grype" : detail.provider], ["Version", detail.version],
    ["Inventory context", detail.context && readable(detail.context)],
    ["Dependency scope", detail.dependency_scope && readable(detail.dependency_scope)],
    ["Dependency use", detail.applicability && detail.applicability !== detail.dependency_scope
      ? readable(detail.applicability) : null],
    ["Runtime evidence", detail.decision?.reachability_status && ({
      reachable:"A path was found in the checked scope", scoped_negative:"No path found within the checked scope",
      unsupported:"The current check does not cover this case"
    }[detail.decision.reachability_status] || readable(detail.decision.reachability_status))],
    ["Provider-reported fixed version", detail.fixed_version]
  ]));
  const actions = element("div", null, "detail-actions");
  if (row.target_id) actions.append(pageLink("projects", {target:row.target_id}, "Open project", "control-link"));
  if (row.kind === "Remediation" && detail.reopened_evaluation) {
    actions.append(pageLink("vulnerabilities", {target:row.target_id, q:row.title}, "Review current finding", "control-link"));
  }
  if (route.page === "activity" && row.kind === "Notification" && row.target_id) {
    actions.append(pageLink("notifications", {target:row.target_id}, "Review project deliveries", "control-link"));
  }
  if (actions.childElementCount) panel.append(actions);
  if (route.page === "activity" && row.target_id) showSavedEvidence(panel, row);
  if (row.kind === "Remediation" && role !== "project_auditor" && row.target_id && detail.occurrence) {
    showVerificationHistory(panel, row.target_id, detail.occurrence);
  }
  evidence(panel, "Technical record", detail);
  holder.replaceChildren(panel);
  header.querySelector("h2").tabIndex = -1;
  header.querySelector("h2").focus({preventScroll:true});
  holder.scrollIntoView({block:"start"});
}

function findingHistoryPages(panel, open, label, load, render, signal) {
  const records = element("section", null, "project-records");
  const current = generation;
  const cursors = [0];
  let pending = false, status;
  panel.append(records);
  async function readPage(page = 0, after = 0) {
    if (pending || signal?.aborted) return;
    pending = true;
    status?.remove();
    status = element("p", "Loading " + label.toLowerCase() + "…", "muted");
    status.setAttribute("role", "status");
    records.prepend(status);
    try {
      const report = await load(after);
      if (signal?.aborted || current !== generation || !records.isConnected) return;
      cursors[page] = after;
      records.replaceChildren();
      render(records, report, readPage);
      if (page) button(records, "Previous " + label.toLowerCase() + " records", () => readPage(page - 1, cursors[page - 1]));
      if (report.next_after > after) button(records, "More " + label.toLowerCase() + " records", () => readPage(page + 1, report.next_after));
    } catch (error) {
      if (!signal?.aborted && current === generation && records.isConnected) {
        status.textContent = error.message;
        status.className = "status";
        status.dataset.tone = "error";
        if (open && !records.querySelector("button")) button(records, "Retry", () => readPage(page, after));
      }
    } finally {
      pending = false;
      if (!status.dataset.tone) status.remove();
    }
  }
  if (open) return readPage();
  button(records, label === "Verification" ? "View verification history" : "View finding state history", () => readPage());
}

function showOccurrenceHistory(panel, target, occurrence, open = false, signal, firstEvaluation) {
  return findingHistoryPages(panel, open, "State", after => {
    const query = new URLSearchParams({occurrence, after});
    return api("targets/" + target + "/lifecycle?" + query, {signal});
  }, (records, report) => {
    if (report.states.length) {
      table(records, "Finding state history", ["Recorded", "State", "Evaluation", "Record"],
        report.states.map(record => [displayDate(record.evaluated_at), badge(record.state),
          "#" + record.evaluation_id, record.baseline ? "State at upgrade" :
            record.evaluation_id === firstEvaluation ? "First tracked state" :
            firstEvaluation && record.state === "observed" ? "Observed after state change" : "State change"]),
        {stacked:true});
    } else {
      records.append(element("p", "No finding state history has been recorded.", "muted"));
    }
    evidence(records, "Advanced finding history", report);
  }, signal);
}

async function showVerificationHistory(panel, target, occurrence, open = false, signal, verification) {
  const path = "targets/" + target + "/remediations/" + occurrence;
  const load = after => api(path + "?after=" + after, {signal});
  const render = (records, report) => {
    const dedicated = panel.classList.contains("remediation-detail");
    table(records, verification ? "Verification #" + verification : "Verification history",
      ["Verified on", "Fixed packages", "Verification scan", "Status"], report.remediations.map(record => [
        dedicated ? pageLink("remediation", {target, occurrence, verification:record.id}, displayDate(record.resolved_at), "data-row-link") :
          displayDate(record.resolved_at),
        record.fixed_purls?.join(", ") || "—",
        record.fixed_scan_id ? "#" + record.fixed_scan_id : "—",
        badge(record.reopened_evaluation_id ? "Reopened after verification" : "Verified remediation")
        ]), {stacked:true, emptyMessage:verification ? "The requested verification record is unavailable." :
          "No verified remediation is recorded for this occurrence."});
    evidence(records, "Advanced verification evidence", report);
  };
  if (!verification) return findingHistoryPages(panel, open, "Verification", load, render, signal);
  const current = generation;
  const report = await api(path + "?verification=" + verification, {signal});
  if (signal?.aborted || current !== generation) return;
  const [record] = report.remediations;
  const records = element("section", null, "project-records");
  panel.append(pageLink("remediation", {target, occurrence}, "View all verifications for this occurrence", "control-link"), records);
  if (record) renderVerificationRecord(records, target, occurrence, record);
  else message(records, "The requested verification record is unavailable.");
}

function renderVerificationRecord(panel, target, occurrence, record) {
  const reopened = record.reopened_evaluation_id;
  panel.append(element("h3", record.advisory_id || "Verification #" + record.id),
    badge(reopened ? "Reopened after verification" : "Verified resolution"),
    facts([
      ["Affected package", packageLabel(record.affected_purl)],
      ["Verified on", displayDate(record.resolved_at)],
      ["Fixed packages", record.fixed_purls?.map(packageLabel).join(", ")],
      ["Verification provider", findingProviderLabel(record.provider)],
      ["Verification scan", record.fixed_scan_id ? "#" + record.fixed_scan_id : null],
      ["Grype cross-check", record.grype_check_scan_id ? "Scan #" + record.grype_check_scan_id : null],
      ["Advisory revision or catalog", record.advisory_modified]
    ]));
  const links = element("div", null, "detail-actions");
  links.append(pageLink("projects", {target}, "Project", "control-link"),
    pageLink("vulnerabilities", {detail:"occurrence-" + occurrence, finding_target:target}, "Affected finding", "control-link"));
  if (record.affected_evaluation_id) links.append(pageLink("evidence", {target, evaluation:record.affected_evaluation_id},
    "Affected assessment", "control-link"));
  if (record.fixed_observation_id) links.append(pageLink("evidence", {target, inventory:record.fixed_observation_id},
    "Fixed inventory observation", "control-link"));
  if (reopened) links.append(pageLink("evidence", {target, evaluation:reopened}, "Reopening assessment", "control-link"));
  panel.append(links);
  evidence(panel, "Advanced verification evidence", record);
}

function showExceptionHistory(panel, target, row, open = false, signal, allowChanges = true) {
  return findingHistoryPages(panel, open, "Exception",
    after => api("targets/" + target + "/exceptions/" + row.id + "?after=" + after, {signal}),
    (records, report, readPage) => {
      table(records, "Notification exceptions", ["Status", "Granted", "Expires", "Operator", "Reason", "Revocation"],
        report.exceptions.map(record => [badge(record.status), displayDate(record.granted_at), displayDate(record.expires_at),
          record.granted_by, record.reason, [displayDate(record.revoked_at), record.revoked_by, record.revocation_reason]
            .filter(Boolean).join(" · ") || "—"]), {stacked:true, emptyMessage:"No exceptions are recorded for this occurrence."});
      if (role === "operator" && allowChanges) {
        exceptionForm(records, row, target, readPage);
      }
      evidence(records, "Advanced exception records", report);
    }, signal);
}

function showSavedEvidence(panel, row, open = false, firstPage = 1, signal, dedicated = false) {
  const details = row.details || {};
  const kind = details.evaluation ? "evaluation" : details.observation ? "inventory" : null;
  if (!kind) return;
  const record = kind === "evaluation" ? details.evaluation : details.observation;
  const records = element("section", null, "project-records");
  panel.append(records);
  const current = generation;
  const advisory = kind === "evaluation" ? details.advisory : null;
  let pending = false;
  async function readPage(page) {
    if (pending || signal?.aborted) return;
    pending = true;
    const status = element("p", "Loading saved evidence…", "muted");
    status.setAttribute("role", "status");
    records.append(status);
    records.setAttribute("aria-busy", "true");
    try {
      const query = new URLSearchParams({target:row.target_id, page});
      if (advisory) query.set("advisory", advisory);
      const report = await api("portfolio/evidence/" + kind + "/" + record + "?" + query, {signal});
      if (signal?.aborted || current !== generation || !records.isConnected) return;
      records.replaceChildren();
      if (!dedicated) {
        records.append(facts([
          ["Provider", findingProviderLabel(report.details.provider)], ["Status", report.status],
          ["Recorded", displayDate(report.date)],
          ["Inventory context", report.details.context && readable(report.details.context)]
        ]));
        if (kind === "evaluation") renderAssessmentCoverage(records, report.details);
      }
      table(records, kind === "inventory" ? "Saved inventory components" : "Saved evaluation records",
        ["Record", "Type", "Status", "Evidence"], report.rows.map(entry => {
          const match = entry.details;
          const title = element("div");
          if (dedicated && match.finding) {
            title.append(pageLink("vulnerabilities", {
              detail:match.vulnerability_id || "grype-" + record + "-" + match.finding,
              finding_target:row.target_id, legacy_source:"1"
            }, entry.title, "data-row-link"));
          } else {
            title.textContent = entry.title;
          }
          if (entry.description) title.append(element("small", entry.description, "cell-description"));
          const raw = element("div");
          if (match.matched_packages?.length) {
            const expands = element("details");
            expands.append(element("summary", match.matched_packages.length.toLocaleString() + " matching packages"));
            expands.addEventListener("toggle", () => {
              projectRecordPages(expands, null, ["Software","Severity","Priority","Dependency use"], match.matched_packages,
                item => [dedicated && item.vulnerability_id ? pageLink("vulnerabilities",
                  {detail:item.vulnerability_id, finding_target:row.target_id}, packageLabel(item.purl)) :
                  packageLabel(item.purl), readable(item.severity), priorityLabel(item.decision?.priority),
                  readable(item.applicability || item.dependency_scope)]);
            }, {once:true});
            raw.append(expands);
          }
          if (dedicated && match.advisory) raw.append(pageLink("vulnerabilities",
            {target:row.target_id, advisory:match.advisory}, "Browse findings for this advisory"));
          if (match.fix) raw.append(facts([
            ["Reported fix", match.fix.state && readable(match.fix.state)],
            ["Reported fixed versions", match.fix.versions?.join(", ")]
          ]));
          if (match.ref) raw.append(facts([
            ["Component reference", match.ref], ["Parent reference", match.parent_ref],
            ["Declared relationships", match.dependencies?.length]
          ]));
          evidence(raw, "Recorded evidence", match);
          return [title, readable(entry.kind), badge(entry.status), raw];
        }), {stacked:true, emptyMessage:advisory ? "The saved assessment has no record with this advisory ID." :
          kind === "inventory" ? "This inventory has no saved component records." : "This assessment has no saved finding records."});
      if (advisory) records.append(pageLink("evidence", {target:row.target_id, evaluation:record}, "View full assessment", "control-link"));
      if (report.pages > 1) {
        const controls = element("div", null, "pagination");
        if (report.page > 1) button(controls, "Previous evidence page", () => readPage(report.page - 1));
        controls.append(element("span", "Page " + report.page + " of " + report.pages));
        if (report.page < report.pages) button(controls, "Next evidence page", () => readPage(report.page + 1));
        records.append(controls);
      }
    } finally {
      status.remove();
      records.removeAttribute("aria-busy");
      pending = false;
    }
  }
  if (open) return readPage(firstPage);
  button(records, kind === "inventory" ? "View recorded components" : advisory ? "View exact advisory evidence" : "View saved assessment", () => readPage(1));
}

function renderAssessmentCoverage(panel, detail) {
  const coverage = detail.coverage;
  if (!coverage) {
    panel.append(element("p", "Coverage details are unavailable for this assessment.", "muted"));
    return;
  }
  if (detail.provider?.toLowerCase() === "grype") {
    panel.append(facts([
      ["Inventory components", coverage.inventory_components],
      ["Recorded matches", coverage.provider_matches],
      ["Provider-ignored matches", coverage.provider_ignored_matches]
    ]));
  } else if (detail.provider?.toLowerCase() === "osv") {
    panel.append(facts([
      ["Package selectors checked", coverage.package_queries],
      ["Eligible selectors outside the reviewed set", coverage.excluded_selectors],
      ["Component records without an eligible selector", coverage.skipped_components]
    ]));
  }
  evidence(panel, "Assessment coverage details", coverage);
}

function evidenceHeading(title, description) {
  const heading = el("pageHeading");
  heading.textContent = title;
  el("breadcrumb").textContent = "Evidence / " + description;
  el("pageDescription").textContent = description;
  el("pageDescription").hidden = false;
  document.title = title + " | Evidence | A.S.E.";
  return heading;
}

function renderOriginalEvidence(panel, label, path, target, type, id, signal) {
  const previewLimit = 64 * 1024;
  const query = new URLSearchParams({target, raw:type});
  evidence(panel, label, async () => {
    const file = await api(path + "?" + query, {responseType:"blob", signal, allowMissing:true});
    if (!file) throw new Error("The original evidence file is unavailable.");
    return {file, text:await file.slice(0, previewLimit).text()};
  }, ({file, text}) => {
    const content = element("div", null, "original-evidence");
    if (file.size > previewLimit) {
      content.append(element("p", "Preview shows the first 64 KiB. Download the complete original file.", "muted"));
    }
    const preview = element("pre", text);
    preview.tabIndex = 0;
    preview.setAttribute("aria-label", label + " preview");
    content.append(preview, jsonDownload(file, "Download original JSON", "ase-" + type + "-" + id + ".json", signal));
    return content;
  });
}

function jsonDownload(file, label, filename, signal) {
  const link = element("a", label, "control-link");
  const url = URL.createObjectURL(file);
  signal.addEventListener("abort", () => URL.revokeObjectURL(url), {once:true});
  link.href = url;
  link.download = filename;
  return link;
}

function renderEvidenceTrail(panel, report, target, inventory) {
  const detail = report.details;
  const trail = overviewPanel("Evidence relationships");
  const stages = element("ol", null, "evidence-trail");
  const projectStage = element("li");
  projectStage.append(pageLink("projects", {target}, report.target_name || "Project #" + target));
  stages.append(projectStage);
  const inventoryStage = element("li");
  if (inventory) inventoryStage.append(element("strong", "Inventory #" + detail.observation));
  else if (detail.observation) inventoryStage.append(pageLink("evidence",
    {target, inventory:detail.observation}, "Inventory #" + detail.observation));
  else inventoryStage.append(element("span", "Inventory reference unavailable", "muted"));
  stages.append(inventoryStage);
  if (!inventory) {
    const assessmentStage = element("li");
    assessmentStage.append(element("strong", "Assessment #" + detail.evaluation));
    stages.append(assessmentStage);
  }
  trail.append(stages);
  const assessments = detail.related_assessments || [];
  if (inventory && assessments.length) {
    projectRecordPages(trail, "Assessments for this inventory", ["Assessment", "Recorded"], assessments,
      row => [pageLink("evidence", {target, evaluation:row.evaluation},
        (findingProviderLabel(row.provider) || "Provider") + " assessment #" + row.evaluation), displayDate(row.date)]);
    if (detail.more_related_assessments) trail.append(element("p", "Additional assessments are available in the Evidence list.", "muted"));
  } else if (inventory) {
    trail.append(element("p", "No linked assessments are available for this inventory.", "muted"));
  }
  const remediations = detail.related_remediations || [];
  if (remediations.length && role !== "project_auditor") {
    projectRecordPages(trail, "Linked verified remediations", ["Finding", "Verification"], remediations,
      row => [pageLink("vulnerabilities", {detail:"occurrence-" + row.occurrence, finding_target:target}, row.advisory),
        pageLink("remediation", {target, occurrence:row.occurrence, verification:row.id}, "Verification #" + row.id)]);
    if (detail.more_related_remediations) trail.append(element("p", "Additional linked records are available in Remediation.", "muted"));
  }
  panel.append(trail);
}

async function renderEvidenceDetail(panel, route, record, signal) {
  const listParams = evidenceListParams(route);
  const back = pageLink("evidence", listParams, "Back to Evidence", "back-link");
  const article = element("article", null, "evidence-detail");
  panel.replaceChildren(back, article);
  if (record.kind === "import") {
    article.classList.add("panel");
    renderBehaviorImport(article, listParams, signal);
    el("pageHeading").focus({preventScroll:true});
    return;
  }
  if (record.kind === "behavior") {
    if (role === "project_auditor") {
      message(article, "This session cannot open the linked package review.");
      return;
    }
    message(article, "Loading package review…");
    try {
      await showBehavior(article, record.id, listParams, signal);
      if (!signal.aborted) el("pageHeading").focus({preventScroll:true});
    } catch (error) {
      if (signal.aborted) return;
      message(article, error.status === 404 ? "The saved package review is unavailable." : error.message);
      if (![403, 404].includes(error.status)) button(article, "Try again", () => renderRoute());
    }
    return;
  }
  const current = generation;
  const routeTarget = record.target || route.target;
  const inventory = record.kind === "inventory";
  const advisory = inventory ? null : route.params.get("advisory");
  const path = "portfolio/evidence/" + record.kind + "/" + record.id;
  message(article, "Loading saved " + (inventory ? "inventory" : "assessment") + "…");
  const query = new URLSearchParams({summary:"true"});
  if (routeTarget) query.set("target", routeTarget);
  let report;
  try {
    report = await api(path + "?" + query, {signal});
  } catch (error) {
    if (signal.aborted || current !== generation) return;
    message(article, error.status === 404 ? "The saved record is unavailable for this project." : error.message);
    if (![403, 404].includes(error.status)) button(article, "Try again", () => renderRoute());
    return;
  }
  if (signal.aborted || current !== generation) return;
  const detail = report.details;
  const provider = detail.provider ? evidenceProviderLabel(detail.provider) : null;
  const target = report.target_id || routeTarget;
  const title = inventory ? "Inventory observation #" + record.id :
    (provider || "Provider") + " assessment #" + record.id;
  const heading = evidenceHeading(title, report.target_name || "Project #" + target);
  const overview = overviewPanel(inventory ? "Inventory overview" : "Assessment overview");
  if (inventory) {
    const generators = detail.generators?.slice(0, 5).map(tool => [tool.name, tool.version].filter(Boolean).join(" "))
      .filter(Boolean).join(", ");
    overview.append(facts([
      ["Selection", report.status === "Current" ? "Selected inventory" : "Historical inventory"],
      ["Recorded", displayDate(report.date)], ["SBOM timestamp", displayDate(detail.collected_at) || "Unavailable"],
      ["Components", detail.component_count], ["Snapshot", detail.snapshot && "#" + detail.snapshot],
      ["Format", [detail.format, detail.spec_version].filter(Boolean).join(" ")],
      ["Origin", readable(detail.origin)], ["Provider", provider || generators || "Unavailable"],
      ["Generator", provider && generators], ["Dependency records", detail.dependency_records],
      ["Inventory context", readable(detail.context)],
      ["Snapshot SHA-256", detail.digest || "Digest unavailable", detail.digest ? "technical-id" : null]
    ]));
  } else {
    const coverageStatus = detail.coverage_status || detail.coverage?.status;
    const metadata = detail.provider_metadata;
    overview.append(facts([
      ["Provider", provider || "Provider unavailable"],
      ["Provider version", metadata?.version], ["Provider catalog built", displayDate(metadata?.database?.built)],
      ["Recorded", displayDate(report.date)], ["Scan completed", displayDate(detail.scanned_at)],
      ["Inventory selection", detail.current_inventory ? "Selected inventory" : "Historical inventory"],
      ["Assessment recency", detail.current ? "Latest saved for this provider and selected inventory" :
        detail.current_inventory ? "Earlier assessment for selected inventory" : "Assessment of earlier inventory"],
      ["Scan freshness", ({current:"Within the 24-hour freshness window", stale:"Outside the 24-hour freshness window",
        unknown:"Scan age unavailable"})[detail.freshness] || "Scan age unavailable"],
      ["Assessment coverage", ({partial:"Incomplete", queried:"Package selectors queried",
        provider_report_only:"Provider report only", unavailable:"Unavailable"})[coverageStatus] || "Unavailable"],
      ["Inventory components", detail.component_count], ["Scan", detail.scan && "#" + detail.scan],
      ["Inventory context", readable(detail.context)],
      ["Inventory SHA-256", detail.digest || "Digest unavailable", detail.digest ? "technical-id" : null]
    ]));
    if (coverageStatus === "partial" || coverageStatus === "incomplete") {
      overview.append(element("p", "Coverage is incomplete. Findings describe only the scope recorded by this provider.", "muted"));
    }
    renderAssessmentCoverage(overview, detail);
  }
  if (detail.context !== "deployed") {
    overview.append(element("p", "Deployment context is unavailable or unconfirmed. This record cannot establish production exposure.", "muted"));
  } else {
    overview.append(element("p", "The saved context marks this inventory as deployed. Production use and runtime reachability require separate evidence.", "muted"));
  }
  article.replaceChildren(overview);
  renderEvidenceTrail(article, report, target, inventory);
  const saved = overviewPanel(inventory ? "Component evidence" : "Finding evidence");
  if (detail.available === false) {
    saved.append(element("p", "Structured records are unavailable. Open Original evidence to check for the saved source file.", "muted"));
  } else {
    if (!inventory) saved.append(facts([["Saved finding records", report.total]]));
    const details = inventory ? {observation:record.id} : {evaluation:record.id, advisory};
    const disclosure = vulnerabilityDisclosure(saved, inventory ? "View saved components" :
      advisory ? "View saved advisory " + advisory : "View saved findings", signal,
      records => showSavedEvidence(records, {target_id:target, details}, true, record.page || 1, signal, true));
    if (advisory || record.page > 1) disclosure.open = true;
  }
  article.append(saved);
  const technical = overviewPanel("Original evidence");
  renderOriginalEvidence(technical, inventory ? "Load original SBOM JSON" : "Load saved assessment JSON",
    path, target, inventory ? "inventory" : "evaluation", record.id, signal);
  if (!inventory && provider) {
    renderOriginalEvidence(technical, "Load saved " + provider + " provider JSON", path, target, "provider", record.id, signal);
  }
  evidence(technical, "Saved evidence metadata", detail);
  article.append(technical);
  heading.focus({preventScroll:true});
}

const vulnerabilityScopes = [
  ["current", "Current findings"], ["history", "Historical findings"],
  ["resolved", "Resolved findings"], ["reopened", "Reopened findings"],
  ["occurrence", "Tracked occurrences"], ["new", "New advisories (7 days)"],
  ["advisory", "Distinct advisory IDs"], ["provider-match", "Raw Grype matches"]
];
const vulnerabilityQueryKeys = ["q", "filter", "target", "page", "sort", "purl", "scope", "severity", "priority",
  "deployment", "fix", "provider", "advisory", "software", "detected_since", "exception", "exploitation", "group_by"];
const vulnerabilityGroups = [["advisory", "Advisory"], ["software", "Affected software"], ["project", "Project"]];
const vulnerabilityDeployment = {
  confirmed:"Confirmed deployment", potential:"Potential exposure", excluded:"Excluded by saved evidence", unknown:"Unknown"
};
const vulnerabilityFix = {
  available:"Reported fix available", verified:"Verified fix", unknown:"Fix availability unknown", unavailable:"No reported fix"
};

function vulnerabilityLegacyCriterion(filter) {
  const match = /^(priority)-(p[01])$|^(deployment)-(confirmed|potential)$/.exec(filter || "");
  return match && [match[1] || match[3], match[2] || match[4]];
}

function vulnerabilitySpecialScope(value) {
  return ["new", "advisory", "provider-match"].includes(value);
}

function vulnerabilityParams(route) {
  const params = new URLSearchParams([...route.params].filter(([key, value]) =>
    vulnerabilityQueryKeys.includes(key) && value && (key !== "target" || positiveId(value))));
  const legacy = params.get("filter") || "";
  const severity = /^(current|historical)-(critical|high|medium|low|negligible|unknown)$/.exec(legacy);
  if (!params.has("scope")) {
    const legacyScope = vulnerabilityScopes.some(([value]) => value === legacy) && !vulnerabilitySpecialScope(legacy);
    params.set("scope", severity?.[1] === "historical" ? "history" : legacyScope ? legacy : "current");
  }
  if (severity && !params.has("severity")) params.set("severity", severity[2]);
  if (!vulnerabilitySpecialScope(legacy) && !vulnerabilityLegacyCriterion(legacy)) params.delete("filter");
  return params;
}

function renderVulnerabilityFilters(holder, params) {
  const form = element("form", null, "vulnerability-filters");
  form.setAttribute("role", "search");
  const legacyFilter = params.get("filter");
  const legacy = vulnerabilityLegacyCriterion(legacyFilter);
  const field = (container, name, label, options, type = "search") => {
    const wrapper = element("label", label);
    const input = element(options ? "select" : "input");
    input.name = name;
    input.id = ({q:"portfolioSearch", view:"portfolioFilter", target:"portfolioTarget"})[name] || "vulnerability-" + name;
    if (options) {
      input.append(...options.map(([value, text]) => new Option(text, value)));
    } else {
      input.type = type;
      if (type === "search") input.maxLength = 120;
    }
    const value = name === "view" ? vulnerabilitySpecialScope(legacyFilter) ? legacyFilter : params.get("scope") :
      params.get(name) || (legacy?.[0] === name ? legacy[1] : "");
    input.value = name === "sort" && value === "priority" ? "" : value || "";
    wrapper.append(input);
    container.append(wrapper);
  };
  field(form, "q", "Search advisory or package");
  field(form, "view", "Finding scope", vulnerabilityScopes);
  field(form, "severity", "Severity", [["", "All severities"], ...severityLevels.map(level => [level, readable(level)])]);
  field(form, "priority", "Action priority", [["", "All priorities"],
    ...["p0", "p1", "below_threshold", "undetermined"].map(value => [value, priorityLabel(value)])]);
  if (sessionTargets.length) field(form, "target", "Project", [["", "All projects"],
    ...sessionTargets.map(target => [String(target.id), target.name])]);
  field(form, "group_by", "Group by", [["", "No grouping"], ...vulnerabilityGroups]);
  field(form, "sort", "Sort by", [
    ["", "Action priority"], ["severity", "Severity"], ["recent", "Recently recorded"],
    ["advisory", "Advisory"], ["software", "Affected software"], ["project", "Project"]
  ]);
  const advanced = element("details", null, "vulnerability-more-filters");
  advanced.append(element("summary", "More filters"));
  const advancedFields = element("div");
  field(advancedFields, "advisory", "Exact advisory ID");
  field(advancedFields, "provider", "Scanner or provider", [["", "All providers"], ["OSV", "OSV"], ["grype", "Grype"]]);
  field(advancedFields, "deployment", "Deployment applicability", [["", "All applicability states"], ...Object.entries(vulnerabilityDeployment)]);
  field(advancedFields, "fix", "Fix availability", [["", "All fix states"], ...Object.entries(vulnerabilityFix).filter(([value]) => value !== "unavailable")]);
  field(advancedFields, "detected_since", "First detected on or after", null, "date");
  field(advancedFields, "exception", "Notification exception", [["", "All exception states"], ["active", "Active exception"], ["none", "No active exception"]]);
  field(advancedFields, "exploitation", "Known exploitation", [["", "All evidence states"], ["known", "Listed in saved CISA KEV evidence"],
    ["not_listed", "No listing in saved CISA KEV evidence"], ["unknown", "Evidence unavailable"]]);
  advanced.open = [...advancedFields.querySelectorAll("input, select")].some(input => input.value);
  advanced.append(advancedFields);
  form.append(advanced, element("button", "Apply filters"));
  if ([...params].some(([key, value]) => key !== "page" && (key !== "scope" || value !== "current"))) {
    form.append(pageLink("vulnerabilities", {}, "Clear filters", "control-link"));
  }
  const packageScope = params.get("purl") || params.get("software");
  if (packageScope) {
    const packageFilter = element("p", null, "vulnerability-package-scope muted");
    const clear = new URLSearchParams(params);
    for (const key of ["purl", "software", "page"]) clear.delete(key);
    packageFilter.append("Affected software · " + packageLabel(packageScope), " ",
      pageLink("vulnerabilities", clear, "Clear software filter"));
    form.append(packageFilter);
  }
  form.addEventListener("submit", event => {
    event.preventDefault();
    const next = new URLSearchParams();
    for (const [key, value] of new FormData(form)) {
      if (key !== "view" && value.trim()) next.set(key, value.trim());
    }
    const view = form.elements.view.value;
    if (vulnerabilitySpecialScope(view)) next.set("filter", view);
    else if (view !== "current") next.set("scope", view);
    else if (legacy && next.get(legacy[0]) === legacy[1]) {
      next.delete(legacy[0]);
      next.set("filter", legacyFilter);
    }
    for (const key of ["purl", "software", "target"]) {
      if (!form.elements[key] && params.has(key)) next.set(key, params.get(key));
    }
    location.hash = routeHref("vulnerabilities", next);
  });
  holder.append(form);
}

function renderVulnerabilitySummary(holder, report, params) {
  const counts = report.summary;
  if (!counts) return;
  const section = element("section", null, "vulnerability-summary");
  section.setAttribute("aria-label", "Current vulnerability summary");
  const target = params.has("target") ? {target:params.get("target")} : {};
  const metrics = element("div", null, "overview-stats");
  metrics.append(overviewStat("current", "Current findings", counts.current, "vulnerabilities", target),
    overviewStat("critical", "Critical severity", counts.critical, "vulnerabilities", {...target, severity:"critical"}),
    overviewStat("high", "High severity", counts.high, "vulnerabilities", {...target, severity:"high"}),
    overviewStat("verified-fixes", "Verified fixes", counts.verified_fixes, "remediation", {...target, filter:"verified"}));
  section.append(metrics);
  if (counts.undetermined > 0) {
    const coverage = element("p", null, "vulnerability-coverage");
    coverage.append(element("strong", "Action priority coverage is incomplete"), " ",
      overviewNumber(counts.undetermined) + " current findings lack a determined current action priority.");
    section.append(coverage);
  }
  holder.append(section);
}

function vulnerabilityGroupLink(params, row) {
  const next = new URLSearchParams(params);
  const selection = {advisory:"advisory", software:"software", project:"target"}[params.get("group_by")];
  const key = row.details?.group_key;
  if (key == null) return element("span", row.title);
  next.delete("group_by");
  next.delete("page");
  next.set(selection, key);
  const title = element("div");
  title.append(pageLink("vulnerabilities", next, selection === "software" ? packageLabel(row.title) : row.title, "data-row-link"));
  if (selection === "advisory" && row.title !== key) title.append(element("small", key, "cell-description"));
  return title;
}

let vulnerabilityListReturn;
function vulnerabilityListLink(route, row) {
  const link = vulnerabilityDetailLink(route, row, row.title);
  link.dataset.vulnerabilityRow = row.id;
  link.addEventListener("click", event => {
    if (event.button || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    vulnerabilityListReturn = {
      hash:routeHref(route.page, route.params), scroll:globalThis.scrollY,
      tableScroll:link.closest(".scroll")?.scrollTop || 0, id:String(row.id)
    };
  });
  return link;
}

function vulnerabilityResult(route, row) {
  const detail = row.details || {};
  const title = element("div");
  title.append(vulnerabilityListLink(route, row));
  const software = packageLabel(detail.purl) || detail.package || detail.software || row.description;
  if (software && software !== row.title) title.append(element("small", software, "cell-description"));
  if (detail.advisory && detail.advisory !== row.title) title.append(element("small", detail.advisory, "cell-description"));
  const project = row.target_id && row.target_name ? pageLink("projects", {target:row.target_id}, row.target_name) : "Unavailable";
  const priority = element("div", null, "project-cell");
  priority.append(element("span", priorityLabel(detail.priority ?? detail.decision?.priority)));
  const assessment = detail.assessment_status;
  const coverage = {outdated:"Earlier assessment", partial:"Partial assessment evidence", missing:"Assessment unavailable"}[assessment] ||
    (detail.assessment_current === false ? "Earlier assessment" : "");
  if (coverage) priority.append(element("small", coverage, "muted"));
  const environment = element("div", null, "project-cell");
  environment.append(badge(detail.lifecycle || detail.state || (detail.current ? "Current match" : row.status)),
    element("small", vulnerabilityDeployment[detail.deployment] || "Deployment applicability unknown", "muted"));
  const fix = vulnerabilityFix[detail.fix_availability] || (detail.fixed_version ? vulnerabilityFix.available : vulnerabilityFix.unknown);
  return [title, project, badge(detail.severity || "unknown"), priority, environment, fix];
}

async function loadVulnerabilityList(panel, route, current, signal) {
  const params = vulnerabilityParams(route);
  message(panel, "Loading vulnerabilities…");
  const [report] = await Promise.all([
    api("portfolio/vulnerabilities?" + params, {signal}), loadTargets(current)
  ]);
  if (current !== generation || signal?.aborted) return;
  panel.replaceChildren();
  const holder = el("portfolioFilters");
  renderVulnerabilitySummary(holder, report, params);
  const reporting = overviewReportingNotes(report);
  if (reporting) holder.append(reporting);
  renderVulnerabilityFilters(holder, params);
  renderUnassessedProjects(panel, report);
  const rows = report.rows;
  if (!rows.length) {
    panel.append(element("p", "No records match these filters.", "empty-state"));
    return;
  }
  const scope = params.get("filter") || params.get("scope");
  const unit = ({
    occurrence:"tracked occurrence", "priority-p0":"tracked occurrence", "priority-p1":"tracked occurrence",
    "deployment-confirmed":"tracked occurrence", "deployment-potential":"evidence record", "provider-match":"scanner match",
    new:"advisory", advisory:"advisory"
  })[scope] || "finding";
  const countText = (count, label) => overviewNumber(count) + " " +
    (count === 1 ? label : label === "advisory" ? "advisories" : label + "s");
  const group = vulnerabilityGroups.find(([value]) => value === params.get("group_by"));
  const total = countText(report.finding_total ?? report.total, unit);
  const shown = element("p", "Showing " + rows.length.toLocaleString() + " of " +
    (group ? countText(report.total, "group") + " · " + total : total), "list-meta");
  shown.setAttribute("role", "status");
  panel.append(shown);
  if (group) {
    table(panel, null, [group[1], "Matching records"], rows.map(row => [
      vulnerabilityGroupLink(params, row), overviewNumber(row.details?.group_count)
    ]), {label:"Vulnerability groups", stacked:true});
  } else if (unit === "advisory") {
    table(panel, null, ["Advisory", "Evidence", "First recorded"], rows.map(row => [
      pageLink("vulnerabilities", {
        ...(params.has("target") ? {target:params.get("target")} : {}),
        scope:row.status === "Current evidence" ? "current" : "history", advisory:row.details.advisory
      }, row.title, "data-row-link"), row.description, displayDate(row.date) || "Unavailable"
    ]), {label:"Advisory results", stacked:true});
  } else {
    table(panel, null, ["Finding", "Project", "Severity", "Action priority", "Lifecycle and deployment", "Fix availability"],
      rows.map(row => vulnerabilityResult(route, row)), {label:"Vulnerabilities results", stacked:true});
  }
  portfolioPagination(panel, route, report);
  if (vulnerabilityListReturn?.hash === routeHref(route.page, route.params)) {
    const {scroll, tableScroll, id} = vulnerabilityListReturn;
    vulnerabilityListReturn = null;
    const link = panel.querySelector('[data-vulnerability-row="' + CSS.escape(id) + '"]');
    const table = link?.closest(".scroll");
    if (table) table.scrollTop = tableScroll;
    link?.focus({preventScroll:true});
    globalThis.scrollTo(0, scroll);
  }
}

function renderFilters(route, filters, sorts) {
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
  const filterLabel = element("label", route.page === "activity" ? "Record type" : "Filter");
  filterLabel.append(filter);
  const technologies = route.page === "technologies", evidenceList = route.page === "evidence";
  const usesCategories = technologies || evidenceList;
  if (!usesCategories) form.append(filterLabel);
  target.id = "portfolioTarget";
  if (route.page !== "projects" && !(evidenceList && route.params.get("filter") === "behavior") && sessionTargets.length &&
      (technologies || !(positiveId(route.target) && projectPortfolioSections[route.page]))) {
    target.append(new Option("All accessible projects", ""), ...targetOptions());
    target.value = route.target || "";
    const targetLabel = element("label", "Project");
    targetLabel.append(target);
    form.append(targetLabel);
  }
  const sort = element("select");
  if (sorts?.length) {
    const label = element("label", "Sort by");
    sort.append(new Option(technologies ? "Name (A to Z)" : evidenceList ? "Newest first" : "Recently added", ""));
    for (const option of sorts) sort.append(new Option(option.label, option.value));
    const selectedSort = route.params.get("sort");
    sort.value = evidenceList && selectedSort === "newest" ? "" : selectedSort || "";
    label.append(sort);
    form.append(label);
  }
  form.append(element("button", "Apply filters"));
  const clearable = evidenceList ? ["q", "target", "sort"] : ["q", "filter", "target", "sort", "purl"];
  if (clearable.some(key => route.params.has(key))) {
    const clear = evidenceList && route.params.get("filter") ?
      {filter:route.params.get("filter")} : !usesCategories && route.target ? {target:route.target} : {};
    form.append(pageLink(route.page, clear, "Clear filters", "control-link"));
  }
  const applyFilters = () => {
    const params = {};
    if (search.value.trim()) params.q = search.value.trim();
    const category = usesCategories ? route.params.get("filter") : filter.value;
    if (category) params.filter = category;
    const project = usesCategories && target.isConnected ? target.value : target.value || route.target;
    if (project) params.target = project;
    if (sort.value) params.sort = sort.value;
    location.hash = routeHref(route.page, params);
  };
  form.addEventListener("submit", event => { event.preventDefault(); applyFilters(); });
  el("portfolioFilters").replaceChildren(form);
}

function projectAssessmentStatus(assessment) {
  const {status, freshness, last_success: lastSuccess} = assessment || {};
  const label = ({
    current:"Current", failed:"Latest run failed", outdated:"Out of date",
    incomplete:"Incomplete", unavailable:"Unavailable"
  })[status] || "Unavailable";
  const result = element("div", null, "project-cell");
  const state = element("span", label, "badge");
  if (status === "current") state.dataset.tone = "healthy";
  if (status === "failed") state.dataset.tone = "critical";
  if (["outdated", "incomplete"].includes(status)) state.dataset.tone = "high";
  result.append(state, element("span", lastSuccess ? "Last successful · " + displayDate(lastSuccess) : "No successful assessment", "muted"));
  if (freshness === "outdated" && status !== "outdated") result.append(element("span", "Information is out of date", "muted"));
  return result;
}

function projectResult(row) {
  const target = row.target_id, detail = row.details, assessment = detail.assessment || {};
  const title = element("div", null, "project-cell");
  title.append(pageLink("projects", {target}, row.title, "data-row-link"),
    element("span", detail.source_category || row.kind, "muted"));
  if (role !== "project_auditor") title.append(element("span", detail.owner ? "Owner · " + detail.owner : "Unassigned owner", "muted"));

  const configuration = element("div", null, "project-cell");
  configuration.append(element("span", detail.monitoring_configuration ?
    monitoringLabel(detail.monitoring_configuration) : "Unavailable", "badge"));
  if (detail.schedule_status && !["scheduled", "paused", "unconfigured", "failing"].includes(detail.schedule_status)) {
    configuration.append(element("span", monitoringLabel(detail.schedule_status), "muted"));
  }
  if (detail.enabled && detail.next_due) configuration.append(element("span", "Next run · " + displayDate(detail.next_due), "muted"));

  const security = element("div", null, "project-cell");
  const metric = (key, label, filter, tone) => {
    const count = assessment[key];
    const text = label + " " + (count == null ? "unavailable" : count.toLocaleString());
    const value = count > 0 ? pageLink("vulnerabilities", {target, filter}, text, "badge") : element("span", text, "badge");
    if (count > 0 && tone) value.dataset.tone = tone;
    return value;
  };
  const priorities = element("div", null, "project-metrics");
  if (assessment.p0 == null && assessment.p1 == null) {
    priorities.append(element("span", "Priorities unavailable", "muted"));
  } else {
    priorities.append(metric("p0", "Urgent (P0)", "priority-p0", "critical"), metric("p1", "High priority (P1)", "priority-p1", "high"));
  }
  const severities = element("div", null, "project-metrics");
  if (assessment.critical == null && assessment.high == null) {
    severities.append(element("span", "Severity unavailable", "muted"));
  } else {
    severities.append(metric("critical", "Critical", "current-critical", "critical"),
      metric("high", "High", "current-high", "high"));
  }
  security.append(priorities, severities);
  if (assessment.partial && [assessment.p0, assessment.p1, assessment.critical, assessment.high].some(count => count > 0)) {
    security.append(element("span", "Recorded findings · incomplete coverage", "muted"));
  }
  const deployment = assessment.confirmed_deployment > 0 ? pageLink("vulnerabilities",
    {target, filter:"deployment-confirmed"}, assessment.confirmed_deployment.toLocaleString() + " confirmed", "badge") :
    element("span", assessment.confirmed_deployment === 0 ? "No confirmed findings" :
      assessment.deployment_assessed ? "Unknown exposure" : "Deployment not assessed", "muted");
  if (assessment.confirmed_deployment > 0) deployment.dataset.tone = "critical";

  const actions = element("div", null, "project-cell project-actions");
  if (role === "operator") {
    actions.append(projectLink(target, "settings", "Edit"),
      projectLink(target, "settings", "Delete", {check:"delete"}));
  }
  return [title, configuration, projectAssessmentStatus(assessment), security, deployment, ...(role === "operator" ? [actions] : [])];
}

function renderPortfolio(route, report) {
  const panel = el("portfolioData");
  renderFilters(route, report.filters || [], report.sorts);
  panel.replaceChildren();
  if (report.limited) panel.append(element("p", "This view contains partial results. Narrow your search by project or filter.", "muted"));
  renderUnassessedProjects(panel, report);
  if (!report.rows.length) {
    const activeFilter = ["q", "filter", "target"].some(key => route.params.has(key));
    const empty = element("p", activeFilter ? "No records match these filters." : ({
      projects:"Register a project to start tracking its software and assessments.",
      technologies:"No software inventory has been recorded in this view.",
      remediation:"No verified fixes are recorded in this view.",
      activity:"No activity has been recorded in this view."
    })[route.page], "empty-state");
    panel.append(empty);
    return;
  }
  panel.append(element("p", "Showing " + report.rows.length.toLocaleString() + " of " + report.total.toLocaleString() +
    (report.total === 1 ? " record" : " records"), "list-meta"));
  const projectList = route.page === "projects";
  if (projectList && role === "project_auditor") {
    for (const row of report.rows) cacheScopedProject(row);
    el("target").replaceChildren(...targetOptions());
  }
  const columns = projectList ? ["Project", "Schedule", "Assessment", "Findings", "Deployment", ...(role === "operator" ? ["Actions"] : [])] :
    [route.page === "activity" ? "Event" : "Name", "Project", "Type", "Status", route.page === "remediation" ? "Verified on" : "Recorded"];
  const rows = report.rows.map(row => {
    if (projectList) return projectResult(row);
    const record = portfolioRecord(row);
    const title = element("div");
    title.append(resultLink(route, row, record.title));
    const subtitle = route.page === "remediation" ? packageLabel(record.description) : record.description;
    if (subtitle) title.append(element("small", subtitle, "cell-description"));
    const project = row.target_id && row.target_name ?
      pageLink("projects", {target:row.target_id}, row.target_name) : row.kind === "API change" ? "Instance" : "Unknown";
    const date = displayDate(row.date) || "Unknown";
    return [title, project, readable(row.kind), badge(record.status), date];
  });
  table(panel, null, columns, rows, {label:pages[route.page][0] + " results", stacked:true});
  if (projectList) panel.querySelector(".stacked-table").classList.add("project-results");
  portfolioPagination(panel, route, report);
  if (route.params.has("item")) {
    const selected = report.rows.find(row => String(row.id) === route.params.get("item"));
    if (selected) showPortfolioDetail(selected, route);
    else el("resultDetail").append(element("p", "That record is no longer on this page. Search for it to view the latest detail.", "empty-state"));
  }
}

const listReturns = new Map();

function rememberListReturn(link, route, id) {
  link.dataset.returnRow = id;
  link.addEventListener("click", event => {
    if (event.button || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const hash = routeHref(route.page, route.params);
    listReturns.delete(hash);
    listReturns.set(hash, {id, scroll:globalThis.scrollY, tableScroll:link.closest(".scroll")?.scrollTop || 0});
    if (listReturns.size > 8) listReturns.delete(listReturns.keys().next().value);
  });
  return link;
}

function restoreListReturn(panel, route) {
  const hash = routeHref(route.page, route.params);
  const saved = listReturns.get(hash);
  if (!saved) return;
  listReturns.delete(hash);
  const link = panel.querySelector('[data-return-row="' + CSS.escape(saved.id) + '"]');
  const table = link?.closest(".scroll");
  if (table) table.scrollTop = saved.tableScroll;
  link?.focus({preventScroll:true});
  globalThis.scrollTo(0, saved.scroll);
}

const remediationTabs = [
  ["review", "Needs Review"], ["plans", "Remediation Plans"],
  ["verified", "Verified Resolutions"], ["reopened", "Reopened Findings"]
];

function remediationTab(route) {
  const value = route.params.get("filter");
  return remediationTabs.some(([key]) => key === value) ? value : "review";
}

function remediationListParams(route) {
  const params = projectedFilters(route);
  if (!params.has("filter") && (route.params.has("verification") || route.params.has("occurrence"))) {
    params.set("filter", "verified");
  }
  return params;
}

function remediationDetailRoute(route) {
  return route.page === "remediation" &&
    ["package", "plan", "occurrence", "finding", "item"].some(key => route.params.has(key));
}

function remediationArticle(panel, back, heading) {
  const article = element("article", null, "panel remediation-detail");
  article.append(element("h2", heading));
  panel.replaceChildren(pageLink("remediation", back, "Back to remediation", "back-link"), article);
  return article;
}

function renderRemediationFilters(route, tab, params) {
  const holder = el("portfolioFilters");
  const tabs = element("nav", null, "evidence-categories");
  tabs.setAttribute("aria-label", "Remediation views");
  for (const [key, label] of remediationTabs) {
    const query = new URLSearchParams(params);
    query.delete("page");
    if (key === "review") query.delete("filter");
    else query.set("filter", key);
    const link = pageLink("remediation", query, label, "control-link");
    if (key === tab) link.setAttribute("aria-current", "page");
    tabs.append(link);
  }
  const form = element("form", null, "vulnerability-filters");
  form.setAttribute("role", "search");
  const search = element("input");
  search.type = "search";
  search.name = "q";
  search.id = "portfolioSearch";
  search.maxLength = 120;
  search.value = params.get("q") || "";
  const field = (label, input) => {
    const wrapper = element("label", label);
    wrapper.append(input);
    form.append(wrapper);
  };
  field("Search package or advisory", search);
  if (sessionTargets.length) {
    const target = element("select");
    target.name = "target";
    target.append(new Option("All accessible projects", ""), ...targetOptions());
    target.value = params.get("target") || "";
    field("Project", target);
  }
  if (tab === "review" || tab === "plans") {
    const sort = element("select");
    sort.name = "sort";
    sort.append(new Option("Severity", ""), new Option("Recently recorded", "recent"), new Option("Software", "software"));
    sort.value = params.get("sort") || "";
    field("Sort by", sort);
  }
  form.append(element("button", "Apply filters"));
  form.addEventListener("submit", event => {
    event.preventDefault();
    const next = new URLSearchParams(params);
    next.delete("page");
    for (const [name, value] of new FormData(form)) {
      if (value.trim()) next.set(name, value.trim());
      else next.delete(name);
    }
    location.hash = routeHref(route.page, next);
  });
  holder.append(tabs, form);
}

function remediationFindingLink(row, label) {
  return pageLink("vulnerabilities", {detail:row.id, finding_target:row.target_id}, label, "data-row-link");
}

function remediationProjectLink(row) {
  return row.target_id && row.target_name ?
    pageLink("projects", {target:row.target_id}, row.target_name) : "Unavailable";
}

function remediationRecordLink(route, row, label) {
  const params = remediationListParams(route);
  if (row.details?.remediation) {
    params.set("occurrence", row.details.occurrence);
    params.set("verification", row.details.remediation);
  } else {
    params.set("finding", row.id);
  }
  params.set("record_target", row.target_id);
  return rememberListReturn(pageLink("remediation", params, label, "data-row-link"), route, row.id);
}

function remediationPlanLink(route, row) {
  const details = row.details || {};
  const selector = details.plan_source || (details.plan_check &&
    {id:row.id, purl:details.purl, advisory:details.advisory});
  if (!selector?.purl || !selector.advisory) return "No supported repository plan";
  const params = new URLSearchParams(route.params);
  params.set("plan", selector.id);
  params.set("advisory", selector.advisory);
  params.set("purl", selector.purl);
  params.set("record_target", row.target_id);
  const link = pageLink("remediation", params, "Review update plan", "data-row-link");
  return rememberListReturn(link, route, row.id);
}

async function loadRemediation(panel, route, current, signal) {
  const tab = remediationTab(route);
  const params = remediationListParams(route);
  const recordTarget = route.params.get("record_target") || route.target;
  const occurrence = route.params.get("occurrence");
  const verification = route.params.get("verification");
  const packageKey = route.params.get("package");
  const plan = route.params.get("plan");
  const findingId = route.params.get("finding");
  const legacy = route.params.get("item");
  message(panel, remediationDetailRoute(route) ? "Loading remediation record…" : "Loading remediation…");
  const active = () => current === generation && !signal.aborted;

  if (plan && positiveId(recordTarget)) {
    const purl = route.params.get("purl"), advisory = route.params.get("advisory");
    if (!purl || !advisory) throw new Error("This link is missing the package or advisory.");
    const query = new URLSearchParams({purl, advisory});
    const report = await api("targets/" + recordTarget + "/remediation-plan?" + query, {signal});
    if (!active()) return;
    const back = new URLSearchParams(route.params);
    for (const key of ["plan", "purl", "advisory", "record_target"]) back.delete(key);
    const article = remediationArticle(panel, back, "Update plan · " + packageLabel(report.purl));
    article.append(element("p", report.advisory));
    renderFindingPlan(article, report, true);
    article.append(element("p", "Repository approval and execution are tracked by the repository workflow. A deployed fix requires separate verification evidence.", "muted"));
    const links = element("div", null, "detail-actions");
    if (report.status === "candidate_for_review") {
      const file = new Blob([JSON.stringify(report, null, 2)], {type:"application/json"});
      links.append(jsonDownload(file, "Download plan JSON", "ase-remediation-plan.json", signal));
    }
    links.append(pageLink("vulnerabilities", {detail:plan, finding_target:recordTarget}, "Source finding", "control-link"),
      pageLink("projects", {target:recordTarget}, "Project", "control-link"));
    article.append(links);
    return;
  }
  if (positiveId(recordTarget) && positiveId(occurrence)) {
    const article = remediationArticle(panel, params, positiveId(verification) ?
      "Verification #" + verification : "Verification history");
    await showVerificationHistory(article, recordTarget, occurrence, true, signal, positiveId(verification) ? verification : null);
    return;
  }
  if (findingId && positiveId(recordTarget)) {
    const id = findingId.replace(/^verified-occurrence-/, "occurrence-");
    const detail = await api("portfolio/vulnerabilities/detail?" + new URLSearchParams({id, target:recordTarget}), {signal});
    if (!active()) return;
    const row = detail.row;
    const article = remediationArticle(panel, params, row.title);
    article.append(badge(row.details?.reopened ? "Reopened finding" : row.status),
      facts([["Affected package", vulnerabilitySoftware(row.details)], ["Project", row.target_name]]),
      remediationFindingLink(row, "Open the finding"));
    return;
  }
  if (legacy) {
    const query = new URLSearchParams({item:legacy});
    if (params.has("target")) query.set("target", params.get("target"));
    const record = await api("portfolio/remediation?" + query, {signal});
    if (!active()) return;
    params.set("record_target", record.target);
    if (!params.has("filter")) params.set("filter", "verified");
    if (record.verification) {
      params.set("occurrence", record.occurrence);
      params.set("verification", record.verification);
    } else {
      params.set("finding", record.finding);
    }
    location.replace(routeHref("remediation", params));
    return;
  }

  const query = new URLSearchParams(params);
  query.set("grouped", "true");
  query.set("filter", tab);
  if (packageKey) {
    query.set("software", packageKey);
    query.delete("page");
    if (positiveId(route.params.get("findings_page"))) query.set("page", route.params.get("findings_page"));
  }
  const [report] = await Promise.all([
    api("portfolio/remediation?" + query, {signal}),
    packageKey ? null : loadTargets(current)
  ]);
  if (!active()) return;
  if (packageKey) {
    renderRemediationPackage(panel, route, params, packageKey, report);
    return;
  }
  renderRemediationList(panel, route, tab, params, report);
}

function renderRemediationPackage(panel, route, params, packageKey, report) {
  const article = remediationArticle(panel, params, vulnerabilitySoftware(report.rows[0]?.details || {}) ||
    packageLabel(packageKey));
  const notes = overviewReportingNotes(report);
  if (notes) article.append(notes);
  table(article, "Affected findings", ["Finding", "Project", "Severity", "Publisher-reported fixes", "Update plan"],
    report.rows.map(row => {
      const detail = row.details || {};
      const title = element("div", null, "project-cell");
      title.append(remediationFindingLink(row, row.title));
      if (detail.advisory && detail.advisory !== row.title) title.append(element("small", detail.advisory));
      const fixes = detail.reported_fixes?.length ? detail.reported_fixes : [detail.fixed_version].filter(Boolean);
      return [title, remediationProjectLink(row), badge(detail.severity || "unknown"),
        fixes.length ? fixes.join(", ") : "No published fix in saved evidence", remediationPlanLink(route, row)];
    }), {label:"Affected findings", stacked:true, emptyMessage:"No current findings match this package and these filters."});
  portfolioPagination(article, route, report, "findings_page");
  restoreListReturn(panel, route);
}

function renderRemediationList(panel, route, tab, params, report) {
  panel.replaceChildren();
  renderRemediationFilters(route, tab, params);
  if (tab === "review" && report.summary) {
    const target = params.has("target") ? {target:params.get("target")} : {};
    const stats = element("div", null, "overview-stats");
    stats.append(overviewStat("critical", "Critical findings", report.summary.critical, "vulnerabilities", {...target, severity:"critical"}),
      overviewStat("high", "High findings", report.summary.high, "vulnerabilities", {...target, severity:"high"}),
      overviewStat("verified", "Verified fixes", report.summary.verified_fixes, "remediation", {...target, filter:"verified"}));
    el("portfolioFilters").prepend(stats);
  }
  const notes = overviewReportingNotes(report);
  if (notes) panel.append(notes);
  else if (report.limited) panel.append(element("p", "Some records are outside this view’s reporting limits. Narrow the scope by project.", "muted"));
  if (tab === "plans") panel.append(element("p", "Open a package to check its proposed updates against the selected inventory and provider evidence.", "muted"));
  if (!report.rows.length) {
    const empty = element("div", null, "empty-state");
    empty.append(element("p", params.has("q") ? "No records match this search." : ({
      review:"No current findings are available for review.",
      plans:"No supported repository update candidates were identified in the saved Grype findings.",
      verified:"No verification records are available. Verification requires a follow-up assessment of the fixed deployment.",
      reopened:"No finding has a recorded reopening after verification."
    })[tab]), pageLink("vulnerabilities", positiveId(route.target) ? {target:route.target} : {}, "Browse vulnerability findings"));
    panel.append(empty);
    return;
  }
  const grouped = tab === "review" || tab === "plans";
  panel.append(element("p", "Showing " + overviewNumber(report.rows.length) + " of " + overviewNumber(report.total) +
    (grouped ? " affected package releases" : " records"), "list-meta"));
  if (grouped) {
    table(panel, null, ["Affected package release", tab === "plans" ? "Candidate findings" : "Findings"], report.rows.map(row => {
      const next = new URLSearchParams(params);
      next.set("package", row.details.group_key);
      const title = element("div", null, "project-cell");
      title.append(rememberListReturn(pageLink("remediation", next, packageLabel(row.title), "data-row-link"), route, row.details.group_key));
      if (row.title.startsWith("pkg:")) title.append(element("small", row.title, "cell-description"));
      return [title, overviewNumber(row.details.group_count)];
    }), {label:"Affected package releases", stacked:true});
  } else {
    table(panel, null, ["Finding", "Affected package", "Project", "Status", "Recorded"], report.rows.map(row => [
      remediationRecordLink(route, row, row.title), vulnerabilitySoftware(row.details || {}) || packageLabel(row.description),
      remediationProjectLink(row), badge(row.status), displayDate(row.date) || "Unavailable"
    ]), {label:tab === "reopened" ? "Reopened findings" : "Verified resolutions", stacked:true});
  }
  portfolioPagination(panel, route, report);
  restoreListReturn(panel, route);
}

function portfolioPagination(panel, route, report, pageParam = "page") {
  if (report.pages <= 1) return;
  const controls = element("nav", null, "pagination");
  controls.setAttribute("aria-label", "Search result pages");
  const pageControl = (label, page) => {
    const params = new URLSearchParams(route.params);
    params.delete("item");
    params.set(pageParam, page);
    return pageLink(route.page, params, label, "control-link");
  };
  if (report.page > 1) controls.append(pageControl("Previous", report.page - 1));
  controls.append(element("span", "Page " + report.page + " of " + report.pages));
  if (report.page < report.pages) controls.append(pageControl("Next", report.page + 1));
  panel.append(controls);
}

function renderUnassessedProjects(panel, report) {
  const count = report.unassessed_projects;
  if (count > 0) {
    const label = count === 1 ? "project has" : "projects have";
    panel.append(element("p", count.toLocaleString() + " " + label + " no current vulnerability assessment for its selected software inventory.", "muted"));
  }
}

function projectedFilters(route) {
  const params = new URLSearchParams();
  for (const name of ["q", "filter", "target", "page", "sort"]) {
    const value = route.params.get(name);
    if (value && (name !== "target" || positiveId(value))) params.set(name, value);
  }
  return params;
}

function evidenceRoute(route) {
  if (route.page !== "evidence") return null;
  if (route.params.get("import") === "package") return {kind:"import"};
  for (const kind of ["evaluation", "inventory", "behavior"]) {
    const id = route.params.get(kind);
    if (positiveId(id) && (kind === "behavior" || positiveId(route.target))) {
      const page = route.params.get("page");
      return {kind, id, page:kind === "inventory" && !route.params.has("from_list") && positiveId(page) ? page : 1};
    }
  }
  const legacy = /^(inventory|evaluation|behavior)-([1-9]\d*)$/.exec(route.params.get("item") || "");
  if (legacy) return {kind:legacy[1], id:legacy[2], legacy:true, page:1};
  return null;
}

function evidenceListParams(route) {
  const params = projectedFilters(route);
  const record = evidenceRoute(route);
  if (record && route.params.has("from_list")) {
    const listTarget = route.params.get("list_target");
    if (positiveId(listTarget)) params.set("target", listTarget);
    else params.delete("target");
  } else if (record && !record.legacy) {
    params.delete("page");
    if (["behavior", "import"].includes(record.kind)) params.set("filter", "behavior");
  }
  return params;
}

function evidenceListLink(route, params, label, rowId) {
  const link = pageLink("evidence", params, label, rowId ? "data-row-link" : "control-link");
  link.dataset.evidenceRow = rowId || "import";
  link.addEventListener("click", event => {
    if (event.button || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    evidenceListReturn = {
      hash:routeHref("evidence", projectedFilters(route)), scroll:globalThis.scrollY,
      tableScroll:link.closest(".scroll")?.scrollTop || 0, id:link.dataset.evidenceRow
    };
  });
  return link;
}

function evidenceProviderLabel(provider) {
  return ({syft:"Syft", guarddog:"GuardDog", openssf:"OpenSSF Package Analysis",
    openssf_package_analysis:"OpenSSF Package Analysis"})[provider?.toLowerCase()]
    || findingProviderLabel(provider) || "Unavailable";
}

function evidenceResult(route, row) {
  const [kind, id] = row.id.split("-");
  const detail = row.details || {};
  const provider = evidenceProviderLabel(detail.provider);
  const params = projectedFilters(route);
  if (params.has("target")) params.set("list_target", params.get("target"));
  params.delete("target");
  if (row.target_id != null) params.set("target", row.target_id);
  params.set("from_list", "1");
  params.set(kind, id);

  let name = row.title, subtitle, status = row.status, context;
  if (kind === "inventory") {
    name = "Inventory observation #" + id;
    subtitle = Number.isInteger(detail.component_count) ? detail.component_count.toLocaleString() + " components" : null;
    status = detail.current ? "Selected inventory" : "Historical inventory";
  } else if (kind === "evaluation") {
    name = (detail.provider ? provider + " assessment" : "Assessment") + " #" + id;
    subtitle = detail.observation ? "Inventory #" + detail.observation : "Inventory reference unavailable";
    status = detail.current ? "Latest provider assessment" : detail.current_inventory ?
      "Earlier provider assessment" : "Historical assessment";
  } else if (kind === "behavior") {
    name = packageLabel(detail.purl) || row.title;
    subtitle = "Package review #" + id;
  }
  if (kind !== "behavior") {
    context = ({deployed:"Recorded deployment context", declared:"Declared inventory · Deployment unverified"})[detail.context]
      || "Deployment context unavailable";
  }
  const title = element("div", null, "project-cell");
  title.append(evidenceListLink(route, params, name, row.id));
  if (subtitle) title.append(element("small", subtitle, "muted"));
  const project = row.target_id && row.target_name ?
    pageLink("projects", {target:row.target_id}, row.target_name) : kind === "behavior" ? "Instance-wide" : "Unavailable";
  const state = element("div", null, "project-cell");
  state.append(badge(status));
  if (kind === "evaluation") {
    const selection = detail.current_inventory ? "Selected inventory" : "Historical inventory";
    const freshness = ({current:"Recent scan", stale:"Scan over 24 hours old"})[detail.freshness] || "Scan age unavailable";
    state.append(element("small", selection + " · " + freshness, "muted"),
      element("small", "Coverage in assessment detail", "muted"));
  }
  if (context) state.append(element("small", context, "muted"));
  return [title, project, provider, displayDate(row.date) || "Unavailable", state];
}

async function loadEvidenceList(panel, route, current, signal) {
  const filters = projectedFilters(route);
  const query = new URLSearchParams(filters);
  query.set("grouped", "true");
  const [report] = await Promise.all([
    api("portfolio/evidence?" + query, {signal}),
    filters.get("filter") === "behavior" ? null : loadTargets(current)
  ]);
  if (current !== generation || signal.aborted) return;
  panel.replaceChildren();
  const holder = el("portfolioFilters");
  for (const row of report.rows) {
    const project = sessionTargets.find(project => String(project.id) === String(row.target_id));
    if (project && row.target_name) project.name = row.target_name;
  }
  renderFilters(route, [], (report.sorts || []).filter(sort => sort.value !== "newest"));
  const metrics = element("div", null, "overview-stats evidence-metrics");
  for (const [key, label] of [
    ["records", "Saved evidence records"], ["current_inventories", "Selected inventories"],
    ["assessment_providers", "Assessment providers"], ["projects", "Projects represented"]
  ]) metrics.append(overviewStat(key, label, report.summary?.[key]));
  const nav = element("nav", null, "evidence-categories");
  nav.setAttribute("aria-label", "Evidence categories");
  const category = filters.get("filter") || "all";
  const categories = [["all", "All Evidence"], ["inventory", "Inventories"], ["evaluation", "Assessments"]];
  if (role !== "project_auditor") categories.push(["behavior", "Package Reviews"]);
  for (const [value, label] of categories) {
    const params = new URLSearchParams(filters);
    params.delete("page");
    if (value === "all") params.delete("filter");
    else params.set("filter", value);
    if (value === "behavior" && category !== "behavior") params.delete("target");
    const link = pageLink("evidence", params, label, "control-link");
    if (category === value) link.setAttribute("aria-current", "page");
    nav.append(link);
  }
  if (category === "behavior" && role === "operator") {
    const params = new URLSearchParams(filters);
    params.set("import", "package");
    params.set("from_list", "1");
    if (filters.has("target")) params.set("list_target", filters.get("target"));
    nav.append(evidenceListLink(route, params, "Import Evidence"));
  }
  holder.prepend(metrics, nav);
  if (report.limited) panel.append(element("p", "Evidence results are incomplete. Narrow the search by project or record type.", "muted"));
  if (report.rows.length) panel.append(element("p", "Showing " + report.rows.length.toLocaleString() + " of " +
    report.total.toLocaleString() + (report.total === 1 ? " record" : " records"), "list-meta"));
  table(panel, null, ["Evidence", "Project", "Provider", "Collected or imported", "Evidence status"],
    report.rows.map(row => evidenceResult(route, row)), {
      label:"Evidence results", stacked:true, emptyMessage:category === "behavior" && !filters.has("q") ?
        "No saved package reviews are available." : "No saved evidence matches these filters."
    });
  portfolioPagination(panel, route, report);
  if (evidenceListReturn?.hash === routeHref("evidence", filters)) {
    const {scroll, tableScroll, id} = evidenceListReturn;
    evidenceListReturn = null;
    const link = el("portfolioContent").querySelector('[data-evidence-row="' + CSS.escape(id) + '"]');
    const table = link?.closest(".scroll");
    if (table) table.scrollTop = tableScroll;
    link?.focus({preventScroll:true});
    globalThis.scrollTo(0, scroll);
  }
}

const technologyCategories = [
  ["languages", "Languages", "language"], ["frameworks", "Frameworks", "framework"],
  ["technologies", "Other technologies", "technology"], ["packages", "Software packages", "package"]
];

function technologyScope(route, category) {
  const params = projectedFilters(route);
  params.delete("page");
  if (category) params.set("filter", category);
  else params.delete("filter");
  return params;
}

function technologyPreview(values, count, empty) {
  if (!values?.length) return empty;
  const remaining = count - values.length;
  return values.join(", ") + (remaining > 0 ? " + " + remaining.toLocaleString() + " more" : "");
}

function technologyEvidence(labels) {
  const group = element("div", null, "project-metrics");
  for (const label of labels || []) group.append(badge(label));
  if (!group.childElementCount) group.append(element("span", "Evidence unavailable", "muted"));
  return group;
}

function technologyFindings(findings) {
  const {current, highest_severity: severity, status} = findings || {};
  const value = element("div", null, "project-cell");
  if (current > 0) {
    value.append(element("span", current.toLocaleString() + (current === 1 ? " recorded finding" : " recorded findings")));
    if (severity && severity !== "unknown") value.append(badge(severity));
  } else {
    value.append(element("span", ({
      "no-recorded-matches":"No matching findings recorded",
      "no-package-identity":"No assessment package identity",
      "no-assessment":"No current assessment evidence",
      partial:"Package assessment coverage incomplete"
    })[status] || "Finding evidence unavailable", "muted"));
  }
  if (current > 0 && status === "partial") value.append(element("span", "Incomplete coverage", "muted"));
  return value;
}

function technologyProjects(detail) {
  const projects = element("div", null, "project-cell");
  for (const {id, name} of detail.projects || []) {
    projects.append(pageLink("projects", {target:id, section:"technologies"}, name));
  }
  const remaining = detail.project_count - projects.childElementCount;
  if (remaining > 0) projects.append(element("span", "+ " + remaining.toLocaleString() + " more projects", "muted"));
  if (!projects.childElementCount) projects.append(element("span", "Project association unavailable", "muted"));
  return projects;
}

function renderTechnologies(route, report) {
  const panel = el("portfolioData");
  renderFilters(route, [], report.sorts?.filter(sort => sort.value !== "name"));
  const metrics = element("div", null, "overview-stats technology-metrics");
  const nav = element("nav", null, "technology-categories");
  nav.setAttribute("aria-label", "Technology categories");
  for (const [key, label, category] of technologyCategories) {
    metrics.append(overviewStat(key, label, report.counts?.[key], "technologies", technologyScope(route, category)));
  }
  for (const [, label, category] of [[null, "All", ""], ...technologyCategories]) {
    const link = pageLink("technologies", technologyScope(route, category), label, "control-link");
    if ((route.params.get("filter") || "") === category) link.setAttribute("aria-current", "page");
    nav.append(link);
  }
  el("portfolioFilters").prepend(metrics, nav);
  if (report.counts_limited) {
    metrics.after(element("p", "Counts reflect the available portion of the selected inventories.", "muted"));
  }
  panel.replaceChildren();
  if (report.limited) panel.append(element("p", "Only part of the saved inventory could be reviewed. Narrow the scope by project.", "muted"));
  if (report.rows.length) panel.append(element("p", "Showing " + report.rows.length.toLocaleString() + " of " +
    report.total.toLocaleString() + " technology groups", "list-meta"));
  table(panel, null, ["Technology", "Versions", "Projects", "Evidence", "Security findings", "Lifecycle"], report.rows.map(row => {
    const detail = row.details;
    const params = projectedFilters(route);
    params.set("technology", row.id);
    const title = element("div");
    title.append(pageLink("technologies", params, row.title, "data-row-link"),
      element("small", [readable(row.kind), detail.ecosystem].filter(Boolean).join(" · "), "cell-description"));
    return [title, technologyPreview(detail.versions, detail.version_count, "Version not recorded"), technologyProjects(detail),
      technologyEvidence(detail.evidence), technologyFindings(detail.findings), detail.lifecycle || "Support not established"];
  }), {label:"Technology results", stacked:true, emptyMessage:route.params.has("q") || route.params.has("filter") || route.target
    ? "No technologies match these filters." : "No software inventory has been recorded."});
  portfolioPagination(panel, route, report);
}

function technologyDetailRequest(route, id, signal, section = "overview", page = 1, legacy = false) {
  const params = new URLSearchParams({id, section, page});
  if (positiveId(route.target) || (legacy && route.target !== null)) params.set("target", route.target);
  if (legacy) params.set("legacy", "true");
  return api("portfolio/technologies/detail?" + params, {signal});
}

function technologySection(panel, config, load, signal) {
  const [label, description, render] = config;
  const disclosure = element("details", null, "technology-section");
  disclosure.setAttribute("name", "technology-sections");
  const summary = element("summary", label);
  summary.append(element("small", description, "cell-description"));
  const records = element("div");
  disclosure.append(summary, records);
  panel.append(disclosure);
  let pending = false, loaded = false;
  async function readPage(page = 1) {
    if (pending || signal.aborted) return;
    pending = true;
    const status = element("p", "Loading " + label.toLowerCase() + "…", "muted");
    status.setAttribute("role", "status");
    records.setAttribute("aria-busy", "true");
    records.prepend(status);
    try {
      const report = await load(page);
      if (signal.aborted || !records.isConnected) return;
      records.replaceChildren();
      if (report.limited) records.append(element("p", "The available records cover only part of this section.", "muted"));
      render(records, report.rows, report);
      if (report.pages > 1) {
        const pagination = element("nav", null, "pagination");
        pagination.setAttribute("aria-label", label + " pages");
        if (report.page > 1) button(pagination, "Previous", () => readPage(report.page - 1));
        pagination.append(element("span", "Page " + report.page + " of " + report.pages));
        if (report.page < report.pages) button(pagination, "Next", () => readPage(report.page + 1));
        records.append(pagination);
      }
      loaded = true;
    } catch (error) {
      if (signal.aborted || !records.isConnected) return;
      const retry = element("div");
      retry.append(element("p", error.message, "muted"));
      button(retry, "Retry", () => readPage(page));
      records.replaceChildren(retry);
    } finally {
      pending = false;
      records.removeAttribute("aria-busy");
      status.remove();
    }
  }
  disclosure.addEventListener("toggle", () => {
    if (disclosure.open && !loaded && !records.childElementCount) readPage();
  });
}

function technologyProjectLink(entry) {
  return pageLink("projects", {target:entry.target_id, section:"technologies"}, entry.target_name);
}

function technologyInventoryLink(entry) {
  return pageLink("evidence", {
    target:entry.target_id, inventory:entry.observation, page:entry.inventory_page
  }, "Open saved inventory");
}

function technologyComponent(entry) {
  const title = element("div", entry.name);
  const identifiers = [entry.version || "Version not recorded", entry.ref].filter(Boolean);
  title.append(element("small", identifiers.join(" · "), "cell-description"));
  return title;
}

function technologyLocationRecords(records, rows) {
  table(records, null, ["Project", "Component", "Location", "Evidence"], rows.map(entry => [
    technologyProjectLink(entry), technologyComponent(entry),
    [entry.installed_path, ...(entry.locations || [])].filter(Boolean).join(", ") || "Location not recorded",
    technologyEvidence([entry.evidence].flat().filter(Boolean))
  ]), {label:"Projects and component locations", stacked:true, emptyMessage:"No component locations are recorded for this technology."});
}

function technologySecurityRecords(records, rows) {
  table(records, null, ["Finding", "Project", "Severity", "Policy priority", "Publisher-reported fix", "Investigation"], rows.map(row => {
    const detail = row.details || {};
    const triage = triageParams(row);
    const finding = element("div", null, "project-cell");
    const title = triage ? pageLink("vulnerabilities", triage, row.title) :
      detail.evaluation ? pageLink("evidence", {target:row.target_id, evaluation:detail.evaluation,
        ...(detail.advisory ? {advisory:detail.advisory} : {})}, row.title) : element("span", row.title);
    finding.append(title);
    if (detail.purl) finding.append(element("small", packageLabel(detail.purl), "cell-description"));
    if (row.status) finding.append(element("small", row.status, "cell-description"));
    const actions = element("div", null, "project-cell");
    if (detail.purl) actions.append(pageLink("vulnerabilities",
      {target:row.target_id, filter:detail.current === false ? "history" : "current", purl:detail.purl}, "View package findings"));
    if (detail.occurrence && role !== "project_auditor") actions.append(pageLink("remediation",
      {target:row.target_id, occurrence:detail.occurrence}, "Verification history"));
    if (detail.current === false) finding.append(element("small", "Earlier assessment", "cell-description"));
    return [finding, technologyProjectLink(row), badge(detail.severity || "Severity not recorded"),
      priorityLabel(detail.decision?.priority) + (detail.decision && detail.assessment_current === false ? " (earlier assessment)" : ""),
      detail.fixed_version || "Fix not recorded",
      actions.childElementCount ? actions : "No linked investigation"];
  }), {label:"Security findings", stacked:true, emptyMessage:"No matching security findings are available for this technology."});
}

function technologyLicenseRecords(records, rows) {
  records.append(element("p", "Support status is not established in the saved evidence.", "muted"));
  table(records, null, ["Project", "Component", "License evidence"], rows.map(entry => [
    technologyProjectLink(entry), technologyComponent(entry),
    technologyPreview(entry.licenses?.map(license =>
      [license.value, license.acknowledgement && readable(license.acknowledgement)].filter(Boolean).join(" · ")),
    entry.license_count, "License not recorded")
  ]), {label:"Recorded licenses", stacked:true, emptyMessage:"No component license evidence is recorded."});
}

function technologyDependencyRecords(records, rows, signal) {
  const related = (edges, count) => technologyPreview(edges?.map(edge => edge.name || edge.purl || edge.ref),
    count, count == null ? "Relationship evidence unavailable" : "No relationships recorded");
  const graph = element("div", null, "technology-graph");
  let exploring = false;
  records.append(element("p", "Relationships are drawn from saved inventories. Runtime reachability is unverified.", "muted"));
  table(records, null, ["Project", "Component", "Dependencies", "Dependent components"], rows.map(entry => {
    const relationships = (edges, count, direction) => {
      const cell = element("div", related(edges, count), "project-cell");
      if (count > 0 && entry.ref) button(cell, direction === "dependencies" ? "Explore dependencies" : "Explore dependents", async () => {
        if (exploring || signal.aborted) return;
        exploring = true;
        graph.replaceChildren();
        try {
          await dependencyGraph(graph, entry.target_id, {id:entry.snapshot, provenance:{id:entry.observation}},
            generation, {root:entry.ref, direction}, signal);
        } finally {
          exploring = false;
        }
      });
      return cell;
    };
    return [technologyProjectLink(entry), technologyComponent(entry), relationships(entry.dependencies, entry.dependency_count, "dependencies"),
      relationships(entry.dependents, entry.dependent_count, "dependents")];
  }), {label:"Recorded dependency relationships", stacked:true, emptyMessage:"No dependency records are available for this technology."});
  records.append(graph);
}

function technologyTechnicalRecords(records, rows, loadRaw) {
  table(records, null, ["Project", "Component", "Identification and provenance", "Source records"], rows.map(entry => {
    const technical = facts([
      ["Package identity", entry.purl], ["Parent reference", entry.parent_ref],
      ["Component type", entry.component_type && readable(entry.component_type)], ["CPE", entry.cpe],
      ["Reported package identity", entry.reported_purl !== entry.purl ? entry.reported_purl : null],
      ["Inventory context", entry.context && readable(entry.context)], ["Origin", entry.origin && readable(entry.origin)],
      ["Identification", entry.identification?.map(item => typeof item === "string" ? item :
        [item.field && readable(item.field), item.concluded_value, item.methods?.map(method => readable(method.technique)).join(", "),
          item.confidence != null ? "Confidence " + item.confidence : null]
          .filter(Boolean).join(" · ")).filter(Boolean).join(", ")],
      ["Coverage", entry.coverage]
    ]);
    const source = element("div");
    if (entry.observation && entry.component_index) {
      source.append(technologyInventoryLink(entry));
      evidence(source, "Advanced component evidence", () => loadRaw(entry));
    } else source.append(element("span", "Component source record unavailable", "muted"));
    return [technologyProjectLink(entry), technologyComponent(entry), technical.childElementCount ? technical :
      "Identification evidence unavailable", source];
  }), {label:"Component identification and source records", stacked:true, emptyMessage:"No technical component records are available."});
}

function renderTechnologyDetail(panel, route, report, id, signal) {
  const row = report.technology;
  const detail = row.details;
  el("pageHeading").textContent = row.title;
  el("breadcrumb").textContent = "Technologies / " + row.title;
  el("pageDescription").hidden = true;
  document.title = row.title + " | Technologies | A.S.E.";
  const overview = overviewPanel("Technology overview");
  overview.append(technologyEvidence(detail.evidence), facts([
    ["Type", readable(row.kind)], ["Ecosystem", detail.ecosystem],
    ["Recorded versions", technologyPreview(detail.versions, detail.version_count, "Version not recorded")],
    ["Records without a version", detail.unversioned_occurrences || null],
    ["Associated projects", detail.project_count], ["Support status", detail.lifecycle || "Not established"],
    ["Production deployment", detail.deployment_verified ? "Verified deployment evidence recorded" : "Not verified"]
  ]));
  if (report.limited) overview.append(element("p", "The available records cover only part of the selected inventories.", "muted"));
  const projects = element("div", null, "technology-project-preview");
  projects.append(element("h3", "Associated projects"), technologyProjects(detail));
  overview.append(projects);
  panel.replaceChildren(pageLink("technologies", projectedFilters(route), "Back to technologies", "back-link"), overview);
  const sections = {
    locations:["Projects and component locations", "Where each version was identified.", technologyLocationRecords],
    security:["Security findings", "Saved matches, recorded severity, policy priority and publisher-reported fixes.", (records, rows, section) => {
      records.append(technologyFindings(section.technology.details.findings));
      technologySecurityRecords(records, rows);
    }],
    lifecycle:["Lifecycle and licensing", "Support status and licenses recorded in the inventory.", technologyLicenseRecords],
    dependencies:["Dependencies", "Recorded dependencies and dependent components.", (records, rows) =>
      technologyDependencyRecords(records, rows, signal)],
    evidence:["Technical evidence", "Identification, provenance and saved source records.", (records, rows) =>
      technologyTechnicalRecords(records, rows, async entry => {
        const params = new URLSearchParams({id, section:"raw", target:entry.target_id,
          observation:entry.observation, component_index:entry.component_index});
        const result = await api("portfolio/technologies/detail?" + params, {signal});
        return result.raw;
      })]
  };
  for (const [section, config] of Object.entries(sections)) {
    technologySection(panel, config, page => technologyDetailRequest(route, id, signal, section, page), signal);
  }
}

function activityListParams(route) {
  const params = new URLSearchParams(route.params);
  params.delete("detail");
  params.delete("item");
  return params;
}

function activityDetailLink(route, row, label = row.title) {
  const params = activityListParams(route);
  params.set("detail", row.id);
  return rememberListReturn(pageLink("activity", params, label, "data-row-link"), route, row.id);
}

function activityBadge(row) {
  const result = element("span", row.status, "badge");
  const tone = {success:"healthy", denied:"critical", failed:"critical", rejected:"high", pending:"medium"}[row.details.outcome];
  if (tone) result.dataset.tone = tone;
  return result;
}

function activityActor(actor) {
  return ({operator:"Operator", auditor:"Instance auditor"})[actor] || actor?.replace(/^user:/, "");
}

function renderActivityFilters(route, report, audit) {
  const holder = el("portfolioFilters");
  const nav = element("nav", null, "evidence-categories");
  nav.setAttribute("aria-label", "Activity views");
  const values = [["feed", "Event feed"]];
  if (role !== "project_auditor") values.push(["audit", "Audit log"]);
  for (const [value, label] of values) {
    const params = activityListParams(route);
    params.delete("page");
    params.delete("filter");
    if (value === "audit") params.set("section", "audit");
    else params.delete("section");
    const link = pageLink("activity", params, label, "control-link");
    if ((value === "audit") === audit) link.setAttribute("aria-current", "page");
    nav.append(link);
  }

  const form = element("form");
  form.setAttribute("role", "search");
  const add = (label, name, options, type) => {
    const wrapper = element("label", label);
    const control = element(options ? "select" : "input");
    control.name = name;
    if (options) control.append(...options.map(({value, label}) => new Option(label, value)));
    else {
      control.type = type;
      if (type !== "date") control.maxLength = name === "actor" ? 256 : 120;
    }
    control.value = route.params.get(name) || "";
    wrapper.append(control);
    form.append(wrapper);
    return control;
  };
  add("Search", "q", null, "search");
  if (!audit) add("Category", "filter", [{value:"", label:"All categories"}, ...(report.filters || [])]);
  if (sessionTargets.length) add("Project", "target", [{value:"", label:"All accessible projects"},
    ...sessionTargets.map(target => ({value:target.id, label:target.name}))]);
  add("From (UTC)", "from", null, "date");
  add("Through (UTC)", "to", null, "date");
  if (role !== "project_auditor") add("Actor", "actor", null, "text").placeholder = "Account ID";
  add("Outcome", "outcome", [{value:"", label:"All outcomes"}, ...(report.outcomes || [])]);
  add("Sort by", "sort", [{value:"", label:"Newest first"}, {value:"oldest", label:"Oldest first"}]);
  form.append(element("button", "Apply filters"));
  const clear = audit ? {section:"audit"} : {};
  if ([...activityListParams(route).keys()].some(key => key !== "section")) {
    form.append(pageLink("activity", clear, "Clear filters", "control-link"));
  }
  form.addEventListener("submit", event => {
    event.preventDefault();
    const params = new URLSearchParams(clear);
    for (const [key, raw] of new FormData(form)) {
      if (raw.trim()) params.set(key, raw.trim());
    }
    location.hash = routeHref("activity", params);
  });
  holder.replaceChildren(nav, form);
}

const activityDayFormat = new Intl.DateTimeFormat(undefined, {dateStyle:"long", timeZone:"UTC"});
const activityTimeFormat = new Intl.DateTimeFormat(undefined, {timeStyle:"short", timeZone:"UTC"});

async function loadActivityList(panel, route, current, signal) {
  const audit = route.params.get("section") === "audit";
  if (audit && role === "project_auditor") {
    message(panel, "The audit log requires instance-wide access.");
    panel.append(pageLink("activity", {}, "Back to Activity", "back-link"));
    return;
  }
  const query = projectedFilters(route);
  for (const key of ["from", "to", "actor", "outcome"]) {
    if (route.params.has(key)) query.set(key, route.params.get(key));
  }
  if (audit) query.set("filter", "audit");
  const [report] = await Promise.all([api("portfolio/activity?" + query, {signal}), loadTargets(current)]);
  if (current !== generation || signal.aborted) return;
  panel.replaceChildren();
  for (const row of report.rows) {
    const project = sessionTargets.find(project => String(project.id) === String(row.target_id));
    if (project && row.target_name) project.name = row.target_name;
  }
  renderActivityFilters(route, report, audit);
  if (!report.rows.length) {
    const filtered = [...query.keys()].some(key => !["page", "sort"].includes(key) && !(audit && key === "filter"));
    message(panel, filtered ? "No events match these filters." :
      audit ? "No administrative requests have been recorded." : "No activity has been recorded for the projects you can access.");
    if (filtered) panel.append(pageLink("activity", audit ? {section:"audit"} : {}, "Clear filters", "control-link"));
    else if (!audit) panel.append(pageLink("projects", {}, "Open projects", "control-link"));
    return;
  }
  if (report.limited) panel.append(element("p", "Activity results are limited. Narrow the date range or choose a project or category.", "muted"));
  if (audit) {
    table(panel, "Technical audit log", ["Request", "Recorded", "Actor", "Outcome", "HTTP status"],
      report.rows.map(row => [
        activityDetailLink(route, row, row.details.context + " " + row.details.subject),
        displayDate(row.date), activityActor(row.details.actor), activityBadge(row), row.details.http_status ?? "—"
      ]), {stacked:true});
  } else {
    const feed = element("div", null, "activity-feed");
    feed.setAttribute("aria-label", "Activity events");
    let day, group;
    for (const row of report.rows) {
      const timestamp = new Date(row.date);
      const eventDay = activityDayFormat.format(timestamp);
      if (day !== eventDay) {
        day = eventDay;
        const section = element("section");
        group = element("ol");
        section.append(element("h2", day), group);
        feed.append(section);
      }
      const item = element("li", null, "activity-event");
      const heading = element("div", null, "activity-event-heading");
      const time = element("time", activityTimeFormat.format(timestamp) + " UTC", "muted");
      time.dateTime = row.date;
      heading.append(activityDetailLink(route, row), time);
      item.append(heading);
      const scope = [row.target_name, activityActor(row.details.actor)].filter(Boolean).join(" · ");
      if (scope || row.description) item.append(element("p", [scope || (row.kind === "API change" ? "Instance" : ""), row.description].filter(Boolean).join(" · "), "muted"));
      else if (row.kind === "API change") item.append(element("p", "Instance", "muted"));
      item.append(activityBadge(row));
      if (row.details.http_status) item.append(element("span", "HTTP " + row.details.http_status, "activity-http muted"));
      group.append(item);
    }
    panel.append(feed);
  }
  portfolioPagination(panel, route, report);
  restoreListReturn(panel, route);
}

function renderActivityDetail(panel, route, row, signal) {
  const details = row.details;
  const target = row.target_id;
  const back = route.params.get("section") === "audit" ? "Back to audit log" : "Back to Activity";
  const article = element("article", null, "panel activity-detail");
  const title = element("h2", row.title);
  article.append(title);
  if (row.description) article.append(element("p", row.description));
  article.append(facts([
    ["Outcome", row.status], ["Recorded", displayDate(row.date)],
    ["Project", row.target_name], ["Actor", activityActor(details.actor)],
    ["HTTP status", details.http_status], ["Category", row.kind]
  ]));
  if (details.event === "audit" && details.http_status === 422) {
    article.append(element("p", "The service returned HTTP 422 for this call. The audit record stores the request route and HTTP outcome."));
  }
  const actions = element("div", null, "detail-actions");
  const link = (page, params, label) => actions.append(pageLink(page, params, label, "control-link"));
  if (target && row.target_name) link("projects", {target}, "Open project");
  if (details.event === "inventory") link("evidence", {target, inventory:row.id.slice(10)}, "Open inventory evidence");
  if (details.event === "evaluation") {
    link("evidence", {target, evaluation:row.id.slice(11)}, "Open assessment evidence");
    if (details.relation) link("evidence", {target, inventory:details.relation}, "Open assessed inventory");
  }
  if (details.event === "occurrence") {
    link("vulnerabilities", {detail:row.id, finding_target:target}, "Open vulnerability finding");
  }
  if (details.event === "behavior") link("evidence", {behavior:row.id.slice(9)}, "Open package review evidence");
  if (["audit", "review", "package-delivery"].includes(details.event) && details.relation) {
    link("evidence", {behavior:details.relation}, "Open package review evidence");
  }
  if (details.event === "assessment-failure") {
    article.append(element("p", "The schedule records the most recent failed assessment for this project."));
    link("projects", {target, section:"monitoring"}, "Open project monitoring");
  }
  if (details.event === "package-delivery" && details.evidence) {
    link("evidence", {target, inventory:details.evidence}, "Open affected inventory");
  } else if (details.evidence) {
    const params = target ? {target, evaluation:details.evidence} : {item:"evaluation-" + details.evidence};
    const label = details.event === "remediation" ? "Open affected assessment" :
      details.event === "occurrence" ? "Open first assessment" : "Open related assessment";
    link("evidence", params, label);
  }
  if (target && details.verification && details.relation) {
    link("remediation", {target, occurrence:details.relation, verification:details.verification}, "Open verification record");
    link("vulnerabilities", {detail:"occurrence-" + details.relation, finding_target:target}, "Open vulnerability finding");
  }
  if (actions.childElementCount) article.append(actions);
  if (details.event === "audit") {
    evidence(article, "Technical audit record", () =>
      api("portfolio/activity/detail/" + encodeURIComponent(row.id) + "?raw=true", {signal}));
  } else evidence(article, "Technical event metadata", details);
  panel.replaceChildren(pageLink("activity", activityListParams(route), back, "back-link"), article);
  title.tabIndex = -1;
  title.focus({preventScroll:true});
}

async function showNotificationProject(panel, target, signal) {
  const current = generation;
  const isCurrent = () => current === generation && !signal.aborted;
  const life = await api("targets/" + target + "/lifecycle?report=false", {signal});
  if (!isCurrent()) return;
  if (life.evaluation) await evaluationDeliveries(panel, life.evaluation.id, isCurrent, signal);
  else message(panel, "This project has no saved assessment to send.");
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
  technologyRequest?.abort();
  const technologySignal = page === "technologies" ? (technologyRequest = new AbortController()).signal : null;
  vulnerabilityRequest?.abort();
  const vulnerabilitySignal = page === "vulnerabilities" ? (vulnerabilityRequest = new AbortController()).signal : null;
  evidenceRequest?.abort();
  const evidenceSignal = page === "evidence" ? (evidenceRequest = new AbortController()).signal : null;
  activityRequest?.abort();
  const activitySignal = page === "activity" ? (activityRequest = new AbortController()).signal : null;
  remediationRequest?.abort();
  const remediationSignal = page === "remediation" ? (remediationRequest = new AbortController()).signal : null;
  systemRequest?.abort();
  const systemSignal = pages[page][1] === "System" ? (systemRequest = new AbortController()).signal : null;
  const notificationView = page === "notifications" && (route.params.has("delivery") || route.params.has("queue"));
  const remediationDetail = remediationDetailRoute(route);
  const activityId = page === "activity" ? route.params.get("detail") ?? route.params.get("item") : null;
  const evidenceRecord = evidenceRoute(route);
  if (!publicDashboard && triage && positiveId(triage.finding) && !positiveId(triage.group)
      && route.params.get("scanner") !== "1") {
    location.replace(routeHref("vulnerabilities", {
      target,
      detail:"grype-" + triage.evaluation + "-" + triage.finding,
      finding_target:target,
      ...(!route.params.has("severity") ? {legacy_source:"1"} : {})
    }));
    return;
  }
  const legacyVulnerability = page === "vulnerabilities" && !triage &&
    !route.params.has("detail") && route.params.has("item");
  const vulnerabilityId = page === "vulnerabilities" && !triage
    ? route.params.get(legacyVulnerability ? "item" : "detail") : null;
  if (vulnerabilityId?.startsWith("advisory-") && vulnerabilityId.length > 9) {
    const params = vulnerabilityListParams(route);
    for (const key of ["filter", "page", "group_by"]) params.delete(key);
    params.set("scope", "current");
    params.set("advisory", vulnerabilityId.slice(9));
    location.replace(routeHref(page, params));
    return;
  }
  const findingTarget = route.params.get("finding_target") || target;
  const legacyTechnology = page === "technologies" && !route.params.has("technology") && route.params.has("item");
  const technologyId = page === "technologies" ? route.params.get(legacyTechnology ? "item" : "technology") : null;
  const [title, group, description] = pages[page];
  const limited = role === "project_auditor", isSystem = group === "System";
  const projectView = page === "projects" && positiveId(target);
  const contextual = page !== "technologies" && page !== "activity" && page !== "remediation" &&
    vulnerabilityId === null && !evidenceRecord && positiveId(target) &&
    Boolean(projectView || triage || projectPortfolioSections[page]);
  const portfolioView = page !== "overview" && !isSystem && !projectView && !triage;
  el("pageHeading").textContent = title;
  el("pageGroup").textContent = group;
  el("breadcrumb").textContent = title;
  el("pageDescription").textContent = description;
  el("pageDescription").hidden = false;
  document.title = title + " | A.S.E.";
  for (const anchor of el("sidebar").querySelectorAll("a[data-page]")) {
    const name = anchor.dataset.page;
    anchor.hidden = (limited && pages[name][1] === "System") || (publicDashboard && name !== "projects");
    if (name === page) anchor.setAttribute("aria-current", "page");
    else anchor.removeAttribute("aria-current");
  }
  const view = notificationView || remediationDetail ||
    page === "integrations" && route.params.has("provider") ? routeHref(page, route.params) :
    page === "remediation" ? routeHref(page, {filter:remediationTab(route)}) :
    activityId !== null ? routeHref(page, {detail:activityId}) :
    page === "activity" && route.params.get("section") === "audit" ? routeHref(page, {section:"audit"}) :
    evidenceRecord ? routeHref(page, {kind:evidenceRecord.kind, id:evidenceRecord.id || "", target:target || ""}) :
    technologyId !== null ? routeHref(page, {technology:technologyId, ...(target ? {target} : {})}) :
    vulnerabilityId !== null ? routeHref(page, {detail:vulnerabilityId, ...(findingTarget ? {finding_target:findingTarget} : {})}) :
    triage ? routeHref(page, triage) :
    contextual ? routeHref(page, {target, section:projectSection(route)}) : page;
  if (shownView !== view) {
    if (shownView && technologyId === null) el("pageHeading").focus({preventScroll:true});
    globalThis.scrollTo(0, 0);
  }
  shownView = view;
  closeNavigation();
  linkedTriage = triage;
  el("overviewContent").hidden = page !== "overview";
  el("portfolioContent").hidden = !portfolioView;
  el("addProject").hidden = page !== "projects" || projectView || role !== "operator";
  if (el("addProject").hidden && el("projectRegistration").open) el("projectRegistration").close();
  el("projectContext").hidden = !contextual;
  el("projectDetail").hidden = !projectView && !triage;
  el("detail").replaceChildren();
  el("inventoryPolicyControls").hidden = el("importForm").hidden = el("importNote").hidden = true;
  el("inventoryPolicyResult").textContent = "";
  el("sbom").value = "";
  el("systemExtras").hidden = !isSystem || limited;
  el("configurationExtras").hidden = page !== "configuration";
  for (const id of ["portfolioData","portfolioFilters","resultDetail","systemPage"]) el(id).replaceChildren();
  if (limited && isSystem) {
    setStatus("This session does not include system access.", "error");
    return;
  }
  try {
    if (contextual) {
      if (targetRequest && sessionTargets.length && !sessionTargets.some(row => String(row.id) === target)) targetRequest = undefined;
      await loadTargets(current);
      if (current !== generation) return;
      renderProjectContext(target, projectSection(route), triage);
      if (!el("target").value) {
        el("projectContext").hidden = el("projectDetail").hidden = true;
        setStatus("This session cannot open the linked project.", "error");
        return;
      }
      if (!projectView && !triage && limited && !sessionTargets.find(row => String(row.id) === target)?.resolved) {
        const summary = await api("portfolio/projects?target=" + target + "&assessment=false");
        if (current !== generation) return;
        if (summary.rows[0]) {
          cacheScopedProject(summary.rows[0]);
          el("target").selectedOptions[0].textContent = summary.rows[0].title;
          projectHeading(summary.rows[0].title, projectSection(route));
        }
      }
    }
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
      await detail(route, current, confirmation, vulnerabilitySignal);
    } else if (portfolioView) {
      const panel = el("portfolioData");
      if (publicDashboard) {
        table(panel, "Projects", ["Project"], sessionTargets.map(project => [
          pageLink("projects", {target:project.id}, project.name),
        ]));
        return;
      }
      if (page === "activity") {
        message(panel, activityId === null ? "Loading activity…" : "Loading event…");
        if (activityId === null) {
          await loadActivityList(panel, route, current, activitySignal);
        } else {
          const row = await api("portfolio/activity/detail/" + encodeURIComponent(activityId), {signal:activitySignal});
          if (current === generation && !activitySignal.aborted) renderActivityDetail(panel, route, row, activitySignal);
        }
        return;
      }
      if (page === "vulnerabilities") {
        if (vulnerabilityId === null) {
          await loadVulnerabilityList(panel, route, current, vulnerabilitySignal);
        } else {
          message(panel, "Loading finding…");
          const params = new URLSearchParams({id:vulnerabilityId});
          if (findingTarget !== null) params.set("target", findingTarget);
          if (legacyVulnerability) params.set("legacy", "true");
          const saved = route.params.get("legacy_source") === "1" && /^grype-([1-9]\d*)-([1-9]\d*)$/.exec(vulnerabilityId);
          const report = await api("portfolio/vulnerabilities/detail?" + params, {
            signal:vulnerabilitySignal, allowMissing:Boolean(saved)
          });
          if (current !== generation) return;
          if (report) {
            renderVulnerabilityDetail(panel, route, report, vulnerabilitySignal);
          } else {
            const article = element("article", null, "panel vulnerability-detail");
            panel.replaceChildren(pageLink("vulnerabilities", vulnerabilityListParams(route), "Back to vulnerabilities", "back-link"), article);
            await renderLegacyEvidence(article, {target:findingTarget, evaluation:saved[1], finding:saved[2]}, current, vulnerabilitySignal);
          }
        }
        if (current === generation && confirmation) setStatus(confirmation, "success");
        return;
      }
      if (page === "technologies") {
        message(panel, technologyId !== null ? "Loading technology…" : "Loading technologies…");
        if (technologyId !== null) {
          const report = await technologyDetailRequest(route, technologyId, technologySignal, "overview", 1, legacyTechnology);
          if (current === generation) {
            const id = report.technology.id;
            if (legacyTechnology) {
              const params = projectedFilters(route);
              params.set("technology", id);
              history.replaceState(history.state, "", routeHref(page, params));
              shownView = routeHref(page, {technology:id, ...(target ? {target} : {})});
            }
            renderTechnologyDetail(panel, route, report, id, technologySignal);
            el("pageHeading").focus({preventScroll:true});
          }
        } else {
          const params = projectedFilters(route);
          params.set("grouped", "true");
          const [report] = await Promise.all([
            api("portfolio/technologies?" + params, {signal:technologySignal}), loadTargets(current)
          ]);
          if (current === generation) renderTechnologies(route, report);
        }
        return;
      }
      if (page === "evidence") {
        message(panel, evidenceRecord ? "Loading evidence record…" : "Loading evidence…");
        if (evidenceRecord) await renderEvidenceDetail(panel, route, evidenceRecord, evidenceSignal);
        else await loadEvidenceList(panel, route, current, evidenceSignal);
        return;
      }
      if (page === "remediation") {
        await loadRemediation(panel, route, current, remediationSignal);
        return;
      }
      message(panel, "Loading " + title.toLowerCase() + "…");
      const [report] = await Promise.all([
        api("portfolio/" + page + "?" + projectedFilters(route)),
        page !== "projects" && !contextual ? loadTargets(current) : null
      ]);
      if (current !== generation) return;
      renderPortfolio(route, report);
      const registrationProvider = route.params.get("register");
      if (page === "projects" && !contextual && role === "operator" &&
          Object.hasOwn(window.ASESystem.repositories, registrationProvider)) {
        registerFields.sourceType.value = "repository";
        registerFields.provider.value = registrationProvider;
        changeProjectSource();
        route.params.delete("register");
        history.replaceState(history.state, "", routeHref(page, route.params));
        if (!el("projectRegistration").open) el("projectRegistration").showModal();
      }
      if (confirmation) setStatus(confirmation, "success");
    } else if (isSystem) {
      const mount = el("systemPage");
      const view = element("div");
      mount.append(view);
      const system = globalThis.ASESystem;
      if (system) {
        const usesProfile = page === "configuration" || (page === "notifications" && !route.params.has("delivery"));
        const health = page === "notifications" && !notificationView ? operationsHealth() : null;
        await Promise.all([
          usesProfile || page === "health" ? loadTargets(current) : null,
          usesProfile ? loadProfile(current) : null
        ]);
        if (current !== generation) return;
        await system.render(view, page, {
          api, postJson, role, table, evidence, button, health, deliveryLabel, monitoringLabel, displayDate, badge, targets:sessionTargets,
          route, profile:profileSettings, signal:systemSignal, pageLink, portfolioPagination, rememberListReturn, restoreListReturn,
          showNotificationProject,
          check:route.params.get("check"),
          refreshProfile:settings => { if (current === generation) showProfile(settings); },
          openProject:target => { if (current === generation) openProject(target); }
        });
      }
      if (current !== generation) return;
    }
  } catch (error) {
    if (current !== generation) return;
    const panel = page === "overview" ? el("overviewContent") : portfolioView ? el("portfolioData") : null;
    if (panel) {
      const unavailable = legacyTechnology && ({
        400:"This saved technology link is invalid.",
        404:"This saved technology is no longer in the accessible inventories.",
        409:"This saved link matches more than one technology. Use the list to choose the intended record.",
        503:"The available inventories could not establish a unique match for this saved technology link."
      })[error.status];
      const evidenceUnavailable = evidenceRecord && error.status === 404 ?
        "This saved evidence is unavailable to this session." : null;
      message(panel, evidenceUnavailable || unavailable || error.message);
      const retry = element("div", null, "detail-actions");
      if (!legacyTechnology || ![400, 404, 409].includes(error.status)) button(retry, "Try again", () => renderRoute());
      if (legacyTechnology) retry.append(pageLink(page, projectedFilters(route), "Back to technologies", "control-link"));
      else if (vulnerabilityId !== null) retry.append(pageLink(page, vulnerabilityListParams(route), "Back to vulnerabilities", "control-link"));
      else if (activityId !== null) retry.append(pageLink(page, activityListParams(route), "Back to Activity", "control-link"));
      else if (evidenceRecord) retry.append(pageLink(page, evidenceListParams(route), "Back to Evidence", "control-link"));
      else if (remediationDetail) retry.append(pageLink(page, remediationListParams(route), "Back to remediation", "control-link"));
      else if (portfolioView) retry.append(pageLink(page, contextual ? {target} : {}, "Clear filters", "control-link"));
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
