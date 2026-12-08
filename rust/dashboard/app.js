"use strict";
const el = id => document.getElementById(id);
let token = "", generation = 0, profileSettings = null;
async function api(path, options = {}) {
  const response = await fetch("/api/" + path, {...options, headers: {...options.headers, Authorization: "Bearer " + token}});
  if (options.allowMissing && response.status === 404) return null;
  if (response.status === 401) throw new Error("Access denied. Reconnect with the operator token.");
  if (!response.ok) throw new Error("Request failed (HTTP " + response.status + ").");
  return response.json();
}
function button(container, label, perform) {
  const control = document.createElement("button");
  control.textContent = label;
  control.addEventListener("click", async () => {
    const current = generation;
    control.disabled = true;
    try { await perform(control); }
    catch (error) { if (current === generation) el("status").textContent = error.message; }
    finally { control.disabled = false; }
  });
  container.append(control);
}
function evidence(container, label, value) {
  const details = document.createElement("details"), summary = document.createElement("summary"), pre = document.createElement("pre");
  summary.textContent = label;
  pre.textContent = JSON.stringify(value, null, 2);
  details.append(summary, pre);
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
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const current = generation, data = new FormData(form);
    const input = {actor:data.get("actor"), reason:data.get("reason")};
    if (!active) input.for_seconds = Number(data.get("hours")) * 3600;
    const path = "targets/" + target + (active ? "/exception-records/" + active + "/revoke" : "/exceptions/" + row.id);
    submit.disabled = true;
    try {
      await api(path, {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(input)});
      if (current === generation) await detail();
    } catch(error) { if (current === generation) el("status").textContent = error.message; }
    finally { submit.disabled = false; }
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
async function detail() {
  const current = ++generation, target = el("target").value, container = el("detail");
  container.replaceChildren();
  el("importForm").hidden = !target; el("importNote").hidden = !target;
  el("sbom").value = "";
  if (!target) return;
  el("status").textContent = "Loading target…";
  try {
    const [life, schedule, inventory] = await Promise.all([api("targets/" + target + "/lifecycle"), api("targets/" + target + "/schedule"), api("targets/" + target + "/inventory", {allowMissing:true})]);
    if (current !== generation) return;
    if (inventory) {
      const components = inventory.inventory.components;
      const inventoryView = document.createElement("section"); container.append(inventoryView);
      function inventoryPage(offset) {
        inventoryView.replaceChildren();
        table(inventoryView, "Inventory (" + components.length + " components)", ["Component","Version","Coverage"],
          components.slice(offset, offset + 50).map(c => [c.name,c.version,c.coverage_warning || (c.purl ? "Package identified" : "Identifier missing")]));
        if (offset > 0) button(inventoryView, "Previous components", () => inventoryPage(offset - 50));
        if (offset + 50 < components.length) button(inventoryView, "Next components", () => inventoryPage(offset + 50));
      }
      inventoryPage(0);
      dependencyGraph(container, target, inventory.snapshot, current);
    } else { const note = document.createElement("p"); note.textContent = "This target has no saved inventory."; container.append(note); }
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
        button(action, row.remediation_status || "View history", () => showHistory(row));
        const exceptions = document.createElement("span");
        async function showExceptions(after = 0) {
          const data = await api("targets/" + target + "/exceptions/" + row.id + "?after=" + after);
          if (current !== generation) return;
          evidence(exceptions, "Exception records for " + row.advisory_id, data.exceptions);
          if (data.next_after) button(exceptions, "More exceptions", async control => {
            await showExceptions(data.next_after); control.remove();
          });
        }
        button(exceptions, row.active_exception_id ? "Active exception" : "Exception history", async control => {
          await showExceptions(); control.remove();
          if (current === generation) exceptionForm(exceptions, row, target);
        });
        return [row.advisory_id,row.purl,row.provider,row.state,action,exceptions];
      });
      table(findings, "Findings", ["Advisory","Package","Provider","State","Remediation","Exceptions"], rows);
      if (page.next_after) button(findings, "More findings", async control => {
        const next = await api("targets/" + target + "/lifecycle?after=" + page.next_after);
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
    if (Array.isArray(assessed)) table(container, "Evaluated risk", ["Advisory","Priority","Reason"],
      assessed.map(row => [row.display_id,row.assessment?.priority,row.assessment?.reason]));
    evidence(container, "Latest evaluation and risk evidence", life.evaluation);
    evidence(container, "Schedule", schedule);
    const controls = el("targetControls").content.cloneNode(true);
    const assignment = controls.querySelector(".assignment"), settings = controls.querySelector(".schedule");
    assignment.elements.owner.value = el("target").selectedOptions[0].dataset.owner;
    settings.elements.every_seconds.value = schedule?.interval_seconds ?? 3600;
    for (const key of ["refresh_inventory", "scan_grype"]) settings.elements[key].checked = Boolean(schedule?.[key]);
    for (const form of [assignment, settings]) {
      form.addEventListener("submit", async event => {
        event.preventDefault();
        const ownerChange = form === assignment;
        const input = ownerChange ? {owner:form.elements.owner.value} : {every_seconds:Number(form.elements.every_seconds.value)};
        if (!ownerChange) {
          for (const box of form.querySelectorAll("input[type=checkbox]")) input[box.name] = box.checked;
        }
        const submit = form.querySelector("button"); submit.disabled = true;
        try {
          await api("targets/" + target + (ownerChange ? "/owner" : "/schedule"), {method:"POST",
            headers:{"Content-Type":"application/json"},body:JSON.stringify(input)});
          if (current === generation) await refresh(target);
        } catch (error) { if (current === generation) el("status").textContent = error.message; }
        finally { submit.disabled = false; }
      });
    }
    container.append(controls);
    if (schedule?.enabled) {
      const pause = document.createElement("button");
      pause.textContent = "Pause schedule";
      pause.addEventListener("click", async () => {
        pause.disabled = true;
        try { await api("targets/" + target + "/schedule/pause", {method:"POST"}); if (current === generation) await detail(); }
        catch (error) { if (current === generation) { el("status").textContent = error.message; pause.disabled = false; } }
      });
      container.append(pause);
    }
    if (life.evaluation) {
      const deliveryPath = "evaluations/" + life.evaluation.id + "/deliveries";
      const [deliveries, destinations] = await Promise.all([api(deliveryPath), api("destinations")]);
      if (current !== generation) return;
      table(container, "Notification delivery", ["Destination","State","Attempts","Last outcome"],
        deliveries.map(row => [row.destination,row.state,row.attempts,row.last_outcome]));
      if (destinations.length) {
        const label = document.createElement("label"), select = document.createElement("select");
        label.textContent = "Notification destination";
        for (const destination of destinations) select.add(new Option(destination));
        label.append(select); container.append(label);
        button(container, "Queue notification", async () => {
          await api(deliveryPath, {method:"POST",headers:{"Content-Type":"application/json"},
            body: JSON.stringify({destinations:[select.value]})});
          if (current === generation) await detail();
        });
      }
    }
    el("status").textContent = "Target loaded.";
  } catch (error) { if (current === generation) el("status").textContent = error.message; }
}
function showRoute() {
  const form = el("routeForm"), owner = form.elements.owner.value;
  const route = profileSettings && Object.hasOwn(profileSettings.routes, owner) ? profileSettings.routes[owner] : null;
  for (const name of ["p0","p1"]) {
    for (const option of form.elements[name].options) option.selected = Boolean(route?.[name].includes(option.value));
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
  for (const name of ["p0","p1"]) {
    el("routeForm").elements[name].replaceChildren(...settings.destinations.map(dest => new Option(dest, dest)));
  }
  showRoute();
}
async function saveProfile(change) {
  const session = token;
  try {
    const saved = await api("profile", {method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({revision:profileSettings.revision,change})});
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
  const p0 = selected("p0"), p1 = selected("p1");
  if (!p0.length && !p1.length) { el("status").textContent = "Select a destination to save a route."; return; }
  saveProfile({action:"route", owner:form.elements.owner.value, p0, p1});
});
el("routeForm").elements.remove.addEventListener("click", () => {
  if (el("routeForm").reportValidity()) saveProfile({action:"route", owner:el("routeForm").elements.owner.value, p0:[], p1:[]});
});

async function refresh(selected) {
  const current = ++generation;
  el("status").textContent = "Loading monitoring data…";
  el("detail").replaceChildren(); el("health").replaceChildren(); el("target").replaceChildren();
  try {
    const [health, targets, settings] = await Promise.all([api("health"), api("targets"), api("profile")]);
    if (current !== generation) return;
    el("workspace").hidden = false; el("login").hidden = true;
    showProfile(settings);
    evidence(el("health"), health.checks_passed ? "Checks passed" : "Checks need attention", health);
    for (const target of targets) {
      const option = new Option(target.name, target.id);
      option.dataset.owner = target.owner ?? "";
      el("target").add(option);
    }
    if (selected != null) el("target").value = String(selected);
    el("importForm").hidden = !targets.length; el("importNote").hidden = !targets.length;
    if (targets.length) await detail(); else el("status").textContent = "No targets registered.";
  } catch (error) { if (current === generation) el("status").textContent = error.message; }
}
el("login").addEventListener("submit", event => {event.preventDefault(); token = el("token").value; el("token").value = ""; refresh();});
el("refresh").addEventListener("click", () => refresh(el("target").value || undefined));
el("target").addEventListener("change", detail);
el("disconnect").addEventListener("click", () => {token = ""; generation++; showProfile(null); el("routeForm").reset(); el("registerForm").reset(); el("workspace").hidden = true; el("login").hidden = false; for(const id of ["detail","target","health"]) el(id).replaceChildren(); el("status").textContent = "Disconnected.";});

el("importForm").addEventListener("submit", async event => {
  event.preventDefault();
  const current = generation, file = el("sbom").files[0], target = el("target").value;
  if (!file || !target) return;
  if (file.size > 16 * 1024 * 1024) { el("status").textContent = "Inventory exceeds the 16 MiB limit."; return; }
  const button = el("importForm").querySelector("button"); button.disabled = true;
  try {
    await api("targets/" + target + "/inventory", {method:"POST", body:file});
    if (generation === current) await detail();
  } catch(error) { if (generation === current) el("status").textContent = error.message; }
  finally { button.disabled = false; }
});

el("registerForm").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget, sessionToken = token, previousTarget = el("target").value, control = form.querySelector("button");
  const input = Object.fromEntries([...new FormData(form)].filter(([, value]) => value.trim()));
  control.disabled = true;
  try {
    const target = await api("targets", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(input)});
    if (token === sessionToken && el("target").value === previousTarget) { form.reset(); await refresh(target.id); }
  } catch (error) { if (token === sessionToken) el("status").textContent = error.message; }
  finally { control.disabled = false; }
});
