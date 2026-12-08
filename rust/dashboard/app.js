"use strict";
const el = id => document.getElementById(id);
let token = "", generation = 0;
async function api(path, options = {}) {
  const response = await fetch("/api/" + path, {...options, headers: {Authorization: "Bearer " + token}});
  if (options.allowMissing && response.status === 404) return null;
  if (response.status === 401) throw new Error("Access denied. Reconnect with the operator token.");
  if (!response.ok) throw new Error("Request failed (HTTP " + response.status + ").");
  return response.json();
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
  for (const values of rows) { const row = body.insertRow(); for (const value of values) row.insertCell().textContent = value ?? "Unknown"; }
  const wrap = document.createElement("div"); wrap.className = "scroll"; wrap.append(table); container.append(wrap);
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
      table(container, "Inventory (" + components.length + " components)", ["Component","Version","Coverage"], components.slice(0, 50).map(c => [c.name,c.version,c.coverage_warning || (c.purl ? "Package identified" : "Identifier missing")]));
      if (components.length > 50) { const note = document.createElement("p"); note.textContent = "First 50 components shown. The inventory API returns the full snapshot."; container.append(note); }
    } else { const note = document.createElement("p"); note.textContent = "This target has no saved inventory."; container.append(note); }
    table(container, "Findings", ["Advisory","Package","Provider","State","Remediation"], life.occurrences.map(row => [row.advisory_id,row.purl,row.provider,row.state,row.remediation_status || "No verified fix"]));
    evidence(container, "Latest evaluation and risk evidence", life.evaluation);
    evidence(container, "Schedule", schedule);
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
      const deliveries = await api("evaluations/" + life.evaluation.id + "/deliveries");
      if (current !== generation) return;
      evidence(container, "Notification delivery", deliveries);
    }
    el("status").textContent = life.next_after ? "Showing the first 100 occurrences. Use the API cursor for additional results." : "Target loaded.";
  } catch (error) { if (current === generation) el("status").textContent = error.message; }
}
async function refresh() {
  const current = ++generation;
  el("status").textContent = "Loading monitoring data…";
  el("detail").replaceChildren(); el("health").replaceChildren(); el("target").replaceChildren();
  try {
    const [health, targets] = await Promise.all([api("health"), api("targets")]);
    if (current !== generation) return;
    el("workspace").hidden = false; el("login").hidden = true;
    evidence(el("health"), health.checks_passed ? "Checks passed" : "Checks need attention", health);
    for (const target of targets) el("target").add(new Option(target.name, target.id));
    el("importForm").hidden = !targets.length; el("importNote").hidden = !targets.length;
    if (targets.length) await detail(); else el("status").textContent = "No targets registered. Register a target with ase add.";
  } catch (error) { if (current === generation) el("status").textContent = error.message; }
}
el("login").addEventListener("submit", event => {event.preventDefault(); token = el("token").value; el("token").value = ""; refresh();});
el("refresh").addEventListener("click", refresh);
el("target").addEventListener("change", detail);
el("disconnect").addEventListener("click", () => {token = ""; generation++; el("workspace").hidden = true; el("login").hidden = false; for(const id of ["detail","target","health"]) el(id).replaceChildren(); el("status").textContent = "Disconnected.";});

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
