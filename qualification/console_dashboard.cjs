const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { chromium, request: playwrightRequest } = require("playwright");

const [address, target, evaluation] = process.argv.slice(2);
const {
  ASE_API_TOKEN, ASE_FIXTURE_PROJECT, ASE_AUDITOR_TOKEN, ASE_CHROMIUM,
  ASE_CONSOLE_SCREENSHOTS, ASE_EMPTY_CONSOLE,
  ASE_FIXTURE_OPERATOR_PASSWORD, ASE_FIXTURE_PROJECT_PASSWORD, ASE_FIXTURE_AUDITOR_PASSWORD,
} = process.env;
const origin = new URL(address);
assert.equal(origin.protocol, "http:");
assert.equal(origin.hostname, "127.0.0.1");
assert(ASE_API_TOKEN && ASE_FIXTURE_PROJECT && ASE_FIXTURE_OPERATOR_PASSWORD && ASE_FIXTURE_PROJECT_PASSWORD
  && /^[1-9]\d*$/.test(target) && /^[1-9]\d*$/.test(evaluation),
  "provide a loopback fixture URL, a granted target ID, a Grype evaluation ID and fixture credentials");

const monitoring = ["projects", "technologies", "vulnerabilities", "evidence", "remediation", "activity"];
const system = ["configuration", "integrations", "notifications", "health"];
const systemHeading = {
  configuration: "Configuration readiness",
  integrations: "Source control",
  notifications: "Delivery queue",
  health: "Service checks",
};

function api(request, endpoint, token, data) {
  const url = new URL("/api/" + endpoint, origin).href;
  const headers = token ? { Authorization: "Bearer " + token } : {};
  return data ? request.post(url, { headers, data }) : request.get(url, { headers });
}

async function capture(page, name) {
  if (!ASE_CONSOLE_SCREENSHOTS) return;
  fs.mkdirSync(ASE_CONSOLE_SCREENSHOTS, { recursive: true });
  await page.screenshot({ path: path.join(ASE_CONSOLE_SCREENSHOTS, name + ".png"), fullPage: true });
}

async function connect(page, url, username, password) {
  await page.goto(url.href);
  const form = page.locator("#login");
  await form.locator('[autocomplete="username"]').fill(username);
  await form.locator('[autocomplete="current-password"]').fill(password);
  await form.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.locator("#workspace").waitFor();
}

async function openPage(page, section) {
  const link = page.locator(`#sidebar a[data-page="${section}"]`);
  await link.click();
  await page.waitForFunction(section => location.hash.slice(1).split("?")[0] === section
    && document.querySelector("#sidebar a[aria-current=page]")?.dataset.page === section, section);
  await page.locator("#pageHeading").waitFor();
}

async function portfolio(page, action) {
  const response = page.waitForResponse(result => new URL(result.url()).pathname.startsWith("/api/portfolio/"));
  await action();
  assert.equal((await response).status(), 200);
  await page.locator("#portfolioData").waitFor();
  await page.locator('#portfolioSearch, #portfolioFilters input[name="q"]').waitFor();
}

async function fitsViewport(page) {
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    `Page overflows its viewport: ${page.url()}`);
}

async function verifyMetrics(page, request) {
  const overview = await api(request, "portfolio/overview", ASE_API_TOKEN);
  assert.equal(overview.status(), 200);
  const { counts, attention_projects: attention, risk, changes } = await overview.json();
  const historical = page.locator("#overviewContent details").filter({
    has: page.locator('[data-stat="historical_critical"]'),
  });
  await historical.locator("summary").waitFor();
  assert.equal(await historical.locator('[data-stat="historical_critical"]').isVisible(), false);
  await historical.locator("summary").click();
  const metrics = await page.locator("#overviewContent a[data-stat]").evaluateAll(items => items.map(item => ({
    key: item.dataset.stat,
    value: item.querySelector(".metric-value").textContent,
    href: item.getAttribute("href"),
  })));
  const keys = metrics.map(metric => metric.key);
  assert.equal(new Set(keys).size, keys.length, "overview links repeat a metric");
  for (const key of ["projects", "active_projects", "remediations", "languages", "frameworks", "technologies", "packages"]) {
    assert(keys.includes(key), `missing overview metric ${key}`);
  }
  for (const period of ["current", "historical"]) {
    for (const severity of ["critical", "high", "medium", "low", "negligible", "unknown"]) {
      assert(keys.includes(period + "_" + severity));
    }
  }
  for (const metric of metrics.filter(item => Object.hasOwn(counts, item.key))) {
    assert.equal(Number(metric.value.replace(/[^0-9]/g, "")), counts[metric.key], metric.key);
    const [view, search] = metric.href.slice(1).split("?");
    assert(monitoring.includes(view), metric.href);
    const result = await api(request, "portfolio/" + view + (search ? "?" + search : ""), ASE_API_TOKEN);
    assert.equal(result.status(), 200, metric.href);
    const records = (await result.json()).total;
    assert.equal(records, counts[metric.key], `${metric.key} links to a different count`);
  }
  await historical.locator("summary").click();

  const summary = page.getByRole("region", { name: "Security and monitoring summary", exact: true });
  for (const [filter, count] of [["active", counts.active_projects], ["attention", counts.attention_projects],
    ["current-critical", counts.current_critical], ["verified", counts.remediations]]) {
    assert.equal(await summary.locator(`a[href$="?filter=${filter}"] .metric-value`).innerText(), count.toLocaleString());
  }

  const projectResponse = await api(request, "portfolio/projects", ASE_API_TOKEN);
  assert.equal(projectResponse.status(), 200);
  const projectReport = await projectResponse.json();
  assert.equal(projectReport.total, counts.projects);
  const projectRows = projectReport.rows.slice();
  for (let page = 2; page <= projectReport.pages; page++) {
    const next = await api(request, "portfolio/projects?page=" + page, ASE_API_TOKEN);
    assert.equal(next.status(), 200);
    projectRows.push(...(await next.json()).rows);
  }
  const perProject = new Set(projectRows.map(row => row.target_id));
  assert.equal(perProject.size, counts.projects);
  assert.equal(projectRows.filter(row => row.details.monitoring_configuration === "scheduled").length, counts.active_projects);
  for (const [key, total] of [
    ["critical", counts.current_critical], ["high", counts.current_high],
    ["p0", risk.p0], ["p1", risk.p1], ["confirmed_deployment", risk.confirmed_deployment],
  ]) {
    const recorded = projectRows.reduce((sum, row) => sum + (row.details.assessment[key] ?? 0), 0);
    assert.equal(recorded, total, key + " project counts differ from the Overview");
  }

  const affected = await api(request, "portfolio/projects?filter=attention", ASE_API_TOKEN);
  assert.equal(affected.status(), 200);
  assert.equal((await affected.json()).total, counts.attention_projects);
  const attentionPanel = page.locator("#overviewContent .attention-panel");
  for (const project of attention) {
    const item = attentionPanel.getByRole("listitem").filter({ hasText: project.title });
    const text = await item.innerText();
    const issues = project.issues?.length ? project.issues : [project];
    for (const issue of issues) {
      assert(text.includes(issue.reason) && text.includes(issue.action));
    }
    const action = item.getByRole("link", { name: "Open project: " + project.title, exact: true });
    const params = new URLSearchParams({ target: project.target_id });
    if (issues[0].check) params.set("check", issues[0].check);
    assert.equal(await action.getAttribute("href"), "#projects?" + params);
  }

  const riskPanel = page.locator("#overviewContent section").filter({
    has: page.getByRole("heading", { name: "Risk priorities", exact: true }),
  });
  for (const [key, filter, label] of [["p0", "priority-p0", "Highest priority (P0)"],
    ["p1", "priority-p1", "High priority (P1)"],
    ["confirmed_deployment", "deployment-confirmed", "Confirmed deployment matches"]]) {
    const result = await api(request, "portfolio/vulnerabilities?filter=" + filter, ASE_API_TOKEN);
    assert.equal(result.status(), 200);
    assert.equal((await result.json()).total, risk[key]);
    const metric = riskPanel.locator(".overview-stat").filter({ hasText: label });
    const known = key === "confirmed_deployment" ? risk.deployment_status !== "not_assessed" :
      risk.priority_assessed > 0;
    assert.equal(await metric.locator(".metric-value").innerText(), known ? risk[key].toLocaleString() : "Unknown");
    assert.equal(await metric.getAttribute("href"), known ? "#vulnerabilities?filter=" + filter : null);
  }
  const production = riskPanel.locator(".overview-stat").filter({ hasText: "Confirmed production exposure" });
  assert.equal(await production.locator(".metric-value").innerText(), risk.production_exposure?.toLocaleString() ?? "Unknown");

  const trend = page.getByRole("group", { name: "Security change period", exact: true });
  for (const range of [30, 90, 7]) {
    const control = trend.getByRole("button", { name: range + " days", exact: true });
    await control.click();
    assert.equal(await control.getAttribute("aria-pressed"), "true");
    const days = changes.days.slice(-range);
    for (const key of ["new", "changed", "reopened", "verified_resolved"]) {
      const values = days.map(day => day[key]);
      const expected = values.some(value => value === null) ? "Unknown" :
        values.reduce((sum, value) => sum + value, 0).toLocaleString();
      assert.equal(await page.locator(`.trend-row[data-series="${key}"] .metric-value`).innerText(), expected);
    }
    assert.equal(await page.locator(".trend-values tbody tr").count(), days.length);
  }
}

async function verifyManagedCredential(page, request) {
  await openPage(page, "configuration");
  const form = page.locator("#systemProjectCredentialForm");
  await form.locator('[name="name"]').fill("browser-acceptance");
  await form.locator('[name="targets"]').selectOption(target);
  const sent = page.waitForRequest(request => new URL(request.url()).pathname === "/api/profile"
    && request.method() === "POST");
  await form.getByRole("button", { name: "Create project credential" }).click();
  const response = await sent;
  const revealed = page.getByLabel("New API token", { exact: true });
  await revealed.waitFor();
  const token = await revealed.inputValue();
  assert(/^ase-project-[0-9a-f]{64}$/.test(token), "Generated credential has an unexpected format");
  const digest = createHash("sha256").update(token).digest("hex");
  assert(response.postDataJSON().change.sha256 === digest, "Browser did not submit the token digest");
  assert(!response.postData().includes(token), "Credential plaintext was sent to the mutation API");
  for (const endpoint of ["profile", "system-integrations", "access", "audit"]) {
    const response = await api(request, endpoint, ASE_API_TOKEN);
    assert.equal(response.status(), 200);
    const body = await response.text();
    assert(!body.includes(token) && !body.includes(digest), `Credential material appeared in ${endpoint}`);
  }
  const session = await api(request, "session", token);
  assert.equal(session.status(), 200);
  assert.deepEqual(await session.json(), { role: "project_auditor", targets: [Number(target)] });
  assert.equal((await api(request, "targets/" + target + "/inventory", token)).status(), 200);
  assert.equal((await api(request, "portfolio/projects?target=" + (Number(target) + 1), token)).status(), 403);
  assert.equal((await api(request, "profile", token, { revision: "invalid", change: {
    action: "worker", trusted: false,
  } })).status(), 403);
  assert(await page.evaluate(credential => ![localStorage, sessionStorage].some(storage =>
    Object.values(storage).some(value => value.includes(credential))), token), "Secret appeared in browser storage");
  await openPage(page, "integrations");
  await revealed.waitFor({ state: "detached" });
  await openPage(page, "configuration");
  const row = page.getByRole("row").filter({ hasText: "browser-acceptance" });
  await row.waitFor();
  assert.equal(await revealed.count(), 0);
  page.once("dialog", dialog => dialog.accept());
  await row.getByRole("button", { name: "Revoke credential", exact: true }).click();
  await page.getByText("Project credential revoked.", { exact: true }).waitFor();
  assert.equal((await api(request, "session", token)).status(), 401);
  assert.equal((await api(request, "session", ASE_FIXTURE_PROJECT)).status(), 200);
}

async function verifyIntegrationControls(page, request) {
  const enroll = page.locator("#projectRegistration");
  for (const [provider, repository] of [
    ["github", "ase-fixture/storefront"],
    ["gitlab", "ase-fixture/backend/storefront"],
    ["bitbucket", "ase-fixture/storefront"],
    ["azure", "ase-fixture/apps/storefront"],
  ]) {
    const name = "Acceptance " + provider;
    await openPage(page, "integrations");
    await page.locator('.integration-card[href="#integrations?provider=' + provider + '"]').click();
    await page.getByRole("link", { name: "Register repository", exact: true }).click();
    await enroll.waitFor();
    assert.equal(await enroll.locator('[name="provider"]').inputValue(), provider);
    await enroll.locator('[name="source"]').fill(repository);
    await enroll.locator('[name="name"]').fill(name);
    await enroll.getByRole("button", { name: "Register project", exact: true }).click();
    await enroll.waitFor({state:"hidden"});
    const response = await api(request, "targets", ASE_API_TOKEN);
    assert.equal(response.status(), 200);
    const registered = (await response.json()).find(row => row.name === name);
    assert(registered);
    await page.waitForURL(url => new URLSearchParams(url.hash.split("?")[1]).get("target") === String(registered.id));
  }
  await openPage(page, "notifications");
  const routes = page.locator("#notificationRoutes");
  const projects = await (await api(request, "targets", ASE_API_TOKEN)).json();
  const owner = projects.find(row => String(row.id) === target).owner;
  assert(owner, "the delivery fixture needs an assigned project owner");
  await routes.getByLabel("Project owner").selectOption(owner);
  await routes.getByRole("checkbox", {name:"P0 and P1 for fixture-browser-form", exact:true}).check();
  await routes.getByRole("button", { name: "Save route", exact: true }).click();
  await page.getByText("Profile saved.", { exact: false }).waitFor();
  const profile = await (await api(request, "profile", ASE_API_TOKEN)).json();
  assert(profile.routes[owner].p1.includes("fixture-browser-form"));
  const filters = page.locator(".delivery-filters");
  await filters.locator('[name="target"]').selectOption(target);
  await filters.locator('[name="destination"]').fill("fixture-browser-form");
  await filters.locator('[name="delivery_state"]').selectOption("pending");
  await filters.getByRole("button", {name:"Apply filters"}).click();
  await page.getByRole("link", {name:/^Queue latest assessment for /}).click();
  const delivery = page.locator(".panel").filter({has:page.getByRole("heading", {name:"Latest assessment deliveries"})});
  await delivery.getByLabel("Notification destination").selectOption("fixture-browser-form");
  page.once("dialog", dialog => dialog.accept());
  await delivery.getByRole("button", { name: "Queue notification", exact: true }).click();
  await delivery.getByRole("link", { name: "fixture-browser-form", exact: true }).waitFor();
  await page.getByText("Notification queued.", { exact: true }).waitFor();
  await page.getByRole("link", {name:"Back to delivery history"}).click();
  const history = page.getByRole("region", {name:"Delivery history results"});
  await history.getByRole("link", {name:"fixture-browser-form", exact:true}).first().click();
  await page.getByRole("heading", {name:"Notification to fixture-browser-form", exact:true}).waitFor();
  await page.getByRole("link", {name:"Open assessment", exact:true}).waitFor();
  assert.equal(await history.count(), 0);
  await page.getByRole("link", {name:"Back to delivery history"}).click();
  await history.waitFor();
  assert.equal(await filters.locator('[name="delivery_state"]').inputValue(), "pending");
  const scopedActivity = await api(request, "portfolio/activity?filter=notification&delivery_state=pending&destination=fixture-browser-form&target=" + target, ASE_API_TOKEN);
  assert.equal(scopedActivity.status(), 200);
  const { rows } = await scopedActivity.json();
  assert(rows.some(row => row.title === "Notification to fixture-browser-form"));
  assert(rows.every(row => String(row.target_id) === target && row.details.state === "pending"));
  const detail = await api(request, "portfolio/activity/detail/" + rows[0].id, ASE_API_TOKEN);
  assert.equal(detail.status(), 200);
  const record = await detail.json();
  assert.equal(record.details.attempts, 0);
  assert(Number.isInteger(record.details.queued_at));
  assert.equal((await api(request, "portfolio/activity/detail/" + rows[0].id, ASE_FIXTURE_PROJECT)).status(), 403);
  const restrictedActivity = await api(request, "portfolio/activity?filter=notification&target=" + target, ASE_FIXTURE_PROJECT);
  assert.equal(restrictedActivity.status(), 200);
  assert.equal((await restrictedActivity.json()).total, 0);
}

async function main() {
  const browser = await chromium.launch(ASE_CHROMIUM ? { executablePath: ASE_CHROMIUM } : {});
  const external = await playwrightRequest.newContext();
  try {
    const desktop = await browser.newContext({ viewport: { width: 1440, height: 990 } });
    const page = await desktop.newPage();
    const uncaught = [];
    page.on("pageerror", error => uncaught.push(error.message));
    await page.goto(origin.href);
    await capture(page, "00-sign-in");
    await connect(page, origin, "fixture-operator", ASE_FIXTURE_OPERATOR_PASSWORD);
    await page.locator('#overviewContent a[data-stat="projects"]').waitFor();
    await fitsViewport(page);
    await verifyMetrics(page, external);
    await capture(page, "01-overview");

    await portfolio(page, () => page.locator('#overviewContent a[data-stat="current_critical"]').click());
    assert.match(page.url(), /#vulnerabilities\?.*filter=current-critical/);
    assert.equal(await page.locator("#portfolioFilter").inputValue(), "current");
    assert.equal(await page.locator("#vulnerability-severity").inputValue(), "critical");
    await page.goBack();
    await page.locator('#overviewContent a[data-stat="projects"]').waitFor();

    for (const [index, section] of monitoring.entries()) {
      await portfolio(page, () => openPage(page, section));
      await page.locator('#portfolioSearch, #portfolioFilters input[name="q"]').waitFor();
      await fitsViewport(page);
      await capture(page, String(index + 2).padStart(2, "0") + "-" + section);
    }
    await page.setViewportSize({ width: 2560, height: 1024 });
    assert(await page.evaluate(() =>
      document.querySelector(".page-content").clientWidth === document.querySelector(".console").clientWidth),
    "desktop content uses the full width inside the sidebar");
    await page.setViewportSize({ width: 1440, height: 990 });
    await portfolio(page, () => openPage(page, "projects"));
    const firstRow = page.locator("#portfolioData .data-row-link").first();
    await firstRow.waitFor();
    const title = (await firstRow.innerText()).trim();
    async function search(query) {
      await page.locator("#portfolioSearch").fill(query);
      await page.getByRole("button", { name: "Apply filters" }).click();
    }
    await portfolio(page, () => search("ase-no-fixture-project-22508"));
    await page.waitForFunction(() => document.querySelector("#portfolioData .data-row-link") === null);
    await portfolio(page, () => search(title));
    await page.locator("#portfolioData .data-row-link").first().click();
    await page.locator("#projectContext #target").waitFor();
    await portfolio(page, () => page.getByRole("link", { name: "All projects", exact: true }).click());
    await page.locator(`#portfolioData .data-row-link[href="#projects?target=${target}"]`).click();
    const projectSummary = await (await api(external, "portfolio/projects?target=" + target, ASE_API_TOKEN)).json();
    await page.waitForFunction(target => location.hash === "#projects?target=" + target, target);
    await page.getByRole("heading", { level: 1, name: projectSummary.rows[0].title, exact: true }).waitFor();
    await page.locator("#projectContext #target").waitFor();
    await page.getByRole("heading", { name: "Security posture", exact: true }).waitFor();
    await capture(page, "12-project-detail");
    await page.locator("#projectNav").getByRole("link", { name: "Vulnerabilities", exact: true }).click();
    await page.getByRole("heading", { name: "Tracked findings", exact: true }).waitFor();
    const viewFinding = page.getByRole("button", { name: /^View finding/ }).first();
    await viewFinding.click();
    const investigation = page.getByRole("dialog");
    await investigation.waitFor();
    await investigation.getByRole("button", { name: "Close finding", exact: true }).click();
    await investigation.waitFor({ state: "hidden" });
    await page.locator("#projectNav").getByRole("link", { name: "Monitoring", exact: true }).click();
    await page.getByText("Configure recurring schedule", { exact: true }).click();
    const scheduleForm = page.locator("#detail .schedule");
    await scheduleForm.getByLabel("Scan inventory with offline Grype").uncheck();
    await scheduleForm.getByLabel("Refresh inventory from the registered source").uncheck();
    await scheduleForm.getByLabel("Check public advisories (OSV)").uncheck();
    assert(await scheduleForm.getByLabel("Allow OSV to receive and match this saved inventory on recurring checks").isDisabled());
    await scheduleForm.getByRole("button", { name: "Save and enable schedule" }).click();
    await page.getByRole("status").filter({ hasText: "Select at least one monitoring task." }).waitFor();
    await scheduleForm.getByLabel("Scan inventory with offline Grype").check();
    await scheduleForm.getByLabel("Run every (seconds)").fill("1800");
    const historyLength = await page.evaluate(() => history.length);
    await scheduleForm.getByRole("button", { name: "Save and enable schedule" }).click();
    await page.getByRole("status").filter({ hasText: "Monitoring schedule saved." }).waitFor();
    assert.equal(await page.evaluate(() => history.length), historyLength);
    const schedule = await (await api(external, "targets/" + target + "/schedule", ASE_API_TOKEN)).json();
    assert.deepEqual([schedule.enabled, schedule.interval_seconds, schedule.scan_grype], [true, 1800, true]);
    await page.getByRole("button", { name: "Pause schedule", exact: true }).click();
    await page.getByRole("status").filter({ hasText: "Monitoring schedule paused." }).waitFor();
    const paused = await (await api(external, "targets/" + target + "/schedule", ASE_API_TOKEN)).json();
    assert.equal(paused.enabled, false);
    const pausedProjects = await api(external, "portfolio/projects?filter=paused", ASE_API_TOKEN);
    assert.equal(pausedProjects.status(), 200);
    assert((await pausedProjects.json()).rows.some(row => row.target_id === Number(target)));
    await page.getByText("Configure recurring schedule", { exact: true }).click();
    await scheduleForm.getByRole("button", { name: "Save and resume schedule" }).click();
    await page.getByRole("status").filter({ hasText: "Monitoring schedule resumed." }).waitFor();

    await portfolio(page, () => openPage(page, "remediation"));
    const remediation = await (await api(external, "portfolio/remediation", ASE_API_TOKEN)).json();
    const verification = remediation.rows.find(row => row.details.remediation);
    assert(verification, "fixture requires at least one verification record");
    const tab = verification.details.reopened_evaluation ? "Reopened Findings" : "Verified Resolutions";
    await portfolio(page, () => page.getByRole("link", { name: tab, exact: true }).click());
    await page.locator('#portfolioData a[href*="verification=' + verification.details.remediation + '"]').click();
    const remediationDetail = page.locator(".remediation-detail");
    await remediationDetail.getByRole("heading", { name: "Verification #" + verification.details.remediation, exact: true }).waitFor();
    await remediationDetail.getByText("Verification scan", { exact: true }).waitFor();
    assert.equal(await page.getByRole("region", { name: tab, exact: true }).count(), 0);

    for (const [index, section] of system.entries()) {
      await openPage(page, section);
      await page.getByRole("heading", { name: systemHeading[section], exact: true }).waitFor();
      await fitsViewport(page);
      await capture(page, String(index + 8).padStart(2, "0") + "-" + section);
    }
    await portfolio(page, () => openPage(page, "evidence"));
    await page.getByRole("link", { name: "Inventories", exact: true }).click();
    const evidenceResults = page.getByRole("region", { name: "Evidence results", exact: true });
    const archived = evidenceResults.getByRole("row").filter({ hasText: "Historical inventory" })
      .filter({ hasText: "Inventory observation" }).first();
    await archived.locator(".data-row-link").click();
    await page.getByRole("link", { name: "Back to Evidence", exact: true }).waitFor();
    assert.equal(await evidenceResults.count(), 0);
    await page.locator("summary").filter({ hasText: /^View saved components$/ }).click();
    await page.getByRole("heading", { name: "Saved inventory components" }).waitFor();
    await capture(page, "16-historical-evidence");
    assert.deepEqual(uncaught, []);

    const project = await browser.newPage({ viewport: { width: 1440, height: 990 } });
    const legacy = new URL(origin);
    legacy.search = new URLSearchParams({ target, evaluation, severity: "critical" });
    await connect(project, legacy, "fixture-project", ASE_FIXTURE_PROJECT_PASSWORD);
    await project.getByText("Critical matches", { exact: true }).waitFor();
    await capture(project, "13-legacy-grype-link");
    const visibleTargets = await external.get(new URL("/api/portfolio/projects", origin).href, {
      headers: { Authorization: "Bearer " + ASE_FIXTURE_PROJECT },
    });
    assert.equal(visibleTargets.status(), 200);
    const scoped = await visibleTargets.json();
    assert(scoped.rows.length && scoped.rows.every(row => String(row.target_id) === target));
    assert.equal((await external.get(new URL("/api/health", origin).href, {
      headers: { Authorization: "Bearer " + ASE_FIXTURE_PROJECT },
    })).status(), 403);

    const mobile = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    await connect(mobile, origin, "fixture-operator", ASE_FIXTURE_OPERATOR_PASSWORD);
    await mobile.locator('#overviewContent a[data-stat="projects"]').waitFor();
    await fitsViewport(mobile);
    await capture(mobile, "14-mobile-overview");
    await mobile.getByRole("button", { name: "Menu", exact: true }).click();
    await mobile.locator('#sidebar a[data-page="projects"]').waitFor();
    await capture(mobile, "15-mobile-navigation");
    for (const section of [...monitoring, ...system]) {
      if (!await mobile.locator("#sidebar").isVisible()) {
        await mobile.getByRole("button", { name: "Menu", exact: true }).click();
      }
      if (monitoring.includes(section)) {
        await portfolio(mobile, () => openPage(mobile, section));
      } else {
        await openPage(mobile, section);
        await mobile.getByRole("heading", { name: systemHeading[section], exact: true }).waitFor();
      }
      await fitsViewport(mobile);
      await capture(mobile, "mobile-" + section);
    }

    if (ASE_AUDITOR_TOKEN) {
      const auditor = await browser.newPage();
      await connect(auditor, origin, "fixture-auditor", ASE_FIXTURE_AUDITOR_PASSWORD);
      await openPage(auditor, "integrations");
      await auditor.getByRole("heading", { name: "Source control", exact: true }).waitFor();
      await auditor.locator('.integration-card[href="#integrations?provider=slack"]').click();
      await auditor.getByRole("heading", { name: "Slack", exact: true }).waitFor();
      assert.equal(await auditor.locator("#systemSlackForm, #systemProjectCredentialForm").count(), 0);
      assert.equal((await api(external, "profile", ASE_AUDITOR_TOKEN, { revision: "invalid", change: {
        action: "worker", trusted: true,
      } })).status(), 403);
      await auditor.close();
    }

    if (ASE_EMPTY_CONSOLE) {
      const unconfigured = await browser.newPage();
      const emptyOrigin = new URL(ASE_EMPTY_CONSOLE);
      assert.equal(emptyOrigin.hostname, origin.hostname);
      await connect(unconfigured, emptyOrigin, "fixture-operator", ASE_FIXTURE_OPERATOR_PASSWORD);
      assert.equal(await unconfigured.locator('[data-stat="projects"] .metric-value').innerText(), "0");
      await openPage(unconfigured, "integrations");
      await unconfigured.getByRole("heading", { name: "Source control", exact: true }).waitFor();
      await fitsViewport(unconfigured);
      await capture(unconfigured, "17-without-integrations");
      await unconfigured.close();
    }

    assert.equal((await api(external, "portfolio/overview")).status(), 401);
    assert.equal((await api(external, "system-integrations", ASE_FIXTURE_PROJECT)).status(), 403);
    assert.equal((await api(external, "portfolio/projects?target=" + (Number(target) + 1),
      ASE_FIXTURE_PROJECT)).status(), 403);

    await openPage(page, "integrations");
    await page.locator('.integration-card[href="#integrations?provider=slack"]').click();
    const slackForm = page.locator("#systemSlackForm");
    await slackForm.getByLabel("Destination name").fill("fixture-browser-form");
    await slackForm.getByLabel("Webhook environment variable").fill("ASE_SLACK_WEBHOOK_BROWSER_FORM");
    await slackForm.getByRole("button", { name: "Add Slack destination" }).click();
    await page.getByText("Slack destination added.", { exact: false }).waitFor();
    await verifyIntegrationControls(page, external);
    const revision = (await (await api(external, "profile", ASE_API_TOKEN)).json()).revision;
    assert(revision, "the fixture must have a writable profile");
    const change = {
      action: "slack", name: "fixture-browser-contract",
      endpoint_env: "ASE_SLACK_WEBHOOK_BROWSER_CONTRACT", government: false,
      include_findings: false, dashboard_base_url: null,
    };
    assert.equal((await api(external, "profile", ASE_API_TOKEN, {
      revision, change: { ...change, endpoint_env: "ASE_API_TOKEN" },
    })).status(), 422);
    assert.equal((await api(external, "profile", ASE_API_TOKEN, { revision, change })).status(), 200);
    assert.equal((await api(external, "profile", ASE_API_TOKEN, { revision, change })).status(), 409);
    const integrations = await api(external, "system-integrations", ASE_API_TOKEN);
    assert.equal(integrations.status(), 200);
    const returned = await integrations.text();
    assert.match(returned, /fixture-browser-contract/);
    assert(!returned.includes(change.endpoint_env));
    assert(!returned.includes(ASE_API_TOKEN));
    if (process.env.ASE_ACCEPTANCE_MANAGED === "1") await verifyManagedCredential(page, external);

    for (let index = 1; index <= 26; index++) {
      const registered = await api(external, "targets", ASE_API_TOKEN, {
        source: `github:ase-console-fixture/paged-repository-${index}`, name: `Paged repository ${index}`,
      });
      assert.equal(registered.status(), 200);
    }
    await portfolio(page, () => openPage(page, "projects"));
    await page.getByText("Page 1 of 2", { exact: true }).waitFor();
    const firstPageTitles = await page.locator("#portfolioData .data-row-link").allTextContents();
    await portfolio(page, () => page.getByRole("link", { name: "Next", exact: true }).click());
    await page.getByText("Page 2 of 2", { exact: true }).waitFor();
    const secondPageTitles = await page.locator("#portfolioData .data-row-link").allTextContents();
    assert(secondPageTitles.length > 0 && secondPageTitles.every(title => !firstPageTitles.includes(title)));
    await page.getByLabel("Sort by").selectOption("name");
    await portfolio(page, () => page.getByRole("button", { name: "Apply filters" }).click());
    await page.getByText("Page 1 of 2", { exact: true }).waitFor();
    const sortedFirst = await page.locator("#portfolioData .data-row-link").allTextContents();
    await portfolio(page, () => page.getByRole("link", { name: "Next", exact: true }).click());
    await page.getByText("Page 2 of 2", { exact: true }).waitFor();
    const sortedTitles = sortedFirst.concat(await page.locator("#portfolioData .data-row-link").allTextContents());
    const normalizedTitles = sortedTitles.map(title => title.toLowerCase());
    assert.deepEqual(normalizedTitles, normalizedTitles.slice().sort(), "Project names sort before pagination");

    const disposable = await api(external, "targets", ASE_API_TOKEN, {
      source: "github:ase-console-fixture/purge-project", name: "Disposable purge project",
    });
    assert.equal(disposable.status(), 200);
    const { id: purgeId } = await disposable.json();
    const purgeEndpoint = new URL("/api/targets/" + purgeId, origin).href;
    const operator = { Authorization: "Bearer " + ASE_API_TOKEN };
    assert.equal((await external.delete(new URL("/api/targets/" + target, origin).href, {
      headers: { Authorization: "Bearer " + ASE_FIXTURE_PROJECT }, data: { confirm: target },
    })).status(), 403);
    assert.equal((await external.delete(purgeEndpoint, {
      headers: operator, data: { confirm: String(purgeId + 1) },
    })).status(), 422);
    await portfolio(page, () => page.goto(new URL("#projects?q=Disposable+purge+project", origin).href));
    const managementRow = page.locator("#portfolioData tbody tr").filter({ hasText: "Disposable purge project" });
    await managementRow.getByRole("link", { name: /^Edit/ }).click();
    await page.getByRole("heading", { level: 1, name: "Disposable purge project", exact: true }).waitFor();
    const assignment = page.locator("#detail .assignment");
    await assignment.locator('[name="owner"]').fill("review-qa");
    await assignment.getByRole("button", { name: "Save owner", exact: true }).click();
    await page.getByRole("status").filter({ hasText: "Project owner saved." }).waitFor();
    const edited = await (await api(external, "portfolio/projects?target=" + purgeId, ASE_API_TOKEN)).json();
    assert.equal(edited.rows[0].details.owner, "review-qa");
    await portfolio(page, () => page.goto(new URL("#projects?q=Disposable+purge+project", origin).href));
    await managementRow.getByRole("link", { name: /^Delete/ }).click();
    await page.getByRole("heading", { level: 1, name: "Disposable purge project", exact: true }).waitFor();
    const confirmation = page.getByRole("dialog", { name: "Permanently delete project", exact: true });
    const form = confirmation.locator(".purge");
    await form.waitFor();
    assert.equal((await api(external, "portfolio/projects?target=" + purgeId, ASE_API_TOKEN)).status(), 200);
    await form.locator('[name="confirm"]').fill(String(purgeId + 1));
    await form.getByRole("button", { name: "Permanently delete project", exact: true }).click();
    await confirmation.getByRole("status").filter({ hasText: "Enter the exact project ID" }).waitFor();
    await form.locator('[name="confirm"]').fill(String(purgeId));
    const deletion = page.waitForResponse(response => response.url() === purgeEndpoint &&
      response.request().method() === "DELETE");
    await form.getByRole("button", { name: "Permanently delete project", exact: true }).click();
    assert.equal((await deletion).status(), 204);
    await page.getByRole("status").filter({ hasText: "Project permanently deleted." }).waitFor();
    assert.equal(new URL(page.url()).hash, "#projects");
    const purged = await api(external, "portfolio/projects?target=" + purgeId, ASE_API_TOKEN);
    assert.equal(purged.status(), 200);
    assert.equal((await purged.json()).total, 0);
    assert.equal((await external.delete(purgeEndpoint, {
      headers: operator, data: { confirm: String(purgeId) },
    })).status(), 404);
    console.log("Console browser qualification passed for the operator, scoped Grype link, mobile overview, and project purge.");
  } finally {
    await external.dispose();
    await browser.close();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
