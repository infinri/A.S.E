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
  configuration: "Runtime settings",
  integrations: "Repository monitoring",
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
  await page.locator("#portfolioSearch").waitFor();
}

async function fitsViewport(page) {
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    `Page overflows its viewport: ${page.url()}`);
}

async function verifyMetrics(page, request) {
  const overview = await api(request, "portfolio/overview", ASE_API_TOKEN);
  assert.equal(overview.status(), 200);
  const { counts } = await overview.json();
  const cards = await page.locator("#overviewContent [data-stat]").evaluateAll(items => items.map(item => ({
    key: item.dataset.stat,
    value: item.querySelector(".metric-value").textContent,
    href: item.getAttribute("href"),
  })));
  assert(cards.length >= 20);
  for (const period of ["current", "historical"]) {
    for (const severity of ["critical", "high", "medium", "low", "negligible", "unknown"]) {
      assert(cards.some(card => card.key === period + "_" + severity));
    }
  }
  for (const card of cards) {
    assert(Object.hasOwn(counts, card.key), card.key);
    assert.equal(Number(card.value.replace(/[^0-9]/g, "")), counts[card.key], card.key);
    const [view, search] = card.href.slice(1).split("?");
    assert(monitoring.includes(view), card.href);
    const result = await api(request, "portfolio/" + view + (search ? "?" + search : ""), ASE_API_TOKEN);
    assert.equal(result.status(), 200, card.href);
    const records = (await result.json()).total;
    assert.equal(records, counts[card.key], `${card.key} links to a different count`);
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
  const enroll = page.locator("#systemRepositoryForm");
  for (const [provider, repository] of [
    ["github", "ase-fixture/storefront"],
    ["gitlab", "ase-fixture/backend/storefront"],
    ["bitbucket", "ase-fixture/storefront"],
    ["azure", "ase-fixture/apps/storefront"],
  ]) {
    const name = "Acceptance " + provider;
    await enroll.locator('[name="provider"]').selectOption(provider);
    await enroll.locator('[name="repository"]').fill(repository);
    await enroll.locator('[name="name"]').fill(name);
    await enroll.getByRole("button", { name: "Register repository" }).click();
    // The linked project is rendered only after registration has been committed.
    const link = page.getByRole("link", { name: "Manage monitoring", exact: true });
    await link.waitFor();
    const response = await api(request, "targets", ASE_API_TOKEN);
    assert.equal(response.status(), 200);
    const registered = (await response.json()).find(row => row.name === name);
    assert(registered);
    assert.equal(new URL(await link.getAttribute("href"), origin).hash, "#projects?target=" + registered.id);
  }
  await openPage(page, "notifications");
  const routes = page.locator("#notificationRoutes");
  await routes.locator("summary").click();
  await routes.locator('[name="owner"]').fill("commerce");
  await routes.locator('[name="p1"]').selectOption("fixture-browser-form");
  await routes.getByRole("button", { name: "Save route", exact: true }).click();
  await page.getByText("Profile saved.", { exact: false }).waitFor();
  const profile = await (await api(request, "profile", ASE_API_TOKEN)).json();
  assert(profile.routes.commerce.p1.includes("fixture-browser-form"));
  await page.locator("#deliveryTarget").selectOption(target);
  const delivery = page.locator("#deliveryPanel");
  await delivery.getByLabel("Notification destination").selectOption("fixture-browser-form");
  await delivery.getByRole("button", { name: "Queue notification", exact: true }).click();
  await delivery.getByRole("cell", { name: "fixture-browser-form", exact: true }).waitFor();
  await page.getByText("Notification queued.", { exact: true }).waitFor();
  const scopedActivity = await api(request, "portfolio/activity?filter=notification&target=" + target, ASE_API_TOKEN);
  assert.equal(scopedActivity.status(), 200);
  const { rows } = await scopedActivity.json();
  assert(rows.some(row => row.title === "Notification to fixture-browser-form"));
  assert(rows.every(row => String(row.target_id) === target));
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
    assert.equal(await page.locator("#portfolioFilter").inputValue(), "current-critical");
    await page.goBack();
    await page.locator('#overviewContent a[data-stat="projects"]').waitFor();

    for (const [index, section] of monitoring.entries()) {
      await portfolio(page, () => openPage(page, section));
      await page.locator("#portfolioSearch").waitFor();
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
    await page.locator("#projectDetail #target").waitFor();
    await portfolio(page, () => page.getByRole("link", { name: "All projects", exact: true }).click());
    await page.locator(`#portfolioData .data-row-link[href="#projects?target=${target}"]`).click();
    await page.waitForFunction(target =>
      location.hash === "#projects?target=" + target
      && document.querySelector("#projectDetail:not([hidden]) #detail h2"), target);
    await page.locator("#projectDetail #target").waitFor();
    await capture(page, "12-project-detail");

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
    await page.getByText("Configure recurring schedule", { exact: true }).click();
    await scheduleForm.getByRole("button", { name: "Save and enable schedule" }).click();
    await page.getByRole("status").filter({ hasText: "Monitoring schedule saved." }).waitFor();

    await portfolio(page, () => openPage(page, "remediation"));
    await page.locator("#portfolioData .data-row-link").first().click();
    await page.getByRole("button", { name: "View verification history", exact: true }).click();
    await page.getByRole("heading", { name: "Verification history", exact: true }).waitFor();
    await page.getByRole("columnheader", { name: "Verification scan", exact: true }).waitFor();

    for (const [index, section] of system.entries()) {
      await openPage(page, section);
      await page.getByRole("heading", { name: systemHeading[section], exact: true }).waitFor();
      await fitsViewport(page);
      await capture(page, String(index + 8).padStart(2, "0") + "-" + section);
    }
    await portfolio(page, () => openPage(page, "evidence"));
    const archived = page.locator("#portfolioData tbody tr").filter({ hasText: "Historical" })
      .filter({ hasText: "Inventory observation" }).first();
    await archived.locator(".data-row-link").click();
    await page.getByRole("button", { name: "View recorded components" }).click();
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
    }

    if (ASE_AUDITOR_TOKEN) {
      const auditor = await browser.newPage();
      await connect(auditor, origin, "fixture-auditor", ASE_FIXTURE_AUDITOR_PASSWORD);
      await openPage(auditor, "integrations");
      await auditor.getByRole("heading", { name: "Repository monitoring", exact: true }).waitFor();
      assert.equal(await auditor.locator("#systemSlackForm, #systemRepositoryForm, #systemProjectCredentialForm").count(), 0);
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
      await unconfigured.getByRole("heading", { name: "Repository monitoring", exact: true }).waitFor();
      await fitsViewport(unconfigured);
      await capture(unconfigured, "17-without-integrations");
      await unconfigured.close();
    }

    assert.equal((await api(external, "portfolio/overview")).status(), 401);
    assert.equal((await api(external, "system-integrations", ASE_FIXTURE_PROJECT)).status(), 403);
    assert.equal((await api(external, "portfolio/projects?target=" + (Number(target) + 1),
      ASE_FIXTURE_PROJECT)).status(), 403);

    await openPage(page, "integrations");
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
    await page.goto(new URL("#projects?target=" + purgeId, origin).href);
    await page.getByRole("heading", { name: "Disposable purge project", exact: true }).waitFor();
    await page.locator("#detail summary").filter({ hasText: "Permanently delete project" }).click();
    const form = page.locator("#detail .purge");
    await form.locator('[name="confirm"]').fill(String(purgeId + 1));
    await form.getByRole("button", { name: "Permanently delete project", exact: true }).click();
    await page.getByRole("status").filter({ hasText: "Enter the exact project ID" }).waitFor();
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
