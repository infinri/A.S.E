const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium, request } = require("playwright");

const [origin, fixtureJson] = process.argv.slice(2);
const fixture = JSON.parse(fixtureJson);
assert.equal(new URL(origin).hostname, "127.0.0.1");
const auditIds = fixture.audit.map(row => "audit-" + row.id);
const apiPath = "portfolio/activity";

async function checkApi() {
  const client = await request.newContext({ baseURL: origin });
  const get = async (endpoint, status = 200, token = process.env.ASE_API_TOKEN) => {
    const result = await client.get("/api/" + endpoint, { headers: token ? { Authorization: "Bearer " + token } : {} });
    assert.equal(result.status(), status, endpoint);
    return status === 200 ? result.json() : null;
  };
  try {
    const validation = await get(apiPath + "?outcome=rejected&actor=operator");
    assert.deepEqual(validation.rows.map(row => row.id), [auditIds[0]]);
    assert.match(validation.rows[0].title, /Package evidence import rejected/i);
    const denials = await get(apiPath + "?outcome=denied&actor=auditor&target=1");
    assert.deepEqual(denials.rows.map(row => row.id), [auditIds[1]]);
    const date = new Date().toISOString().slice(0, 10);
    const activity = await get(apiPath + "?from=" + date + "&to=" + date + "&filter=evaluation&target=1&outcome=success");
    assert(activity.rows.length >= 3 && activity.rows.every(row => row.target_id === 1));
    assert(activity.rows.every((row, index, rows) => index === 0 || row.date <= rows[index - 1].date));
    const ascending = await get(apiPath + "?filter=evaluation&target=1&outcome=success&sort=oldest");
    assert.deepEqual(ascending.rows.map(row => row.id), activity.rows.map(row => row.id).reverse());
    const failed = await get(apiPath + "?target=1&filter=evaluation&outcome=failed");
    assert.deepEqual(failed.rows.map(row => [row.title, row.status]), [["Scheduled assessment failed", "Execution failed"]]);
    assert.equal((await get(apiPath + "/detail/" + failed.rows[0].id)).target_id, 1);
    const notification = await get(apiPath + "/detail/delivery-" + fixture.delivery);
    assert.equal(notification.status, "Queued");
    assert.equal(notification.details.evidence, fixture.first.evaluation);
    assert.equal((await get(apiPath + "?from=2000-01-01&to=2000-01-01")).total, 0);
    const first = await get(apiPath + "?filter=audit&page=1&sort=oldest");
    const second = await get(apiPath + "?filter=audit&page=2&sort=oldest");
    assert.deepEqual([first.total, first.rows.length, second.page, second.rows.length], [29, 25, 2, 4]);
    const auditOrder = first.rows.concat(second.rows).map(row => Number(row.id.slice(6)));
    assert.deepEqual(auditOrder, Array.from({ length: 29 }, (_, index) => index + 1));
    const raw = await get(apiPath + "/detail/" + auditIds[0] + "?raw=true");
    assert.deepEqual(raw, fixture.audit[0]);
    for (const secret of [fixture.privateMarker, process.env.ASE_API_TOKEN, process.env.ASE_AUDITOR_TOKEN]) {
      assert(!JSON.stringify(raw).includes(secret));
    }
    await get(apiPath + "/detail/" + auditIds[0], 401, "");
    const scoped = process.env.ASE_FIXTURE_SCOPE;
    await get(apiPath + "?target=2", 403, scoped);
    await get(apiPath + "/detail/" + auditIds[0] + "?raw=true", 403, scoped);
    await get(apiPath + "/detail/evaluation-" + fixture.second.evaluation, 404, scoped);
    const visible = await get(apiPath, 200, scoped);
    assert(visible.rows.length && visible.rows.every(row => row.target_id === 1));
    const release = encodeURIComponent(fixture.purl);
    const review = await get("portfolio/remediation?grouped=true&filter=review&software=" + release);
    assert.equal(review.total, 4);
    assert.equal(new Set(review.rows.map(row => row.id)).size, 4);
    assert.deepEqual([...new Set(review.rows.map(row => row.target_id))].sort(), [1, 2]);
    const scopedReview = await get("portfolio/remediation?grouped=true&filter=review&software=" + release, 200, scoped);
    assert.equal(scopedReview.total, 2);
    assert(scopedReview.rows.every(row => row.target_id === 1));
    assert.equal((await get("portfolio/remediation?target=2&filter=verified")).total, 1);
    assert.equal((await get("portfolio/remediation?target=1&filter=reopened")).total, fixture.fixes.length);
    await get("portfolio/remediation?target=2&filter=verified", 403, scoped);
    await get("portfolio/remediation?item=remediation-" + fixture.resolved.id, 403, scoped);
  } finally {
    await client.dispose();
  }
}

async function screenshot(page, name) {
  if (!fixture.output) return;
  fs.mkdirSync(fixture.output, { recursive: true });
  await page.screenshot({ path: path.join(fixture.output, name + ".png"), fullPage: true });
}

async function authenticate(page, hash) {
  await page.goto(origin + "/" + hash);
  const signIn = page.locator("#login");
  await signIn.locator('[autocomplete="username"]').fill("fixture-operator");
  await signIn.locator('[autocomplete="current-password"]').fill(process.env.ASE_FIXTURE_PASSWORD);
  await signIn.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.locator("#workspace").waitFor();
}

async function navigate(page, hash) {
  await page.evaluate(hash => { location.hash = hash; }, hash);
  await page.waitForFunction(hash => location.hash === hash, hash);
}

async function fitsViewport(page) {
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), page.url());
}

async function checkActivity(page, device) {
  const activity = page.locator(".activity-feed");
  const detail = page.locator(".activity-detail");
  await navigate(page, "#activity?target=1&filter=evaluation&sort=oldest");
  await activity.waitFor();
  await fitsViewport(page);
  await screenshot(page, device + "-activity");
  const first = activity.getByRole("link").filter({ hasText: /Grype assessment/i }).first();
  const href = await first.getAttribute("href");
  await first.click();
  await detail.waitFor();
  assert.equal(await activity.count(), 0, "Activity detail must replace the feed");
  assert.equal(new URL(page.url()).hash, href);
  const evidence = await detail.locator('a[href^="#evidence?"]').first().getAttribute("href");
  const ids = new URLSearchParams(evidence.split("?")[1]);
  assert.deepEqual([ids.get("target"), ids.get("evaluation")], ["1", String(fixture.first.evaluation)]);
  await fitsViewport(page);
  await screenshot(page, device + "-activity-detail");
  await detail.getByRole("link", { name: "Open assessment evidence", exact: true }).click();
  await page.getByRole("heading", { name: "Grype assessment #" + fixture.first.evaluation, exact: true }).waitFor();
  await page.goBack();
  await detail.waitFor();
  await page.goBack();
  await activity.waitFor();
  const restored = new URLSearchParams(new URL(page.url()).hash.split("?")[1]);
  assert.deepEqual([restored.get("target"), restored.get("filter"), restored.get("sort")], ["1", "evaluation", "oldest"]);
  const filter = name => page.locator('#portfolioFilters [name="' + name + '"]');
  assert.deepEqual(await Promise.all(["target", "filter", "sort"].map(name => filter(name).inputValue())),
    ["1", "evaluation", "oldest"]);

  await filter("target").selectOption("");
  await filter("filter").selectOption("");
  await filter("actor").fill("operator");
  await filter("outcome").selectOption("rejected");
  await page.getByRole("button", { name: "Apply filters", exact: true }).click();
  const rejected = activity.getByRole("link").filter({ hasText: /Package evidence import rejected/i });
  await rejected.waitFor();
  assert.equal(await activity.getByText(/Failed or denied/i).count(), 0);
  await rejected.click();
  await detail.waitFor();
  assert.match(await detail.innerText(), /422/);
  assert(!(await detail.innerText()).includes(fixture.privateMarker));
  assert.equal(await detail.locator("pre").count(), 0);
  const technical = page.waitForResponse(result => result.url().includes("/detail/" + auditIds[0] + "?raw=true"));
  await detail.getByText(/Technical audit record/i).first().click();
  assert.equal((await technical).status(), 200);
  await detail.locator("pre").waitFor();
  assert.match(await detail.locator("pre").innerText(), /422/);

  await navigate(page, "#activity?section=audit&page=2&sort=oldest");
  await page.getByRole("table").waitFor();
  assert.equal(await activity.count(), 0, "Audit subview must replace the feed");
  const paged = page.locator("#portfolioData .data-row-link").last();
  const auditHref = await paged.getAttribute("href");
  await paged.scrollIntoViewIfNeeded();
  const scroll = await page.evaluate(() => window.scrollY);
  await paged.click();
  await detail.waitFor();
  assert.equal(new URL(page.url()).hash, auditHref);
  assert.equal(await page.getByRole("table").count(), 0);
  await page.getByRole("link", { name: "Back to audit log", exact: true }).click();
  await paged.waitFor();
  assert.equal(new URLSearchParams(new URL(page.url()).hash.split("?")[1]).get("page"), "2");
  await page.waitForFunction(scroll => Math.abs(window.scrollY - scroll) <= 2, scroll);
  await fitsViewport(page);
  await screenshot(page, device + "-activity-audit");
  await navigate(page, "#activity?item=evaluation-" + fixture.first.evaluation);
  await detail.getByRole("link", { name: "Open assessment evidence", exact: true }).waitFor();
  await navigate(page, "#activity?target=1&outcome=failed");
  await activity.getByRole("link", { name: "Scheduled assessment failed", exact: true }).click();
  await detail.getByText("Execution failed", { exact: true }).waitFor();
  assert.equal(await detail.getByRole("link", { name: "Open project", exact: true }).getAttribute("href"), "#projects?target=1");
  assert.equal(await detail.locator('a[href^="#evidence?"]').count(), 0);
  const reopened = fixture.verified[0];
  await navigate(page, "#activity?detail=reopened-" + reopened.id);
  const relationship = detail.getByRole("link", { name: "Open verification record", exact: true });
  const params = new URLSearchParams((await relationship.getAttribute("href")).split("?")[1]);
  assert.deepEqual([params.get("target"), params.get("occurrence"), params.get("verification")],
    ["1", String(reopened.occurrence_id), String(reopened.id)]);
  await navigate(page, "#activity?filter=evaluation&from=2000-01-01&to=2000-01-01");
  await page.getByText(/no .*activity|no .*events/i).first().waitFor();
}

async function checkRemediation(page, device) {
  const view = page.locator("#portfolioData");
  const article = view.locator(".remediation-detail");
  const menu = page.getByRole("button", { name: "Menu", exact: true });
  if (await menu.isVisible()) await menu.click();
  await page.locator('#sidebar a[data-page="remediation"]').click();
  await page.getByRole("link", { name: /Needs review/i }).waitFor();
  await fitsViewport(page);
  await screenshot(page, device + "-remediation");

  const candidates = view.locator('a[href*="package="]').filter({ hasText: /lifecycle-fixture-0/i });
  const candidate = candidates.first();
  const candidateUrl = await candidate.getAttribute("href");
  await candidate.click();
  await view.getByText(fixture.advisories[0], { exact: true }).first().waitFor();
  await view.getByText(fixture.advisories[1], { exact: true }).first().waitFor();
  assert.equal(await view.locator('a[href="' + candidateUrl + '"]').count(), 0, "Remediation detail must replace the list");
  assert.equal(await page.getByRole("region", { name: "Affected package releases", exact: true }).count(), 0);
  assert.equal(await article.locator('a[href^="#vulnerabilities?"]').count(), 4);
  assert.match(await view.innerText(), /2\.0\.0/);
  await fitsViewport(page);
  await screenshot(page, device + "-remediation-detail");
  await article.getByRole("link", { name: "Review update plan", exact: true }).first().click();
  await article.getByText("Recommended update, pending review", { exact: true }).waitFor();
  assert.equal(await page.getByRole("region", { name: "Affected findings", exact: true }).count(), 0);
  await page.goBack();
  await article.getByRole("link", { name: "Review update plan", exact: true }).first().waitFor();
  await page.goBack();
  await candidate.waitFor();
  await view.locator('a[href*="package="]').filter({ hasText: /lifecycle-fixture-1/i }).click();
  await article.getByText(fixture.advisories[2], { exact: true }).waitFor();
  assert.match(await article.innerText(), /2\.0\.0, 3\.0\.0/);
  await article.getByRole("link", { name: "Review update plan", exact: true }).click();
  await article.getByText("Plan unavailable", { exact: true }).waitFor();
  assert.match(await article.innerText(), /single supported repository update/);

  const verification = fixture.verified[0];
  const bookmark = new URLSearchParams({ target: 1, occurrence: verification.occurrence_id, verification: verification.id });
  await navigate(page, "#remediation?" + bookmark);
  const exact = view.locator(".project-records").filter({ hasText: "Verification scan" });
  await exact.waitFor();
  assert.match(await exact.innerText(), /Reopened after verification/i);
  assert((await exact.innerText()).includes("#" + fixture.clean.scan));
  assert.equal(await exact.getByRole("link", { name: "Reopening assessment", exact: true }).getAttribute("href"),
    "#evidence?target=1&evaluation=" + fixture.reopened.evaluation);
  assert.equal(await candidates.count(), 0);
  await fitsViewport(page);
  await screenshot(page, device + "-remediation-reopened");
  await page.evaluate(id => { location.hash = "#remediation?filter=verified&page=99&item=remediation-" + id; }, verification.id);
  await page.waitForFunction(id => new URLSearchParams(location.hash.split("?")[1]).get("verification") === String(id), verification.id);
  await article.getByRole("heading", { name: "Verification #" + verification.id, exact: true }).waitFor();
  await navigate(page, "#remediation?filter=verified&target=1");
  await view.getByText(/no verification records/i).first().waitFor();
}

async function checkCancellation(page, start, end, ready) {
  const pattern = url => url.pathname === "/api/portfolio/" + start && url.searchParams.get("q") === "fixture-delayed";
  const intercepted = Promise.withResolvers();
  const release = Promise.withResolvers();
  const handled = Promise.withResolvers();
  await page.route(pattern, async route => {
    intercepted.resolve();
    await release.promise;
    try { await route.continue(); }
    catch (error) { if (!/closed|aborted|interception/i.test(error.message)) handled.reject(error); }
    handled.resolve();
  }, { times: 1 });
  await navigate(page, "#" + start + "?q=fixture-delayed");
  await intercepted.promise;
  const cancelled = page.waitForEvent("requestfailed", request => pattern(new URL(request.url())));
  await navigate(page, "#" + end);
  await ready.waitFor();
  release.resolve();
  await handled.promise;
  assert.match((await cancelled).failure().errorText, /aborted/i);
  assert(await ready.isVisible());
}

async function main() {
  await checkApi();
  const browser = await chromium.launch({ executablePath: process.env.ASE_CHROMIUM });
  try {
    for (const [device, viewport] of Object.entries({
      desktop: { width: 1440, height: 990 }, mobile: { width: 390, height: 844 },
    })) {
      const page = await browser.newPage({ viewport, isMobile: device === "mobile", hasTouch: device === "mobile" });
      page.setDefaultTimeout(10_000);
      const errors = [];
      page.on("pageerror", error => errors.push(error.message));
      await authenticate(page, "#activity?outcome=rejected");
      await checkActivity(page, device);
      await checkRemediation(page, device);
      if (device === "desktop") {
        await checkCancellation(page, "activity", "remediation", page.getByRole("link", { name: "Needs Review", exact: true }));
        await checkCancellation(page, "remediation", "activity", page.locator(".activity-feed"));
      }
      assert.deepEqual(errors, []);
      await page.close();
    }
    console.log("Remediation and Activity passed disposable authenticated API, desktop and mobile fixtures.");
  } finally {
    await browser.close();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
