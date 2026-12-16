/* Qualify anonymous dashboard navigation and the authenticated reachability API. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

async function viewNavigation() {
  const script = fs.readFileSync(path.join(__dirname, "../dashboard/app.js"), "utf8");
  for (const [search, expected] of [
    ["", "/view-api/targets"],
    ["?target=7", "/view-api/targets"],
    ["?target=7&evaluation=12&finding=2", "/view-api/targets/7/evaluation-evidence?evaluation=12&finding=2&after=0"],
  ]) {
    const requests = [];
    const nodes = new Map();
    const document = {
      getElementById(id) {
        if (!nodes.has(id)) nodes.set(id, {replaceChildren() {}, addEventListener() {}});
        return nodes.get(id);
      },
    };
    vm.runInNewContext(script, {
      document, URLSearchParams, location: {search},
      fetch(url, options) {
        requests.push(url);
        assert.equal(options.credentials, "omit");
        assert.equal(options.headers, undefined);
        return new Promise(() => {});
      },
    });
    assert.deepEqual(requests, [expected]);
    assert.equal(nodes.has("login"), false);
    assert.equal(nodes.has("token"), false);
  }
  console.log("Dashboard and evidence views request only anonymous, credential-free endpoints.");
}

async function main() {
  const [address, target, advisory, purl, expected] = process.argv.slice(2);
  const token = process.env.ASE_FUNCTION_FIXTURE_TOKEN;
  const origin = new URL(address);
  assert.equal(origin.protocol, "http:");
  assert.equal(origin.hostname, "127.0.0.1");
  assert(token && target && advisory && purl && expected, "expected URL, target, advisory, purl, status and a fixture token");
  const { chromium } = require("playwright");
  const browser = await chromium.launch({
    ...(process.env.ASE_CHROMIUM ? { executablePath: process.env.ASE_CHROMIUM } : {}),
  });
  try {
    const context = await browser.newContext();
    const url = new URL('/api/targets/' + encodeURIComponent(target) + '/function-reachability', origin);
    url.search = new URLSearchParams({advisory, purl}).toString();
    const response = await context.request.get(url.href, {
      headers: { Authorization: "Bearer " + token }, maxRedirects: 0,
    });
    assert.equal(response.status(), 200);
    const receipt = await response.json();
    assert.equal(receipt.report.target, Number(target));
    assert.equal(receipt.report.advisory, advisory);
    assert.equal(receipt.report.purl, purl);
    assert.equal(receipt.report.function_reachability.status, expected);
    const page = await context.newPage();
    await page.goto(origin.origin);
    assert.equal(await page.getByLabel("API token").count(), 0);
    await page.getByText("Target loaded.", {exact: true}).waitFor();
    await page.locator("#target").selectOption(target);
    await page.getByText("Target loaded.", {exact: true}).waitFor();
    const panel = page.locator("summary").filter({hasText: /^Function reachability$/});
    const packages = page.getByLabel("Deployed package");
    assert.equal(await packages.locator("option").count(), 0);
    await panel.click();
    await packages.selectOption(purl);
    await panel.click();
    await panel.click();
    assert.equal(await packages.inputValue(), purl);
    await page.getByLabel("Mapped advisory").fill(advisory);
    await page.getByRole("button", {name: "Show reachability", exact: true}).click();
    const summary = page.getByText("Method reachability · " + expected, {exact: true});
    await summary.click();
    const displayed = await summary.locator("..").locator("pre").innerText();
    assert.deepEqual(JSON.parse(displayed), receipt);
    console.log(JSON.stringify({browser: browser.version(), target, advisory, purl, status: expected,
                                evidence_id: receipt.evidence_id}));
  } finally {
    await browser.close();
  }
}

const qualify = process.argv[2] === "--receipt-navigation" ? viewNavigation : main;
qualify().catch(error => { console.error(error); process.exitCode = 1; });
