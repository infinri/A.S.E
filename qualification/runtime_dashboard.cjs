/* Qualify receipt navigation and the authenticated local deployment view. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

async function receiptNavigation() {
  const nodes = new Map(), pending = new Map();
  function element() {
    return {
      children: [],
      dataset: {},
      reset() {},
      handlers: {},
      addEventListener(type, handler) { this.handlers[type] = handler; },
      querySelector() { return this; },
      querySelectorAll() { return []; },
      append(value) { this.children.push(value); },
      replaceChildren() { this.children.length = 0; },
      elements: {owner: {addEventListener() {}}, remove: {addEventListener() {}}},
    };
  }
  function getElementById(id) {
    if (!nodes.has(id)) nodes.set(id, element());
    return nodes.get(id);
  }
  const document = {getElementById, createDocumentFragment: element};
  const context = vm.createContext({
    document, URLSearchParams, location: {search: "?sso=1"},
    fetch(url, options) {
      assert.equal(options.headers.Authorization, undefined);
      if (url === "/api/session") return Promise.resolve({status: 503, ok: false});
      return new Promise(resolve => pending.set(url, [...(pending.get(url) ?? []), resolve]));
    },
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, "../dashboard/app.js"), "utf8"), context);
  // Record the production request handlers' render calls without a browser.
  vm.runInContext(`
    table = (panel, heading) => panel.append(heading);
    evidence = () => {};
    button = () => {};
  `, context);
  const respond = (url, status, json, requestIndex = 0) => {
    assert(pending.get(url)?.length, "expected request " + url);
    const [resolve] = pending.get(url).splice(requestIndex, 1);
    resolve({status, ok: status < 400, json: async () => json});
  };

  const controls = getElementById("behaviorLoad"), status = getElementById("status");
  const listUrl = "/api/package-behavior?after=0";
  await new Promise(setImmediate); // Settle the automatic SSO session request first.
  status.textContent = "";
  controls.handlers.click();
  respond(listUrl, 502);
  await new Promise(setImmediate);
  assert.equal(status.textContent, "Request failed (HTTP 502).");

  const olderList = vm.runInContext("listBehavior()", context);
  const newerList = vm.runInContext("listBehavior()", context);
  respond(listUrl, 200, {evidence: [], next_after: null}, 1);
  assert.equal(await newerList, true);
  respond(listUrl, 200, {evidence: [], next_after: 5});
  assert.equal(await olderList, false);
  assert.deepEqual(getElementById("behaviorList").children, ["Saved receipts"]);

  const older = vm.runInContext("showBehavior(1)", context);
  const newer = vm.runInContext("showBehavior(2)", context);
  const report = purl => ({
    receipt: {purl}, policy: {}, correlation: {targets: [], next_after_target: null},
    events: [], next_after_event: null, related_receipts: [], deliveries: [],
  });
  const detailUrl = id => "/api/package-behavior/" + id + "?after_target=0&after_event=0";
  respond(detailUrl(2), 200, report("pkg:npm/newer@1.0.0"));
  await newer;
  respond(detailUrl(1), 200, report("pkg:npm/older@1.0.0"));
  await older;
  const headings = getElementById("behaviorDetail").children;
  assert.equal(headings[0], "pkg:npm/newer@1.0.0");
  assert(!headings.includes("pkg:npm/older@1.0.0"));
  await vm.runInContext("refresh()", context);
  assert.equal(getElementById("behaviorControls").hidden, true);
  assert.deepEqual(getElementById("behaviorDetail").children, []);
  assert.deepEqual(getElementById("behaviorList").children, []);
  const form = getElementById("inventoryPolicyForm");
  const submitButton = {};
  let fileRead;
  form.querySelector = () => submitButton;
  form.elements = {
    policy: {files: [{size: 2, text: () => new Promise(resolve => { fileRead = resolve; })}]},
    asOf: {value: "2026-01-01"}, scope: {value: "combined"},
  };
  getElementById("target").value = "7";
  const submitPolicy = () => form.handlers.submit({preventDefault() {}, currentTarget: form});
  const stale = submitPolicy();
  await vm.runInContext("refresh()", context);
  fileRead("{}");
  await new Promise(setImmediate);
  const policyUrl = "/api/targets/7/inventory-policy";
  assert(!pending.has(policyUrl), "stale policy file submitted after refresh");
  await stale;
  const active = submitPolicy();
  fileRead("{}");
  await new Promise(setImmediate);
  respond(policyUrl, 200, {passed: true});
  await active;
  assert.match(getElementById("inventoryPolicyResult").textContent, /"passed": true/);
  let redirect;
  context.location.assign = path => { redirect = path; };
  vm.runInContext('authMethod = "gateway"', context);
  const signedOut = submitPolicy();
  const disconnect = getElementById("disconnect");
  await disconnect.handlers.click({currentTarget: disconnect});
  assert.equal(redirect, "/oauth2/sign_out?rd=/oauth2/sign_in");
  fileRead("{}");
  await new Promise(setImmediate);
  assert.equal(pending.get(policyUrl).length, 0, "policy file submitted after sign-out");
  await signedOut;
  console.log("Dashboard receipt requests kept the newest results and reported SSO errors.");
}

async function main() {
  const [address, target, advisory, purl, expected] = process.argv.slice(2);
  const {ASE_FUNCTION_FIXTURE_TOKEN: token, ASE_FIXTURE_USERNAME: username, ASE_FIXTURE_PASSWORD: password} = process.env;
  const origin = new URL(address);
  assert.equal(origin.protocol, "http:");
  assert.equal(origin.hostname, "127.0.0.1");
  assert(token && target && advisory && purl && expected, "expected URL, target, advisory, purl, status and a fixture token");
  assert(username && password, "expected a native console fixture username and password");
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
    const login = page.locator("#login");
    await login.getByLabel("Username or email").fill(username);
    await login.getByLabel("Password", {exact: true}).fill(password);
    await login.getByRole("button", {name: "Sign in", exact: true}).click();
    await page.getByRole("link", {name:"Projects", exact:true}).click();
    await page.locator(`#portfolioData a[href="#projects?target=${target}"]`).click();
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
    const risk = page.getByRole("region", {name: "Evaluated risk"})
      .getByRole("row").filter({hasText: purl});
    const patched = receipt.report.release_role === "patched";
    const priority = !patched && expected === "reachable" ? "p0" : "undetermined";
    await risk.getByRole("cell", {name: priority, exact: true}).waitFor();
    const assessment = page.getByText("Latest evaluation and risk evidence", {exact: true});
    await assessment.click();
    const evaluation = JSON.parse(await assessment.locator("..").locator("pre").innerText());
    const packageDecision = evaluation.report.advisories.find(row => row.advisory.id === advisory)
      .package_policies[purl].business_policy.decision.function_reachability;
    assert.equal(packageDecision.evidence_id, receipt.evidence_id);
    assert.equal(packageDecision.release_role, receipt.report.release_role);
    assert.equal(packageDecision.function_reachability.status, expected);
    assert.equal(Boolean(packageDecision.applicability_conflict), patched);
    console.log(JSON.stringify({browser: browser.version(), target, advisory, purl, status: expected,
                                priority, applicability_conflict: patched, evidence_id: receipt.evidence_id}));
  } finally {
    await browser.close();
  }
}

const qualify = process.argv[2] === "--receipt-navigation" ? receiptNavigation : main;
qualify().catch(error => { console.error(error); process.exitCode = 1; });
