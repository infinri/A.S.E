const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { randomBytes } = require("node:crypto");
const { chromium } = require("playwright");

const origin = new URL(process.argv[2]);
const { ASE_AUTH_TEST_USERNAME, ASE_AUTH_TEST_PASSWORD, ASE_CHROMIUM, ASE_FIXTURE_LOCAL_URL } = process.env;
assert.equal(origin.protocol, "http:");
assert.equal(origin.hostname, "127.0.0.1");
assert(ASE_AUTH_TEST_USERNAME && ASE_AUTH_TEST_PASSWORD, "provide disposable native credentials");

const options = ASE_CHROMIUM ? { executablePath: ASE_CHROMIUM } : {};
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "ase-browser-auth-"));

async function login(page, password, remember = false) {
  const form = page.locator("#login");
  await form.getByLabel("Username or email").fill(ASE_AUTH_TEST_USERNAME);
  await form.getByLabel("Password", { exact: true }).fill(password);
  if (remember) await form.getByLabel("Remember me on this device").check();
  const login = page.waitForResponse(response =>
    new URL(response.url()).pathname === "/api/auth/login" && response.request().method() === "POST");
  await form.getByRole("button", { name: "Sign in", exact: true }).click();
  return login;
}

function sessionStatus(page) {
  return page.evaluate(async () => (await fetch("/api/session")).status);
}

async function checkCookie(context, persistent) {
  const cookies = (await context.cookies()).filter(cookie =>
    cookie.name === "__Host-ase-session" && cookie.domain === origin.hostname);
  assert.equal(cookies.length, 1);
  const [cookie] = cookies;
  assert(cookie.httpOnly && cookie.secure && cookie.sameSite === "Strict" && cookie.path === "/");
  assert.equal(cookie.expires > Date.now() / 1000, persistent);
  return cookie;
}

async function main() {
  const browser = await chromium.launch(options);
  let remembered;
  try {
    const other = await browser.newContext();
    const otherPage = await other.newPage();
    await otherPage.goto(origin.href);
    assert((await login(otherPage, ASE_AUTH_TEST_PASSWORD)).ok());
    await otherPage.locator("#workspace").waitFor();
    await checkCookie(other, false);

    remembered = await chromium.launchPersistentContext(profile, options);
    let page = remembered.pages()[0] || await remembered.newPage();
    await page.goto(origin.href);
    assert.equal(await page.locator('#login input[name="token"]').count(), 0);
    assert((await login(page, ASE_AUTH_TEST_PASSWORD, true)).ok());
    await page.locator("#workspace").waitFor();
    const cookie = await checkCookie(remembered, true);
    assert(await page.evaluate(({ name, value }) => !document.cookie.includes(name)
      && ![localStorage, sessionStorage].some(storage => Object.values(storage).some(entry => entry.includes(value))),
    { name: cookie.name, value: cookie.value }), "session credential became readable by browser scripts");

    await page.reload();
    await page.locator("#workspace").waitFor();
    assert.equal(await sessionStatus(page), 200);
    await remembered.close();

    remembered = await chromium.launchPersistentContext(profile, options);
    page = remembered.pages()[0] || await remembered.newPage();
    await page.goto(origin.href);
    await page.locator("#workspace").waitFor();
    assert.equal(await sessionStatus(page), 200);
    await checkCookie(remembered, true);

    const newPassword = randomBytes(24).toString("base64url") + "-changed";
    await page.getByRole("button", { name: "Account security", exact: true }).click();
    const change = page.locator("#changePassword");
    await change.getByLabel("Current password", { exact: true }).fill(ASE_AUTH_TEST_PASSWORD);
    await change.getByLabel("New password", { exact: true }).fill(newPassword);
    await change.getByLabel("Confirm new password", { exact: true }).fill(newPassword);
    const changed = page.waitForResponse(response =>
      new URL(response.url()).pathname === "/api/auth/password" && response.request().method() === "POST");
    await change.getByRole("button", { name: "Change password", exact: true }).click();
    assert((await changed).ok());
    assert.equal(await sessionStatus(otherPage), 401, "password change did not revoke a second session");

    await page.reload();
    if (await sessionStatus(page) === 200) {
      await page.getByRole("button", { name: "Sign out", exact: true }).click();
    }
    await page.locator("#login").waitFor();
    assert.equal((await login(page, ASE_AUTH_TEST_PASSWORD)).status(), 401);
    assert((await login(page, newPassword)).ok());
    await page.locator("#workspace").waitFor();
    const replay = await browser.newContext({ storageState: await remembered.storageState() });
    const replayPage = await replay.newPage();
    await replayPage.goto(origin.href);
    assert.equal(await sessionStatus(replayPage), 200);
    const logout = page.waitForResponse(response =>
      new URL(response.url()).pathname === "/api/auth/logout" && response.request().method() === "POST");
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    assert((await logout).ok());
    await page.locator("#login").waitFor();
    assert.equal(await sessionStatus(replayPage), 401, "logout did not revoke the server session");

    if (ASE_FIXTURE_LOCAL_URL) {
      const activation = new URL(ASE_FIXTURE_LOCAL_URL);
      assert.equal(activation.protocol, origin.protocol);
      assert.equal(activation.hostname, origin.hostname);
      const localSession = new URL("/api/session", activation).href;
      const local = await browser.newContext();
      const localPage = await local.newPage();
      await localPage.goto(activation.href);
      await localPage.locator("#workspace").waitFor();
      assert(!(new URL(localPage.url())).hash.includes("local="), "activation proof remained in the URL");
      const exhausted = await browser.newContext();
      const exhaustedPage = await exhausted.newPage();
      await exhaustedPage.goto(activation.href);
      await exhaustedPage.locator("#login").waitFor();
      assert.equal((await exhausted.request.get(localSession)).status(), 401, "local activation proof was accepted twice");

      await localPage.route("**/api/session", async route => {
        const response = await route.fetch({
          headers: { ...await route.request().allHeaders(), via: "1.1 fixture-proxy" },
        });
        await route.fulfill({ response });
      });
      const blocked = localPage.waitForResponse(response => new URL(response.url()).pathname === "/api/session");
      await localPage.reload();
      assert.equal((await blocked).status(), 403);
      await localPage.locator("#login").waitFor();
      await localPage.getByText("This session cannot be used here. Sign in again.", { exact: true }).waitFor();
    }
    console.log("Native sign-in, browser restart, password change, session revocation, and logout passed.");
  } finally {
    await remembered?.close();
    await browser.close();
    fs.rmSync(profile, { recursive: true, force: true });
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
