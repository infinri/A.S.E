const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const { readFile } = require("node:fs/promises");
const { setTimeout: delay } = require("node:timers/promises");
const { chromium } = require("playwright");

const origin = new URL(process.argv[2]);
const {
  ASE_AUTH_TEST_USERNAME, ASE_AUTH_TEST_PASSWORD, ASE_RECOVERY_CODE, ASE_CHROMIUM,
  ASE_RECOVERY_INBOX, ASE_RECOVERY_EMAIL,
} = process.env;
assert.equal(origin.protocol, "http:");
assert.equal(origin.hostname, "127.0.0.1");
assert(ASE_AUTH_TEST_USERNAME && ASE_AUTH_TEST_PASSWORD &&
  (ASE_RECOVERY_CODE || (ASE_RECOVERY_INBOX && ASE_RECOVERY_EMAIL)),
  "supply disposable credentials and a recovery code or a synthetic SMTP inbox");
const newPassword = randomBytes(24).toString("base64url");

async function login(page, password) {
  const form = page.locator("#login");
  await form.getByLabel("Username or email").fill(ASE_AUTH_TEST_USERNAME);
  await form.getByLabel("Password", { exact: true }).fill(password);
  const response = page.waitForResponse(result => result.url().endsWith("/api/auth/login"));
  await form.getByRole("button", { name: "Sign in", exact: true }).click();
  return response;
}

async function requestResetLink(page, dialog) {
  const request = dialog.locator("#requestRecovery");
  const feedback = dialog.getByRole("status");
  const feedbackText = "If the account has a registered email address, a reset link will be sent.";
  const requestUrl = new URL("/api/auth/request-password-recovery", origin).href;
  assert.equal((await page.request.post(requestUrl, {
    data: { login: ASE_AUTH_TEST_USERNAME }, headers: { Origin: "https://untrusted.example.invalid" },
  })).status(), 403);
  for (const login of ["unknown-recovery-account", ASE_AUTH_TEST_USERNAME, ASE_RECOVERY_EMAIL]) {
    await request.getByLabel("Username or email").fill(login);
    const response = page.waitForResponse(result => result.url() === requestUrl);
    await request.getByRole("button", { name: "Send reset link" }).click();
    assert.equal((await response).status(), 204);
    await feedback.getByText(feedbackText, { exact: true }).waitFor();
  }
  let messages = [];
  for (let attempt = 0; !messages.length && attempt < 80; attempt++) {
    const contents = await readFile(ASE_RECOVERY_INBOX, "utf8").catch(error => {
      if (error.code === "ENOENT") return "";
      throw error;
    });
    messages = contents.trim().split("\n").filter(Boolean).map(line => JSON.parse(line));
    if (!messages.length) await delay(100);
  }
  assert.equal(messages.length, 1);
  assert.equal(messages[0].recipient, ASE_RECOVERY_EMAIL);
  const link = new URL(messages[0].link);
  assert.equal(link.origin, origin.origin);
  assert.equal(link.pathname, "/");
  assert.equal(link.search, "");
  const code = link.hash.match(/^#reset=([a-f0-9]{64})$/)?.[1];
  assert(code, "mail must contain a fragment-only reset secret");
  await page.goto(link.href);
  await dialog.getByLabel("New password", { exact: true }).waitFor();
  assert.equal(new URL(page.url()).hash, "");
  assert.equal(await dialog.getByLabel("Recovery code").isVisible(), false);
  return code;
}

async function main() {
  const browser = await chromium.launch(ASE_CHROMIUM ? { executablePath: ASE_CHROMIUM } : {});
  try {
    const previous = await browser.newPage();
    await previous.goto(origin.href);
    assert((await login(previous, ASE_AUTH_TEST_PASSWORD)).ok());
    await previous.locator("#workspace").waitFor();

    const page = await browser.newPage({ viewport: { width: 360, height: 760 } });
    await page.goto(origin.href);
    const password = page.getByLabel("Password", { exact: true });
    const toggle = page.getByRole("button", { name: "Show password", exact: true });
    await password.fill("password visibility fixture");
    const fieldBounds = await password.boundingBox();
    const toggleBounds = await toggle.boundingBox();
    assert(toggleBounds.x > fieldBounds.x && toggleBounds.x + toggleBounds.width <= fieldBounds.x + fieldBounds.width);
    assert(toggleBounds.y >= fieldBounds.y && toggleBounds.y + toggleBounds.height <= fieldBounds.y + fieldBounds.height);
    assert.equal(await password.getAttribute("type"), "password");
    await toggle.click();
    assert.equal(await password.getAttribute("type"), "text");
    assert.equal(await password.inputValue(), "password visibility fixture");
    await page.getByRole("button", { name: "Hide password", exact: true }).press("Space");
    assert.equal(await password.getAttribute("type"), "password");

    await page.getByRole("button", { name: "Forgot your password?" }).click();
    const dialog = page.getByRole("dialog", { name: "Reset your password" });
    assert.equal(await password.inputValue(), "");
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const code = ASE_RECOVERY_INBOX ? await requestResetLink(page, dialog) : ASE_RECOVERY_CODE;
    const form = dialog.locator("#recoverPassword");
    const newField = form.getByLabel("New password", { exact: true });
    if (!ASE_RECOVERY_INBOX) {
      await newField.fill(newPassword);
      await form.getByRole("checkbox", { name: "Show passwords" }).check();
      assert.equal(await newField.getAttribute("type"), "text");
      await page.keyboard.press("Escape");
      await dialog.waitFor({ state: "hidden" });
      await page.getByRole("button", { name: "Forgot your password?" }).click();
      assert.equal(await newField.inputValue(), "");
      assert.equal(await newField.getAttribute("type"), "password");
      await form.getByLabel("Recovery code").fill(code);
    }

    const recoveryUrl = new URL("/api/auth/recover-password", origin).href;
    const payload = { code, new_password: newPassword };
    assert.equal((await page.request.post(recoveryUrl, {
      data: payload, headers: { Origin: "https://untrusted.example.invalid" },
    })).status(), 403);
    await newField.fill(newPassword);
    await form.getByLabel("Confirm new password").fill(newPassword);
    await form.getByRole("button", { name: "Reset password" }).click();
    await page.getByText("Password reset. Sign in with your new password.").waitFor();
    assert.equal((await previous.request.get(new URL("/api/session", origin).href)).status(), 401);
    assert.equal((await page.request.post(recoveryUrl, {
      data: payload, headers: { Origin: origin.origin },
    })).status(), 401);
    assert.equal((await login(page, ASE_AUTH_TEST_PASSWORD)).status(), 401);
    assert((await login(page, newPassword)).ok());
    await page.locator("#workspace").waitFor();
    console.log(`Password visibility, one-use ${ASE_RECOVERY_INBOX ? "SMTP link" : "CLI code"} recovery, origin enforcement, and session revocation passed.`);
  } finally {
    await browser.close();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
