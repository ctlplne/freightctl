// Native served-browser proof for two-step sign-in. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL. The authenticator is this script: it reads the key the page
// shows, exactly as a person types it into a phone app, and computes RFC 6238
// codes with Node's own HMAC-SHA1, independent of freightctl's Go code.
import assert from "node:assert/strict";
import { createHash, createHmac, X509Certificate } from "node:crypto";
import { lstat, readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";

process.umask(0o077);
const require = createRequire(import.meta.url);
const { chromium } = require("../web/node_modules/playwright");
const axe = require("../web/node_modules/axe-core");
const config = JSON.parse(await readFile(process.argv[2], "utf8"));
const origin = new URL(config.origin);
assert.equal(origin.origin, config.origin);
assert.equal(origin.protocol, "https:");
assert.equal(origin.hostname, "127.0.0.1");
for (const v of [config.tenant, config.partner]) assert.match(v, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
const info = await lstat(config.credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, sign_ins: 0, refusals: [], revoked_by_enrollment: false, accessibility: 0, external_requests: 0 };

function base32(text) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0;
  const out = [];
  for (const c of text.replace(/\s+/g, "")) {
    const i = alphabet.indexOf(c);
    assert.ok(i >= 0, "authenticator key must be base32");
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function totp(key, offset) {
  const step = Math.floor(Date.now() / 1000 / 30) + offset;
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", key).update(counter).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, "0");
}
async function freshStep() {
  // Stay clear of a 30-second boundary so each offset names a fixed step.
  while (Math.floor(Date.now() / 1000) % 30 > 20) await new Promise((r) => setTimeout(r, 250));
}
async function accessible(page, label) {
  // Evaluated through the DevTools protocol, not an inline script, so the
  // page keeps its strict script-src 'self' policy.
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}

let browser;
try {
  const channel = process.env.FREIGHTCTL_BROWSER_CHANNEL;
  assert.ok(channel === undefined || channel === "chrome");
  browser = await chromium.launch({
    ...(channel ? { channel } : {}),
    ...(process.env.FREIGHTCTL_BROWSER_EXECUTABLE ? { executablePath: process.env.FREIGHTCTL_BROWSER_EXECUTABLE } : {}),
    headless: true,
    chromiumSandbox: true,
    timeout: 15000,
    args: ["--ignore-certificate-errors-spki-list=" + pin, "--disable-background-networking", "--disable-component-update", "--disable-sync", "--renderer-process-limit=1", "--js-flags=--max-old-space-size=128"],
  });
  summary.browser = browser.version();
  const context = await browser.newContext({ serviceWorkers: "block", acceptDownloads: true });
  context.setDefaultTimeout(15000);
  // Only the served origin; nothing leaves the machine.
  await context.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  const page = await context.newPage();
  const alert = page.getByRole("alert");
  async function signIn(code, expectedRefusal) {
    await page.goto(origin.origin + "/");
    const form = page.locator("form");
    await form.getByLabel("Tenant ID").fill(config.tenant);
    await form.getByLabel("Partner ID").fill(config.partner);
    await form.getByLabel("Account credential file").setInputFiles(config.credential);
    await form.getByRole("button", { name: "Connect" }).click();
    if (code === undefined) {
      await page.getByRole("button", { name: "Sign-in security" }).waitFor();
      summary.sign_ins++;
      return;
    }
    // The server asks for the second step; the chosen file is kept.
    await form.getByLabel("Authentication code").waitFor();
    await alert.getByText("This account uses two-step sign-in", { exact: false }).waitFor();
    summary.refusals.push("mfa_required");
    await accessible(page, "sign-in code prompt");
    await form.getByLabel("Authentication code").fill(code);
    await form.getByRole("button", { name: "Connect" }).click();
    if (expectedRefusal) {
      await alert.getByText(expectedRefusal, { exact: false }).waitFor();
      summary.refusals.push(expectedRefusal);
      return;
    }
    await page.getByRole("button", { name: "Sign-in security" }).waitFor();
    summary.sign_ins++;
  }

  summary.phase = "credential-only";
  await signIn();
  await page.getByRole("button", { name: "Sign-in security" }).click();
  const panel = page.getByRole("region", { name: "Two-step sign-in" });
  await panel.getByText("Off. Signing in needs only your credential file.").waitFor();

  summary.phase = "enroll";
  await panel.getByRole("button", { name: "Turn on two-step sign-in" }).click();
  const setup = panel.getByRole("region", { name: "Set up your authenticator app" });
  const key = base32((await setup.getByLabel("Authenticator key").textContent()) ?? "");
  assert.equal(key.length, 20);
  const href = await setup.getByRole("link", { name: "Open in authenticator app" }).getAttribute("href");
  assert.ok(href?.startsWith("otpauth://totp/freightctl:"));
  const recovery = await setup.getByRole("list", { name: "Recovery codes" }).locator("code").allTextContents();
  assert.equal(new Set(recovery).size, 10);
  // The page's policy forbids script fetches of blob: URLs; save it the way a
  // person does, as a native download.
  const [download] = await Promise.all([page.waitForEvent("download"), setup.getByRole("link", { name: "Save recovery codes" }).click()]);
  assert.equal(download.suggestedFilename(), "freightctl-recovery-codes.txt");
  const saved = await readFile(await download.path(), "utf8");
  assert.deepEqual(saved.trim().split("\n").slice(-10), recovery);
  await accessible(page, "enrollment");
  const confirm = setup.getByRole("button", { name: "Confirm and turn on" });
  await freshStep();
  await setup.getByLabel("Six-digit code from your app").fill(totp(key, -1));
  assert.equal(await confirm.isDisabled(), true, "confirmation needs the recovery codes saved");
  await setup.getByLabel("I saved my recovery codes", { exact: false }).check();
  await confirm.click();
  // Turning it on closed this very session; the page returns to sign-in.
  await page.getByText("Two-step sign-in is on.", { exact: false }).waitFor();
  await page.getByLabel("Tenant ID").waitFor();
  // The browser still holds the old cookie; the server now refuses it.
  assert.equal((await context.cookies(origin.origin)).length, 1);
  assert.equal(await page.evaluate(() => fetch("/v1/browser/session", { credentials: "same-origin" }).then((r) => r.status)), 401);
  summary.revoked_by_enrollment = true;

  summary.phase = "second-step";
  await signIn(totp(key, -1), "That code was not accepted");
  await signIn(totp(key, 0));
  await page.getByRole("button", { name: "Sign-in security" }).click();
  await panel.getByText("On. 10 recovery code(s) left.").waitFor();
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByLabel("Tenant ID").waitFor();

  summary.phase = "recovery";
  await signIn(recovery[2].toLowerCase());
  await page.getByRole("button", { name: "Sign-in security" }).click();
  await panel.getByText("On. 9 recovery code(s) left.").waitFor();
  await accessible(page, "active two-step panel");

  summary.phase = "turn-off";
  const off = panel.getByRole("region", { name: "Turn off two-step sign-in" });
  await off.getByLabel("Current code or a recovery code").fill(recovery[2]);
  await off.getByRole("button", { name: "Turn off two-step sign-in" }).click();
  await alert.getByText("That code was not accepted", { exact: false }).waitFor();
  summary.refusals.push("spent recovery code");
  await off.getByLabel("Current code or a recovery code").fill(recovery[5]);
  await off.getByRole("button", { name: "Turn off two-step sign-in" }).click();
  await page.getByText("Two-step sign-in is off.", { exact: false }).waitFor();
  await panel.getByText("Off. Signing in needs only your credential file.").waitFor();
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByLabel("Tenant ID").waitFor();
  await signIn();

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
