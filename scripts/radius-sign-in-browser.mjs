// Native served-browser proof for the password-and-code form. A real
// Chromium-family browser opens the embedded UI served by the real HTTPS API
// on real PostgreSQL, with stock FreeRADIUS over RadSec (TLS 1.3) as the
// sign-in server. The page shows the form and nothing else; a wrong password
// is refused in words; the right password earns the server's question; a
// wrong code is refused and starts again; the right code (computed here from
// the seed, as an authenticator app would) opens the workspace with no stale
// refusal, survives a reload and ends on sign-out; a person the server
// accepts without a delegated group is refused in words. No password or
// code appears in an address.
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
async function secret(path) {
  const info = await lstat(path);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size > 0 && info.size <= 512);
  return (await readFile(path, "utf8")).trim();
}
const ana = await secret(config.ana_password);
const carl = await secret(config.carl_password);
const anaSeed = await secret(config.ana_seed);
const carlSeed = await secret(config.carl_seed);
// RFC 6238 TOTP with the server's settings: HMAC-SHA1, 30-second steps,
// six digits.
function totp(seedHex) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const mac = createHmac("sha1", Buffer.from(seedHex, "hex")).update(counter).digest();
  const at = mac[mac.length - 1] & 0x0f;
  const value = ((mac[at] & 0x7f) << 24) | (mac[at + 1] << 16) | (mac[at + 2] << 8) | mac[at + 3];
  return String(value % 1000000).padStart(6, "0");
}
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, choices: false, refused: false, wrong_code: false, signed_in: false, restored: false, signed_out: false, no_role: false, password_in_url: false, accessibility: 0, external_requests: 0 };
const prompt = "Enter the 6-digit code from your authenticator app";
const rejected = "That username, password or code was not accepted.";

async function accessible(page, label) {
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
  const context = await browser.newContext({ serviceWorkers: "block" });
  context.setDefaultTimeout(15000);
  await context.route("**/*", (route) => {
    const url = route.request().url();
    if ([ana, carl].some((p) => url.includes(p))) summary.password_in_url = true;
    if (new URL(url).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  const page = await context.newPage();
  const alert = page.locator(".alert.error");

  summary.phase = "choices";
  await page.goto(origin.origin + "/");
  const choices = page.getByRole("region", { name: "Other ways to sign in" });
  const form = choices.getByRole("form", { name: "Password and code sign-in" });
  await form.waitFor();
  assert.equal(await choices.getByRole("link").count(), 0, "a provider button shows for a provider this server does not have");
  assert.equal(await choices.getByRole("form", { name: "Directory sign-in" }).count(), 0, "a directory form shows without a directory");
  const send = form.getByRole("button", { name: "Sign in with password and code" });
  assert.ok(await send.isDisabled(), "an empty form can be sent");
  summary.choices = true;
  await accessible(page, "sign-in page with the password and code form");
  async function password(user, value) {
    await form.getByLabel("Username").fill(user);
    await form.getByLabel("Password").fill(value);
    await send.click();
  }
  async function answer(code) {
    await form.getByLabel("Code").fill(code);
    await form.getByRole("button", { name: "Send the code" }).click();
  }

  summary.phase = "refused";
  await password("ana", ana + "x");
  await alert.getByText(rejected, { exact: false }).waitFor();
  assert.equal(await form.getByLabel("Password").inputValue(), "", "a refused password stays in the page");
  summary.refused = true;

  summary.phase = "wrong-code";
  await password("ana", ana);
  await form.getByText(prompt).waitFor();
  assert.ok(await alert.isHidden(), "the earlier refusal outlived the next attempt");
  await accessible(page, "the code step");
  const right = totp(anaSeed);
  await answer(String((Number(right[0]) + 5) % 10) + right.slice(1));
  await alert.getByText(rejected, { exact: false }).waitFor();
  await form.getByLabel("Username").waitFor();
  assert.equal(await form.getByLabel("Code").count(), 0, "a refused code leaves the question open");
  summary.wrong_code = true;

  summary.phase = "signed-in";
  await password("ana", ana);
  await form.getByText(prompt).waitFor();
  await answer(totp(anaSeed));
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  assert.ok(await alert.isHidden(), "an earlier refusal still shows in the workspace");
  summary.signed_in = true;

  // The session is the protected cookie, not page memory: a reload keeps it.
  summary.phase = "restored";
  await page.reload();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  summary.restored = true;

  summary.phase = "signed-out";
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await page.reload();
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  summary.signed_out = true;

  summary.phase = "no-role";
  await form.waitFor();
  await password("carl", carl);
  await form.getByText(prompt).waitFor();
  await answer(totp(carlSeed));
  await alert.getByText("Your organization's account is not in a group that may use this workspace.", { exact: false }).waitFor();
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  summary.no_role = true;

  assert.equal(summary.external_requests, 0);
  assert.equal(summary.password_in_url, false);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
