// Native served-browser proof for directory sign-in. A real Chromium-family
// browser opens the embedded UI served by the real HTTPS API on real
// PostgreSQL, with stock OpenLDAP behind stock nginx (TLS 1.3) as the
// directory. The sign-in page offers the directory form and no provider
// buttons; a wrong password and a person in no delegated group are refused
// in words; the right password opens the workspace on the same cookie
// session a credential file gives, which survives a reload and ends on
// sign-out. No password ever appears in an address.
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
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
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, choices: false, refused: false, no_role: false, signed_in: false, restored: false, signed_out: false, password_in_url: false, accessibility: 0, external_requests: 0 };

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
    if (url.includes(ana) || url.includes(carl) || url.includes(encodeURIComponent(ana))) summary.password_in_url = true;
    if (new URL(url).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  const page = await context.newPage();

  summary.phase = "choices";
  await page.goto(origin.origin + "/");
  const choices = page.getByRole("region", { name: "Other ways to sign in" });
  const directory = choices.getByRole("form", { name: "Directory sign-in" });
  await directory.waitFor();
  assert.equal(await choices.getByRole("link").count(), 0, "a provider button shows for a provider this server does not have");
  const send = directory.getByRole("button", { name: "Sign in with the directory" });
  const username = directory.getByLabel("Directory username");
  const password = directory.getByLabel("Directory password");
  assert.ok(await send.isDisabled(), "an empty directory form can be sent");
  await username.fill("ana*)(");
  await password.fill("x");
  assert.ok(await send.isDisabled(), "a username with filter characters can be sent");
  summary.choices = true;
  await accessible(page, "sign-in page with the directory form");

  summary.phase = "refused";
  await username.fill("ana");
  await password.fill(ana + "x");
  await send.click();
  await page.getByText("That directory username and password were not accepted.", { exact: false }).waitFor();
  assert.equal(await password.inputValue(), "", "a refused password stays in the page");
  summary.refused = true;
  await accessible(page, "sign-in page after a refused password");

  summary.phase = "no-role";
  await username.fill("carl");
  await password.fill(carl);
  await send.click();
  await page.getByText("Your directory account is not in a group that may use this workspace.", { exact: false }).waitFor();
  summary.no_role = true;

  summary.phase = "signed-in";
  await username.fill("ana");
  await password.fill(ana);
  await send.click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  assert.ok(await page.locator(".alert.error").isHidden(), "an earlier refusal still shows in the workspace");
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

  assert.equal(summary.external_requests, 0);
  assert.equal(summary.password_in_url, false);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
