// Native served-browser proof for partner branding. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL: an account manager sees a pale colour refused in the page,
// sets the partner's name, accent, welcome line and PNG logo, and sees the
// workspace take the accent; a stranger opening one of the partner's link
// pages sees the sign and the accent with no session; removing the logo
// takes it off the page.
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
const info = await lstat(config.manager_credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
assert.ok(config.signup_link.startsWith(origin.origin + "/#register="));
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, pale_refused: false, workspace_accent: "", page_accent: "", signin_accent: "", signed_in: false, logo_width: 0, logo_removed: false, accessibility: 0, external_requests: 0 };
const accentRGB = "rgb(122, 31, 92)";

async function accessible(page, label) {
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}
async function isolated(browser) {
  const context = await browser.newContext({ serviceWorkers: "block" });
  context.setDefaultTimeout(15000);
  await context.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  return context;
}
const background = (locator) => locator.evaluate((el) => getComputedStyle(el).backgroundColor);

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

  summary.phase = "manager";
  const manager = await (await isolated(browser)).newPage();
  await manager.goto(origin.origin + "/");
  const form = manager.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(config.manager_credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await manager.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await manager.getByRole("button", { name: "Accounts", exact: true }).click();
  const settings = manager.getByRole("region", { name: "Partner branding" });
  const brand = settings.getByRole("form", { name: "Partner branding" });
  await brand.getByLabel("Display name").fill("Acme Logistics");
  await brand.getByLabel("Accent colour").fill("#9ec5ff");
  await settings.getByText("too light; needs 4.5 to 1", { exact: false }).waitFor();
  assert.ok(await brand.getByRole("button", { name: "Set branding" }).isDisabled(), "a pale colour can be saved");
  summary.pale_refused = true;
  await brand.getByLabel("Accent colour").fill("#7a1f5c");
  await settings.getByText("(readable)", { exact: false }).waitFor();
  await brand.getByLabel("Welcome message (optional)").fill("Welcome to Acme.\nUpload your manifests here.");
  await brand.getByLabel("Logo (PNG, optional)").setInputFiles(config.logo);
  await brand.getByRole("button", { name: "Set branding" }).click();
  await manager.getByText("Saved the branding as revision 1.", { exact: false }).waitFor();
  await manager.locator(".partner-label").getByText("Acme Logistics", { exact: true }).waitFor();
  await settings.getByRole("img", { name: "Current partner logo" }).waitFor();
  summary.workspace_accent = await background(brand.getByRole("button", { name: "Save branding" }));
  assert.equal(summary.workspace_accent, accentRGB);
  await accessible(manager, "manager after setting branding");

  summary.phase = "stranger";
  const stranger = await (await isolated(browser)).newPage();
  await stranger.goto(config.signup_link);
  await stranger.getByRole("heading", { name: "Ask for guest access" }).waitFor();
  const sign = stranger.getByRole("region", { name: "Who you are exchanging with" });
  await sign.getByText("Acme Logistics", { exact: true }).waitFor();
  await sign.getByText("Upload your manifests here.", { exact: false }).waitFor();
  const logo = sign.locator("img");
  await logo.waitFor();
  await stranger.waitForFunction(() => document.querySelector(".partner-brand img")?.complete === true);
  summary.logo_width = await logo.evaluate((img) => img.naturalWidth);
  assert.equal(summary.logo_width, 64);
  const type = await stranger.evaluate(async (src) => (await fetch(src)).headers.get("content-type"), await logo.getAttribute("src"));
  assert.equal(type, "image/png");
  summary.page_accent = await background(stranger.getByRole("button", { name: "Send request" }));
  assert.equal(summary.page_accent, accentRGB);
  await accessible(stranger, "branded sign-up page");

  summary.phase = "sign-in-page";
  // The partner's sign-in link opens the ordinary sign-in form with both
  // workspace IDs filled in and the partner's sign above it; the credential
  // file still signs in.
  const link = await settings.getByLabel("Sign-in link for this partner").inputValue();
  assert.equal(link, `${origin.origin}/#sign-in=${config.tenant}/${config.partner}`);
  const person = await (await isolated(browser)).newPage();
  await person.goto(link);
  const card = person.getByRole("region", { name: "Who you are exchanging with" });
  await card.getByText("Acme Logistics", { exact: true }).waitFor();
  await card.locator("img").waitFor();
  assert.equal(await person.getByLabel("Tenant ID").inputValue(), config.tenant);
  assert.equal(await person.getByLabel("Partner ID").inputValue(), config.partner);
  summary.signin_accent = await background(person.getByRole("button", { name: "Connect" }));
  assert.equal(summary.signin_accent, accentRGB);
  await accessible(person, "branded sign-in page");
  await person.getByLabel("Account credential file").setInputFiles(config.manager_credential);
  await person.getByRole("button", { name: "Connect" }).click();
  await person.getByRole("heading", { name: "Files", exact: true }).waitFor();
  summary.signed_in = true;

  summary.phase = "remove-logo";
  await brand.getByLabel("Remove the logo").check();
  await brand.getByRole("button", { name: "Save branding" }).click();
  await manager.getByText("Saved the branding as revision 2.", { exact: false }).waitFor();
  // The page took the secret link out of its address bar, so the stranger
  // opens the saved link again rather than reloading.
  await stranger.goto(config.signup_link);
  await stranger.getByRole("heading", { name: "Ask for guest access" }).waitFor();
  await sign.getByText("Acme Logistics", { exact: true }).waitFor();
  assert.equal(await sign.locator("img").count(), 0, "a removed logo still shows");
  summary.logo_removed = true;
  await accessible(stranger, "branded sign-up page without a logo");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
