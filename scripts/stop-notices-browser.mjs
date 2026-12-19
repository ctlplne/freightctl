// Native served-browser proof for the stop-notice list. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS
// API on real PostgreSQL: an account manager reads what became of each
// stop notice (sent, refused, retrying, not needed, waiting), ten at a
// time, and pages to the older ones. The page only reads.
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
const info = await lstat(config.credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, first_page: 0, all: 0, outcomes_shown: false, accessibility: 0, external_requests: 0 };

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
  context.setDefaultTimeout(20000);
  await context.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  const page = await context.newPage();
  await page.goto(origin.origin + "/");
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(config.credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await page.getByRole("button", { name: "Accounts", exact: true }).click();
  const panel = page.getByRole("region", { name: "Mail stop notices" });
  const table = panel.getByRole("table").filter({ has: page.locator("caption", { hasText: "Recent stop notices" }) });
  const row = (label) => table.locator("tbody tr").filter({ has: page.getByRole("cell", { name: label, exact: true }) });

  summary.phase = "first-page";
  await table.waitFor();
  assert.equal(await table.locator("tbody tr").count(), 10);
  summary.first_page = 10;
  await page.evaluate(axe.source);
  const a = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(a, [], "stop notice list accessibility");
  summary.accessibility++;

  summary.phase = "older";
  await panel.getByRole("button", { name: "Show older notices" }).click();
  await table.locator("tbody tr").nth(11).waitFor();
  assert.equal(await table.locator("tbody tr").count(), 12);
  assert.equal(await panel.getByRole("button", { name: "Show older notices" }).count(), 0);
  summary.all = 12;
  // Newest first: the eight queued by the second pass, then the four
  // from the first.
  const order = (await table.locator("tbody tr td:first-child").allInnerTexts()).map((v) => v.trim());
  assert.ok(order.slice(0, 8).every((v) => /^Waiting [1-8]$/.test(v)), order.join(", "));
  assert.deepEqual(order.slice(8).sort(), ["Moved", "Refused", "Sent", "Unanswered"]);

  summary.phase = "outcomes";
  const words = async (label) => (await row(label).locator("td").nth(2).innerText()).trim();
  assert.match(await words("Sent"), /^Sent: the relay accepted it \(250\)\.$/);
  assert.match(await words("Refused"), /^Not delivered: the relay refused it \(550\)\. Check the account's notice address\.$/);
  assert.match(await words("Unanswered"), /^Trying again at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC: the relay did not answer \(attempt 1 of 8\)\.$/);
  assert.match(await words("Moved"), /^Not sent: the account was used since, its address changed, or it can no longer sign in\.$/);
  for (let i = 1; i <= 8; i++) assert.equal(await words(`Waiting ${i}`), "Waiting to be mailed.");
  assert.match((await row("Sent").locator("td").nth(1).innerText()).trim(), /^\d{4}-\d{2}-\d{2}$/);
  summary.outcomes_shown = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
