// Native served-browser proof for attention digests on the Attention tab. A
// real Chromium-family browser drives the embedded UI served by the real
// HTTPS API on real PostgreSQL: the signed-in manager sees the digest that
// mails its list, then stops it after confirming.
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
const summary = { phase: "launch", browser: "", node: process.version, listed: false, sections: false, stopped: false, made: false, accessibility: 0, external_requests: 0 };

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
  await page.getByRole("button", { name: "Attention", exact: true }).click();
  const mailed = page.getByRole("region", { name: "Mailed to you" });
  const table = mailed.getByRole("table", { name: "Attention digests" });

  summary.phase = "listed";
  const row = table.locator("tr", { hasText: "ops@partner.example" });
  await row.waitFor();
  await row.getByText("every 4 hours, looking 1 day ahead", { exact: false }).waitFor();
  await row.getByText("Every section you can read", { exact: false }).waitFor();
  await row.getByText("not run yet").waitFor();
  // A digest that names its sections lists them by their Attention titles,
  // in the list's order.
  const chosen = table.locator("tr", { hasText: "certs@partner.example" });
  await chosen.getByText("Only: Files held by intake checks; Partner certificates expiring", { exact: false }).waitFor();
  summary.sections = true;
  await page.evaluate(axe.source);
  const a = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(a, [], "attention digests accessibility");
  summary.accessibility++;
  summary.listed = true;

  summary.phase = "stopped";
  await row.getByRole("button", { name: "Stop mailing to ops@partner.example" }).click();
  const confirm = row.getByRole("group", { name: "Confirm stopping the digest to ops@partner.example" });
  await confirm.getByRole("button", { name: "Keep" }).click();
  await row.getByRole("button", { name: "Stop mailing to ops@partner.example" }).click();
  await confirm.getByRole("button", { name: "Stop mailing" }).click();
  await mailed.getByRole("status").getByText("Stopped mailing your list to ops@partner.example.").waitFor();
  await row.getByText("stopped", { exact: true }).waitFor();
  assert.equal(await row.getByRole("button", { name: "Stop mailing to ops@partner.example" }).count(), 0);
  summary.stopped = true;

  // An administrator makes a digest with the operator's relay values.
  summary.phase = "made";
  await mailed.getByRole("button", { name: "Mail this list" }).click();
  const make = mailed.getByRole("form", { name: "Mail this list" });
  await make.getByLabel("Mail to").fill("relay-ops@partner.example");
  await make.getByLabel("How often").selectOption({ label: "every 12 hours" });
  await make.getByLabel("Looking ahead").selectOption({ label: "3 days" });
  await make.getByLabel("Files held by intake checks").check();
  await make.getByLabel("Deliveries needing a decision").check();
  await make.getByLabel("Relay address and port").fill(config.relay.address);
  await make.getByLabel("Name on the relay's certificate").fill(config.relay.server_name);
  await make.getByLabel("CA file on the freightctl server").fill(config.relay.ca_reference);
  await make.getByLabel("SHA-256 of the CA file").fill(config.relay.ca_sha256);
  await make.getByLabel("From address").fill("freightctl@corp.example");
  assert.equal(await make.getByLabel("Password file on the freightctl server").count(), 0);
  const formAxe = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(formAxe, []);
  summary.accessibility++;
  await make.getByRole("button", { name: "Start mailing" }).click();
  await mailed.getByRole("status").getByText("Your list will be mailed to relay-ops@partner.example every 12 hours, looking 3 days ahead.").waitFor();
  const third = table.getByRole("row").filter({ hasText: "relay-ops@partner.example" });
  await third.getByText("every 12 hours, looking 3 days ahead", { exact: false }).waitFor();
  await third.getByText("Only: Deliveries needing a decision; Files held by intake checks", { exact: false }).waitFor();
  assert.equal(await mailed.getByRole("form", { name: "Mail this list" }).count(), 0);
  summary.made = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
