// Native served-browser proof for revoking several accounts at once. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS
// API on real PostgreSQL: the manager's own account cannot be selected, two
// leaving accounts are revoked in one confirmed action, and the third stays.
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
const summary = { phase: "launch", browser: "", node: process.version, own_unselectable: false, searched: false, expiry_set: false, permission_changed: false, revoked: 0, accessibility: 0, external_requests: 0 };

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
  const table = page.getByRole("table").filter({ has: page.locator("caption", { hasText: "Accounts in this partner" }) });
  await table.getByLabel("Select Leaving One", { exact: true }).waitFor();
  assert.equal(await table.getByLabel("Select Bulk manager", { exact: true }).count(), 0, "the signed-in account could be selected for revocation");
  summary.own_unselectable = true;

  summary.phase = "search";
  const finder = page.getByRole("search", { name: "Find accounts" });
  await finder.getByLabel("Name or account ID").fill("leaving");
  await finder.getByRole("button", { name: "Find" }).click();
  await page.getByText("Accounts matching “leaving”.").waitFor();
  await table.getByLabel("Select Staying", { exact: true }).waitFor({ state: "detached" });
  assert.equal(await table.getByLabel("Select Leaving One", { exact: true }).count(), 1);
  assert.equal(await table.getByLabel("Select Leaving Two", { exact: true }).count(), 1);
  summary.searched = true;
  await finder.getByRole("button", { name: "Show all accounts" }).click();
  await table.getByLabel("Select Staying", { exact: true }).waitFor();

  summary.phase = "expiry";
  await table.getByLabel("Select Staying", { exact: true }).check();
  const one = page.getByRole("region", { name: "Selected accounts" });
  await one.getByRole("button", { name: "Set expiry…" }).click();
  const expiry = one.getByRole("form", { name: "Set expiry for 1 account" });
  await expiry.getByLabel("Expires on").fill(config.expiry_date);
  await expiry.getByRole("button", { name: "Set expiry for 1 account" }).click();
  await page.getByText("Expiry: 1 of 1 done.").waitFor();
  summary.expiry_set = true;

  summary.phase = "permission";
  // The list shows each account's revision; wait for a change to show
  // before selecting that account again, so the command names it.
  const revisionOf = (label) => table.locator("tr", { has: page.getByLabel(`Select ${label}`, { exact: true }) }).locator("td").nth(3);
  await revisionOf("Staying").filter({ hasText: /^2$/ }).waitFor();
  await table.getByLabel("Select Staying", { exact: true }).check();
  await table.getByLabel("Select Leaving One", { exact: true }).check();
  const pair = page.getByRole("region", { name: "Selected accounts" });
  await pair.getByRole("button", { name: "Change a permission…" }).click();
  const grant = pair.getByRole("form", { name: "Change a permission for 2 accounts" });
  await grant.getByRole("combobox").selectOption("write");
  await page.evaluate(axe.source);
  const g = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(g, [], "bulk permission accessibility");
  summary.accessibility++;
  await grant.getByRole("button", { name: "Add for 2 accounts" }).click();
  await page.getByText("Permission: 2 of 2 done.").waitFor();
  await revisionOf("Staying").filter({ hasText: /^3$/ }).waitFor();
  // Removing write from Staying and Leaving Two: Leaving Two never had it,
  // so it is counted as already so and gets no new revision.
  await table.getByLabel("Select Staying", { exact: true }).check();
  await table.getByLabel("Select Leaving Two", { exact: true }).check();
  await pair.getByRole("button", { name: "Change a permission…" }).click();
  await grant.getByRole("radio", { name: "Remove the permission" }).check();
  await grant.getByRole("combobox").selectOption("write");
  await grant.getByRole("button", { name: "Remove for 2 accounts" }).click();
  await page.getByText("Permission: 2 of 2 done (1 already so).").waitFor();
  await revisionOf("Staying").filter({ hasText: /^4$/ }).waitFor();
  assert.equal(await revisionOf("Leaving Two").innerText(), "1");
  summary.permission_changed = true;

  summary.phase = "revoke";
  await table.getByLabel("Select Leaving One", { exact: true }).check();
  await table.getByLabel("Select Leaving Two", { exact: true }).check();
  const bulk = page.getByRole("region", { name: "Selected accounts" });
  await bulk.getByText("2 accounts selected.").waitFor();
  await bulk.getByRole("button", { name: "Revoke…" }).click();
  const confirm = bulk.getByRole("group", { name: "Revoke 2 accounts" });
  await confirm.getByText("A revoked account cannot be restored", { exact: false }).waitFor();
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], "bulk revoke accessibility");
  summary.accessibility++;
  await confirm.getByRole("button", { name: "Revoke 2 accounts" }).click();
  await page.getByText("Revoke: 2 of 2 done.").waitFor();
  // Revoked accounts can no longer be selected; the staying one still can.
  await table.getByLabel("Select Leaving One", { exact: true }).waitFor({ state: "detached" });
  assert.equal(await table.getByLabel("Select Leaving Two", { exact: true }).count(), 0);
  await table.getByLabel("Select Staying", { exact: true }).waitFor();
  summary.revoked = 2;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
