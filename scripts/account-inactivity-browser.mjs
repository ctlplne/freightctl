// Native served-browser proof for the account inactivity rule. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS
// API on real PostgreSQL: a rule that stops two unused accounts is shown in
// words, one account is reactivated, a preview warns before a shorter rule
// is saved, a longer one is saved, and the rule is turned off.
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
const summary = { phase: "launch", browser: "", node: process.version, rule_shown: false, reactivated: false, previewed: false, saved: false, turned_off: false, accessibility: 0, external_requests: 0 };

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
  const row = (label) => table.locator("tr", { has: page.getByRole("button", { name: `Review ${label}`, exact: true }) });
  const panel = page.getByRole("region", { name: "Unused accounts" });
  const notice = (text) => page.getByRole("status").filter({ hasText: text });

  summary.phase = "rule";
  await panel.getByText("On since ", { exact: false }).waitFor();
  assert.match(await panel.getByRole("status").innerText(), /an account unused for 30 days stops working until a manager reactivates it\. Account managers are never stopped\. 2 accounts are stopped now\.$/);
  await row("Worker").getByText("Last used 40 days ago", { exact: false }).waitFor();
  assert.match(await row("Worker").locator("small").innerText(), /^Last used 40 days ago · Stopped on \d{4}-\d{2}-\d{2}$/);
  assert.equal(await row("Worker").locator("td").nth(2).innerText(), "inactive");
  assert.equal(await row("Dormant").locator("td").nth(2).innerText(), "inactive");
  await page.evaluate(axe.source);
  const a = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(a, [], "inactivity rule accessibility");
  summary.accessibility++;
  summary.rule_shown = true;

  summary.phase = "reactivate";
  await row("Worker").getByRole("button", { name: "Reactivate Worker" }).click();
  await notice("Worker can sign in again.").waitFor();
  await row("Worker").getByText("Last used today", { exact: false }).waitFor();
  assert.match(await row("Worker").locator("small").innerText(), /^Last used today · Stops on \d{4}-\d{2}-\d{2} unless used$/);
  assert.equal(await row("Worker").locator("td").nth(2).innerText(), "active");
  await panel.getByText("1 account is stopped now.", { exact: false }).waitFor();
  assert.equal(await row("Dormant").getByRole("button", { name: "Reactivate Dormant" }).count(), 1);
  summary.reactivated = true;

  summary.phase = "preview";
  const days = panel.getByLabel("Stop accounts unused for (days)");
  await days.fill("7");
  await panel.getByText("Saving 7 days stops 1 account at once.").waitFor();
  await days.fill("6");
  await panel.getByText("Enter a number of days from 7 to 3650.").waitFor();
  assert.equal(await panel.getByRole("button", { name: "Save days" }).isDisabled(), true);
  summary.previewed = true;

  summary.phase = "save";
  await days.fill("60");
  await panel.getByText("Saving 60 days stops no account at once.").waitFor();
  await panel.getByRole("button", { name: "Save days" }).click();
  await notice("Inactivity rule saved: 60 days.").waitFor();
  await panel.getByText("an account unused for 60 days", { exact: false }).waitFor();
  await panel.getByText("No account is stopped now.", { exact: false }).waitFor();
  await row("Dormant").locator("td").nth(2).filter({ hasText: /^active$/ }).waitFor();
  summary.saved = true;

  summary.phase = "off";
  await panel.getByRole("button", { name: "Turn off" }).click();
  await notice("Inactivity rule turned off.").waitFor();
  await panel.getByText("Off: accounts are never stopped for being unused.").waitFor();
  await panel.getByRole("button", { name: "Turn on" }).waitFor();
  summary.turned_off = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
