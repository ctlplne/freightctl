// Native served-browser proof for migration waves on the Migration tab. A
// real Chromium-family browser drives the embedded UI served by the real
// HTTPS API on real PostgreSQL: the signed-in account sees its newest waves
// with where each stands, then the older ones on request, then one wave's
// recorded comparisons and the files a check found different, with what
// each means and the usual next step.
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
const summary = { phase: "launch", browser: "", node: process.version, listed: false, older: false, compared: false, differences: false, frozen: false, declared: false, pause_and_drain: false, accessibility: 0, external_requests: 0 };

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
  const signIn = async (page, credential) => {
    await page.goto(origin.origin + "/");
    const form = page.locator("form");
    await form.getByLabel("Tenant ID").fill(config.tenant);
    await form.getByLabel("Partner ID").fill(config.partner);
    await form.getByLabel("Account credential file").setInputFiles(credential);
    await form.getByRole("button", { name: "Connect" }).click();
    await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
    await page.getByRole("button", { name: "Migration", exact: true }).click();
  };
  const page = await context.newPage();
  await signIn(page, config.credential);
  const region = page.getByRole("region", { name: "Migration waves" });
  const table = region.getByRole("table", { name: "Migration waves" });

  // The page shows the newest waves first, each with where it stands.
  summary.phase = "listed";
  const rolled = table.locator("tr", { hasText: "/migrated/initech" });
  await rolled.getByText("rolled back on", { exact: false }).waitFor();
  await rolled.getByText("1 file carried back to the old server", { exact: false }).waitFor();
  await rolled.getByText("initech at 127.0.0.1:2022").waitFor();
  const cut = table.locator("tr", { hasText: "/migrated/globex" });
  await cut.getByText("in effect since", { exact: false }).waitFor();
  await cut.getByText("3 files, 200 bytes; 1 refused").waitFor();
  assert.equal(await table.locator("tbody tr").count(), config.first_page);
  assert.deepEqual(
    await table.locator("tbody tr td:first-child").allTextContents(),
    config.newest_first.slice(0, config.first_page),
  );
  await page.evaluate(axe.source);
  const audit = async (what) => {
    const found = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
    assert.deepEqual(found, [], what);
    summary.accessibility++;
  };
  await audit("migration waves accessibility");
  summary.listed = true;

  // Older waves come on request, after the ones already shown.
  summary.phase = "older";
  await region.getByRole("button", { name: "Show older waves" }).click();
  await table.locator("tr", { hasText: config.newest_first.at(-1) }).getByText("copied on", { exact: false }).waitFor();
  assert.deepEqual(await table.locator("tbody tr td:first-child").allTextContents(), config.newest_first);
  assert.equal(await region.getByRole("button", { name: "Show older waves" }).count(), 0);
  summary.older = true;

  // One wave's recorded comparisons, newest first: the identical one its
  // cut-over took, then the earlier check that found differences.
  summary.phase = "compared";
  const globex = table.locator("tr", { hasText: "/migrated/globex" });
  await globex.getByRole("button", { name: "Show comparisons" }).click();
  const compared = region.getByRole("region", { name: "Comparisons of /migrated/globex" });
  const rows = compared.getByRole("table", { name: "Comparisons of /migrated/globex" }).locator("tbody tr");
  await rows.first().waitFor();
  assert.equal(await rows.count(), 2);
  assert.equal(await rows.nth(0).locator("td").nth(0).textContent(), "Compared to cut over on 2026-12-19 21:04 UTC: all 3 files identical");
  assert.equal(await rows.nth(0).locator("td").nth(2).textContent(), "None");
  assert.equal(
    await rows.nth(1).locator("td").nth(0).textContent(),
    "Checked on 2026-12-19 21:02 UTC: 2 identical, 101 different (1 changed at the old server, 100 new at the old server)",
  );
  assert.equal(await globex.getByRole("button", { name: "Hide comparisons" }).getAttribute("aria-expanded"), "true");
  summary.compared = true;

  // The check's differences in report order, 100 at a time, each with what
  // it means and the usual next step; a name holding a line break is shown
  // with the break written out.
  summary.phase = "differences";
  await rows.nth(1).getByRole("button", { name: "Show differences" }).click();
  const differences = compared.getByRole("table", { name: "Differences found (Checked on 2026-12-19 21:02 UTC)" }).locator("tbody tr");
  await differences.first().waitFor();
  assert.equal(await differences.count(), 100);
  assert.deepEqual(await differences.nth(0).locator("td").allTextContents(), ["new\\u000aline.csv", "new at the old server", "copy it in a new wave"]);
  assert.equal(await differences.nth(99).locator("td").nth(0).textContent(), "new/file-099.csv");
  await audit("migration comparison accessibility");
  await compared.getByRole("button", { name: "Show more differences" }).click();
  const changed = differences.filter({ hasText: "reports/a.csv" });
  await changed.waitFor();
  assert.equal(await differences.count(), 101);
  await changed.getByText("changed at the old server", { exact: true }).waitFor();
  await changed.getByText(`now ${"b".repeat(12)}…, copied ${"a".repeat(12)}…`, { exact: true }).waitFor();
  assert.equal(await changed.locator("td").nth(2).textContent(), "decide which copy is right before cutting over");
  assert.equal(await compared.getByRole("button", { name: "Show more differences" }).count(), 0);
  summary.differences = true;

  // The operator sees the freeze in force, and no way to change it.
  summary.phase = "frozen";
  const freezes = page.getByRole("region", { name: "Freeze windows" });
  await freezes.getByText(`Cut-overs are frozen until ${config.frozen_until}: month-end close.`, { exact: true }).waitFor();
  const frozenRow = freezes.getByRole("table", { name: "Freeze windows" }).locator("tr", { hasText: "month-end close" });
  await frozenRow.getByText(`In force until ${config.frozen_until}: no wave is cut over until then`, { exact: true }).waitFor();
  assert.equal(await freezes.getByRole("button").count(), 0);
  assert.equal(await freezes.getByRole("form").count(), 0);
  // The operator also sees that automation is paused, with no count and
  // no way to resume.
  const automation = page.getByRole("region", { name: "Pause and drain" });
  await automation.getByText(`Automation is paused since ${config.paused_since}: acme cut-over.`, { exact: true }).waitFor();
  assert.equal(await automation.getByRole("button").count(), 0);
  assert.equal(await automation.getByText("Drained", { exact: false }).count(), 0);
  summary.frozen = true;

  // The account manager declares another window and ends the one in force.
  summary.phase = "declared";
  const managerContext = await browser.newContext({ serviceWorkers: "block" });
  managerContext.setDefaultTimeout(20000);
  await managerContext.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  const managerPage = await managerContext.newPage();
  await signIn(managerPage, config.manager_credential);
  const managed = managerPage.getByRole("region", { name: "Freeze windows" });
  const declare = managed.getByRole("form", { name: "Declare a freeze window" });
  await declare.getByLabel("Starts (UTC)").fill(config.freeze_start);
  await declare.getByLabel("Ends (UTC)").fill(config.freeze_end);
  await declare.getByLabel("Reason").fill("holiday");
  await declare.getByRole("button", { name: "Freeze cut-overs" }).click();
  await managed.getByText(`Cut-overs are frozen from ${config.freeze_start.replace("T", " ")} UTC to ${config.freeze_end.replace("T", " ")} UTC.`, { exact: true }).waitFor();
  const windows = managed.getByRole("table", { name: "Freeze windows" });
  await windows.locator("tr", { hasText: "holiday" }).getByText(config.freeze_words, { exact: true }).waitFor();
  await managerPage.evaluate(axe.source);
  const found = await managerPage.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(found, [], "freeze window accessibility");
  summary.accessibility++;
  await managed.getByRole("button", { name: "Cancel freeze: month-end close" }).click();
  await managed.getByText('The freeze "month-end close" is cancelled; waves may be cut over again.', { exact: true }).waitFor();
  await windows.locator("tr", { hasText: "month-end close" }).getByText("Cancelled", { exact: false }).waitFor();
  assert.equal(await managed.getByText("Cut-overs are frozen until", { exact: false }).count(), 0);
  summary.declared = true;

  // The manager sees the partner drained, resumes automation, then pauses
  // it again for a rollback rehearsal.
  summary.phase = "pause_and_drain";
  const drain = managerPage.getByRole("region", { name: "Pause and drain" });
  await drain.getByText("Drained: nothing is under way.", { exact: true }).waitFor();
  await drain.getByRole("button", { name: "Resume automation" }).click();
  await drain.getByText("Automation is running again: due schedules start under their own missed-run rules.", { exact: true }).waitFor();
  await drain.getByText(`Automation is running; it was last paused from ${config.paused_since} to `, { exact: false }).waitFor();
  const pauseForm = drain.getByRole("form", { name: "Pause automation" });
  await pauseForm.getByLabel("Reason").fill("rollback rehearsal");
  await pauseForm.getByRole("button", { name: "Pause automation" }).click();
  await drain.getByText("Automation is paused since ", { exact: false }).filter({ hasText: "rollback rehearsal." }).waitFor();
  await drain.getByRole("button", { name: "Resume automation" }).waitFor();
  await managerContext.close();
  summary.pause_and_drain = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
