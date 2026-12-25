// Native served-browser proof for the account's own workflow runs. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS
// API on real PostgreSQL: the account opens Runs, finds both runs it
// started listed with their recorded state (waiting for a worker), opens
// one run's timeline from its row and reads its recorded moments. Nothing
// outside the served origin is reached and every state passes axe.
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
assert.equal(config.runs.length, 2);
for (const id of config.runs) assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { cancelled: false, tried_again: false, phase: "launch", browser: "", node: process.version, listed: false, filtered: false, timeline: false, accessibility: 0, external_requests: 0 };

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

  summary.phase = "list";
  await page.getByRole("button", { name: "Runs", exact: true }).click();
  const region = page.getByRole("region", { name: "Workflow runs", exact: true });
  const list = region.getByRole("table", { name: "Your workflow runs" });
  const row = (id) => list.getByRole("row").filter({ hasText: id });
  await row(config.runs[0]).waitFor();
  for (const id of config.runs) assert.match((await row(id).getByRole("cell").nth(2).innerText()).trim(), /^waiting \(/);
  assert.equal(await list.getByRole("row").count(), 4);
  summary.listed = true;
  await accessible(page, "the list of the account's runs");

  summary.phase = "filter";
  // Only the runs that need attention (none here), then every state again.
  const filter = region.getByRole("combobox", { name: /Show runs/ });
  await filter.selectOption("attention");
  await list.getByRole("cell", { name: "You have no attention runs your current permissions can read." }).waitFor();
  assert.equal(await list.getByRole("row").count(), 2);
  await accessible(page, "the runs filtered to those that need attention");
  await filter.selectOption("");
  await row(config.runs[0]).waitFor();
  assert.equal(await list.getByRole("row").count(), 4);
  summary.filtered = true;

  summary.phase = "timeline";
  await list.getByRole("button", { name: `Show timeline of run ${config.runs[1]}` }).click();
  await region.getByRole("heading", { name: `Run ${config.runs[1]}`, exact: true }).waitFor();
  const timeline = region.getByRole("table", { name: "Run timeline" });
  await timeline.waitFor();
  assert.ok((await timeline.getByRole("row").count()) >= 2);
  summary.timeline = true;
  await accessible(page, "a run's timeline opened from the list");

  summary.phase = "cancel";
  // The first run is cancelled from its own row, after a review; the
  // second is left waiting.
  await list.getByRole("button", { name: `Review cancelling run ${config.runs[0]}` }).click();
  const review = region.getByRole("region", { name: "Review cancelling a run" });
  await review.getByText("Anything already delivered stays delivered").waitFor();
  await accessible(page, "the review before cancelling a run");
  await review.getByRole("button", { name: "Cancel this run" }).click();
  await region.getByRole("status").filter({ hasText: `Run ${config.runs[0]} is cancelled.` }).waitFor();
  await row(config.runs[0]).getByRole("cell", { name: /^cancelled/ }).waitFor();
  assert.equal(await row(config.runs[0]).getByRole("button", { name: `Review cancelling run ${config.runs[0]}` }).count(), 0);
  assert.match((await row(config.runs[1]).getByRole("cell").nth(2).innerText()).trim(), /^waiting \(/);
  summary.cancelled = true;

  summary.phase = "again";
  // Only a run whose step may be waiting offers another try.
  assert.equal(await list.getByRole("button", { name: `Try again now: run ${config.runs[1]}` }).count(), 0);
  await list.getByRole("button", { name: `Try again now: run ${config.waiting}` }).click();
  await region.getByRole("status").filter({ hasText: `The step that run ${config.waiting} waits for is due now.` }).waitFor();
  summary.tried_again = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
