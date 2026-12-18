// Native served-browser proof for migration waves on the Migration tab. A
// real Chromium-family browser drives the embedded UI served by the real
// HTTPS API on real PostgreSQL: the signed-in account sees its newest waves
// with where each stands, then the older ones on request.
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
const summary = { phase: "launch", browser: "", node: process.version, listed: false, older: false, accessibility: 0, external_requests: 0 };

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
  await page.getByRole("button", { name: "Migration", exact: true }).click();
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
  const a = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(a, [], "migration waves accessibility");
  summary.accessibility++;
  summary.listed = true;

  // Older waves come on request, after the ones already shown.
  summary.phase = "older";
  await region.getByRole("button", { name: "Show older waves" }).click();
  await table.locator("tr", { hasText: config.newest_first.at(-1) }).getByText("copied on", { exact: false }).waitFor();
  assert.deepEqual(await table.locator("tbody tr td:first-child").allTextContents(), config.newest_first);
  assert.equal(await region.getByRole("button", { name: "Show older waves" }).count(), 0);
  summary.older = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
