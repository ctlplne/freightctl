// Native served-browser proof for exporting signed audit records. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS
// API on real PostgreSQL with a configured audit identity: an auditor opens
// Audit history, exports the signed audit records, and the browser saves
// one tar file of numbered signed segments and their index. The harness
// unpacks it with stock tar and checks it with stock OpenSSL. Nothing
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
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, saved: false, file: "", accessibility: 0, external_requests: 0 };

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
  const context = await browser.newContext({ serviceWorkers: "block", acceptDownloads: true });
  context.setDefaultTimeout(20000);
  await context.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== origin.origin && url.protocol !== "blob:") {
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

  summary.phase = "open";
  await page.getByRole("button", { name: "Audit history", exact: true }).click();
  const region = page.getByRole("region", { name: "Export signed audit records", exact: true });
  await region.waitFor();
  await accessible(page, "the audit export control");

  summary.phase = "export";
  const download = page.waitForEvent("download");
  await region.getByRole("button", { name: "Export signed audit records", exact: true }).click();
  const file = await download;
  summary.file = file.suggestedFilename();
  assert.match(summary.file, /^audit-segments-[0-9a-f-]{36}\.tar$/);
  await file.saveAs(config.download);
  await region.getByRole("status").filter({ hasText: /^Saved audit-segments-/ }).waitFor();
  summary.saved = true;
  await accessible(page, "after the export was saved");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
