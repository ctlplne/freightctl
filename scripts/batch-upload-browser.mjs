// Native served-browser proof for batch upload. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL: the account opens a folder, drops two files and one that is
// too large onto the drop zone, uploads the batch, then chooses three more
// files at once (one of them already exists on the server) and uploads
// those. Every accepted file must be the exact bytes on the server; the
// existing file must stay untouched and its row must say why it failed.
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
for (const v of [config.tenant, config.partner]) assert.match(v, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
const info = await lstat(config.credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, dropped: 0, chosen: 0, refused_in_page: 0, failed_on_server: 0, search_results: 0, accessibility: 0, external_requests: 0 };

async function accessible(page, label) {
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}

let browser, page;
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
  page = await context.newPage();
  await page.goto(origin.origin + "/");
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(config.credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await page.getByRole("button", { name: "inbound folder" }).click();
  const batch = page.getByRole("region", { name: "Upload several files" });
  await batch.getByRole("heading", { name: "Upload several files into /inbound" }).waitFor();

  summary.phase = "drop";
  const dropped = [];
  for (const f of [...config.drop, config.too_large]) dropped.push({ name: f.name, b64: (await readFile(f.path)).toString("base64") });
  const transfer = await page.evaluateHandle((files) => {
    const dt = new DataTransfer();
    for (const f of files) dt.items.add(new File([Uint8Array.from(atob(f.b64), (c) => c.charCodeAt(0))], f.name));
    return dt;
  }, dropped);
  await page.dispatchEvent('[data-testid="drop-zone"]', "dragover", { dataTransfer: transfer });
  await page.dispatchEvent('[data-testid="drop-zone"]', "drop", { dataTransfer: transfer });
  const rows = batch.getByRole("table", { name: "Files in this batch" });
  await batch.getByText(`${config.drop.length} of ${config.drop.length + 1} files ready to upload into /inbound.`).waitFor();
  await rows.getByText("is too large", { exact: false }).waitFor();
  summary.refused_in_page++;
  await accessible(page, "dropped batch before upload");
  await batch.getByRole("button", { name: `Upload ${config.drop.length} files` }).click();
  await batch.getByRole("status").getByText(`Finished: ${config.drop.length} of ${config.drop.length} uploaded.`).waitFor({ timeout: 60000 });
  summary.dropped = await rows.getByText("Uploaded", { exact: true }).count();
  assert.equal(summary.dropped, config.drop.length);
  const listing = page.getByRole("table").filter({ has: page.locator("caption", { hasText: "Published files in /inbound" }) });
  for (const f of config.drop) await listing.getByRole("link", { name: "Download " + f.name, exact: true }).waitFor();
  await accessible(page, "dropped batch uploaded");

  summary.phase = "choose";
  await batch.getByRole("button", { name: "Clear" }).click();
  await batch.getByLabel("Choose files").setInputFiles([...config.choose.map((f) => f.path), config.existing.path]);
  const total = config.choose.length + 1;
  await batch.getByText(`${total} of ${total} files ready to upload into /inbound.`).waitFor();
  await batch.getByRole("button", { name: `Upload ${total} files` }).click();
  await batch.getByRole("status").getByText(`Finished: ${config.choose.length} of ${total} uploaded, 1 failed.`).waitFor({ timeout: 60000 });
  summary.chosen = await rows.getByText("Uploaded", { exact: true }).count();
  summary.failed_on_server = await rows.getByText("Failed", { exact: true }).count();
  assert.equal(summary.chosen, config.choose.length);
  assert.equal(summary.failed_on_server, 1);
  await rows.getByText("Something with this name already exists in this folder.", { exact: false }).waitFor();
  for (const f of config.choose) await listing.getByRole("link", { name: "Download " + f.name, exact: true }).waitFor();
  await accessible(page, "chosen batch with one failure");

  summary.phase = "search";
  const finder = page.getByRole("search", { name: "Find files by name" });
  await finder.getByLabel("Find by name below /inbound").fill("CHOOSE");
  await finder.getByRole("button", { name: "Search" }).click();
  const found = page.getByRole("table", { name: "Search results for CHOOSE" });
  for (const f of config.choose) await found.getByRole("link", { name: "Download " + f.name, exact: true }).waitFor();
  summary.search_results = await found.locator("tbody tr").count();
  assert.equal(summary.search_results, config.choose.length);
  await page.getByText(`${config.choose.length} results for “CHOOSE” in /inbound.`).waitFor();
  await accessible(page, "search results");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} catch (e) {
  // Say where the batch stood; the table holds file names and states only.
  const batch = await page?.getByRole("region", { name: "Upload several files" }).textContent().catch(() => "");
  console.error("batch region at failure:", batch);
  throw e;
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
