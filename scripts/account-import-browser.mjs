// Native served-browser proof for importing a list of people as accounts.
// A real Chromium-family browser drives the embedded UI served by the real
// HTTPS API on real PostgreSQL: an account manager checks a list with a
// folder clash (refused before anything is made), imports a clean list of
// three from a home-folder template after saving the credentials download,
// then runs the same list again, which finds the three accounts instead of
// making new ones.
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
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, created: 0, earlier: 0, accessibility: 0, external_requests: 0 };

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
  await form.getByLabel("Account credential file").setInputFiles(config.manager_credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await page.getByRole("button", { name: "Accounts", exact: true }).click();
  const importer = page.getByRole("region", { name: "Import accounts from a list" });
  await importer.getByRole("combobox").selectOption({ label: "Supplier" });

  summary.phase = "refused-list";
  const list = importer.getByLabel("People to import");
  await list.fill("Dana Supplier (EU)\nAcme Logistics\nACME logistics\n");
  await importer.getByRole("button", { name: "Check list" }).click();
  await importer.getByRole("alert").getByText('Row 3: "ACME logistics" would get the same folder /partners/acme-logistics as row 2.').waitFor();
  assert.equal(await importer.getByRole("button", { name: /^Prepare/ }).count(), 0, "a list with problems could be prepared");

  async function runList(zipPath) {
    await importer.getByRole("button", { name: "Check list" }).click();
    const preview = importer.getByRole("table", { name: "Import preview" });
    for (const folder of ["/partners/dana-supplier-eu", "/partners/acme-logistics", "/partners/nora-new"]) await preview.getByText(folder, { exact: true }).waitFor();
    await importer.getByRole("button", { name: "Prepare 3 accounts" }).click();
    const prepared = importer.getByRole("region", { name: "Prepared import" });
    const create = prepared.getByRole("button", { name: "Create 3 accounts" });
    assert.ok(await create.isDisabled(), "accounts could be created before their credentials were saved");
    const [saved] = await Promise.all([page.waitForEvent("download"), prepared.getByRole("button", { name: "Download credentials (.zip)" }).click()]);
    assert.match(saved.suggestedFilename(), /^freightctl-import-[0-9a-f]{8}\.zip$/);
    await saved.saveAs(zipPath);
    await create.click();
    await importer.getByRole("status").getByText("Import finished. The results are in the table.").waitFor({ timeout: 60000 });
    return preview;
  }

  summary.phase = "first-import";
  await list.fill('label\n"Dana Supplier, EU"\nAcme Logistics\nNora New\n');
  let preview = await runList(config.first_zip);
  summary.created = await preview.getByRole("cell", { name: "Created", exact: true }).count();
  assert.equal(summary.created, 3);
  await accessible(page, "first import");

  summary.phase = "same-list-again";
  preview = await runList(config.second_zip);
  summary.earlier = await preview.getByRole("cell", { name: /^Already created by an earlier import/ }).count();
  assert.equal(summary.earlier, 3);
  await accessible(page, "same list again");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
