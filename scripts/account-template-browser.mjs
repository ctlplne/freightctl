// Native served-browser proof for account templates. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL: an account manager creates a template that gives each account
// a folder of its own, makes an account from it (saving its credential
// first), and the new person signs in with that credential, lands in their
// own folder and uploads a file into it.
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
const summary = { phase: "launch", browser: "", node: process.version, account_id: "", home_folder: "", uploaded: false, accessibility: 0, external_requests: 0 };

async function accessible(page, label) {
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}
async function isolated(browser) {
  const context = await browser.newContext({ serviceWorkers: "block", acceptDownloads: true });
  context.setDefaultTimeout(20000);
  await context.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  return context;
}
async function connect(page, credential) {
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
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

  summary.phase = "template";
  const manager = await (await isolated(browser)).newPage();
  await manager.goto(origin.origin + "/");
  await connect(manager, config.manager_credential);
  await manager.getByRole("button", { name: "Accounts", exact: true }).click();
  const templates = manager.getByRole("region", { name: "Account templates" });
  await templates.getByText("No templates yet.").waitFor();
  // The main journey and the FTPS operator walk find the account form's
  // "Account label" field and "write" checkbox across the whole page; the
  // templates section must not add a second match until its editor opens.
  assert.equal(await manager.getByLabel("Account label", { exact: true }).count(), 1);
  assert.equal(await manager.getByLabel("write", { exact: true }).count(), 1);
  await templates.getByRole("button", { name: "New template", exact: true }).click();
  const create = templates.getByRole("form", { name: "New account template" });
  await create.getByLabel("Template name").fill("Partner uploader");
  await create.getByLabel("Folder", { exact: true }).fill("/partners");
  await create.getByLabel("Give each account a new folder of its own inside this folder").check();
  await create.getByLabel("write", { exact: true }).check();
  await create.getByLabel("Lifetime in days (empty for no expiry)").fill("30");
  await create.getByLabel("Account group (optional)").selectOption({ label: "Partners" });
  await create.getByRole("button", { name: "Create template" }).click();
  await templates.getByRole("table", { name: "Templates" }).getByText("Active, revision 1").waitFor();
  await accessible(manager, "templates");

  summary.phase = "account";
  const make = templates.getByRole("form", { name: "New account from a template" });
  await make.getByRole("combobox").selectOption({ label: "Partner uploader" });
  await make.getByLabel("New account's label").fill("Dana Supplier (EU)");
  await templates.getByText("It will open /partners/dana-supplier-eu with list, read, write for 30 days.").waitFor();
  await make.getByRole("button", { name: "Prepare account" }).click();
  const prepared = templates.getByRole("region", { name: "Prepared account" });
  assert.ok(await prepared.getByRole("button", { name: "Create account" }).isDisabled(), "an account could be created before its credential was saved");
  const [saved] = await Promise.all([manager.waitForEvent("download"), prepared.getByRole("button", { name: "Download credential file" }).click()]);
  await saved.saveAs(config.new_credential);
  assert.match((await readFile(config.new_credential)).toString("latin1"), /^[0-9a-f]{64}$/);
  summary.account_id = saved.suggestedFilename().replace(/^freightctl-|\.token$/g, "");
  await prepared.getByRole("button", { name: "Create account" }).click();
  await templates.getByText("Account Dana Supplier (EU) opens /partners/dana-supplier-eu", { exact: false }).waitFor();
  summary.home_folder = "/partners/dana-supplier-eu";

  summary.phase = "new-person";
  const dana = await (await isolated(browser)).newPage();
  await dana.goto(origin.origin + "/");
  await connect(dana, config.new_credential);
  await dana.getByRole("heading", { name: "No published files here" }).waitFor();
  const batch = dana.getByRole("region", { name: "Upload several files" });
  await batch.getByLabel("Choose files").setInputFiles(config.upload);
  await batch.getByRole("button", { name: "Upload 1 file" }).click();
  await batch.getByRole("status").getByText("Finished: 1 of 1 uploaded.").waitFor({ timeout: 60000 });
  summary.uploaded = true;
  await accessible(dana, "the new person's own folder");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
