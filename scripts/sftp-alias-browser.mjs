// Native served-browser proof for SFTP login names. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL: a manager gives an account a short SFTP login name, sees it
// listed, and is refused a second name for the same account.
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
const summary = { phase: "launch", browser: "", node: process.version, named: false, listed: false, second_refused: false, accessibility: 0, external_requests: 0 };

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
  const section = page.getByRole("region", { name: "SFTP login names" });
  await section.getByText("No login names yet.").waitFor();
  await section.getByText(`--sftp-login-alias-scope ${config.tenant}/${config.partner}`, { exact: true }).waitFor();

  summary.phase = "name";
  const set = section.getByRole("form", { name: "Set a login name" });
  await set.getByRole("combobox").selectOption({ label: "Acme Supplier" });
  await set.getByLabel("Login name").fill("bad name");
  assert.ok(await set.getByRole("button", { name: "Set login name" }).isDisabled(), "a name with a space could be sent");
  await set.getByLabel("Login name").fill("acme");
  await set.getByRole("button", { name: "Set login name" }).click();
  await page.getByText("Acme Supplier now signs in to SFTP as acme.").waitFor();
  summary.named = true;
  const table = section.getByRole("table", { name: "Login names" });
  await table.getByRole("cell", { name: "Acme Supplier", exact: true }).waitFor();
  summary.listed = true;
  // The account now has a name, so it is no longer offered for another.
  assert.equal(await set.getByRole("option", { name: "Acme Supplier" }).count(), 0, "an account with a name was offered again");
  summary.second_refused = true;
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], "login names accessibility");
  summary.accessibility++;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
