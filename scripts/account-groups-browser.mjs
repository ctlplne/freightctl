// Native served-browser proof for account groups. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL: a manager makes a group with one member and limits a folder
// to it; the member opens the folder and uploads into it; another account
// of the same partner is refused the folder.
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
for (const c of [config.manager_credential, config.member_credential, config.other_credential]) {
  const info = await lstat(c);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, group_made: false, folder_limited: false, member_uploaded: false, other_refused: false, accessibility: 0, external_requests: 0 };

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
  async function signIn(credential) {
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
    await form.getByLabel("Account credential file").setInputFiles(credential);
    await form.getByRole("button", { name: "Connect" }).click();
    await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
    return page;
  }

  summary.phase = "group";
  const manager = await signIn(config.manager_credential);
  await manager.getByRole("button", { name: "Accounts", exact: true }).click();
  const groups = manager.getByRole("region", { name: "Account groups" });
  await groups.getByText("No groups yet.").waitFor();
  await groups.getByRole("button", { name: "New group" }).click();
  const make = groups.getByRole("form", { name: "New account group" });
  await make.getByLabel("Group name").fill("Finance");
  await make.getByLabel("Member Alice", { exact: true }).check();
  await make.getByRole("button", { name: "Create group" }).click();
  await manager.getByText("Saved the group Finance.").waitFor();
  await groups.getByRole("table", { name: "Groups" }).getByRole("cell", { name: "Member Alice", exact: true }).waitFor();
  summary.group_made = true;
  await accessible(manager, "account groups");

  summary.phase = "limit";
  await manager.getByRole("button", { name: "Files", exact: true }).click();
  await manager.getByRole("button", { name: "Workspace root" }).click();
  await manager.getByLabel("Select finance", { exact: true }).check();
  const actions = manager.getByRole("region", { name: "Selected items" });
  await actions.getByRole("button", { name: "Access…" }).click();
  const access = actions.getByRole("form", { name: "Set access for 1 item" });
  await access.getByLabel("Limit to a group").selectOption({ label: "Finance" });
  await access.getByLabel("Members of Finance may add and read files; other accounts may not see inside").check();
  await access.getByRole("button", { name: "Set access for 1 item" }).click();
  await manager.getByText("Access: 1 of 1 done.").waitFor();
  summary.folder_limited = true;

  summary.phase = "member";
  const member = await signIn(config.member_credential);
  await member.getByRole("button", { name: "finance folder" }).click();
  const batch = member.getByRole("region", { name: "Upload several files" });
  await batch.getByRole("heading", { name: "Upload several files into /finance" }).waitFor();
  await batch.getByLabel("Choose files").setInputFiles(config.upload);
  await batch.getByRole("button", { name: "Upload 1 file" }).click();
  await batch.getByRole("status").getByText("Finished: 1 of 1 uploaded.").waitFor({ timeout: 60000 });
  summary.member_uploaded = true;
  await accessible(member, "a member inside the group's folder");

  summary.phase = "other";
  const other = await signIn(config.other_credential);
  await other.getByRole("button", { name: "finance folder" }).click();
  await other.getByRole("alert").getByText("This account does not have permission for that action.", { exact: false }).waitFor();
  summary.other_refused = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
