// Native served-browser proof for declarative partner configuration. A
// real Chromium-family browser drives the embedded UI served by the real
// HTTPS API on real PostgreSQL: a manager pastes a file with a bad mode
// (refused with its reason), plans a good one, and while the plan is open a
// second browser session makes one of its folders; applying the old plan is
// refused, the new plan names only what is left, applying it makes the
// partner match the file, and a last plan says so.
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
const summary = { phase: "launch", browser: "", node: process.version, invalid_refused: false, stale_refused: false, applied: 0, matched: false, accessibility: 0, external_requests: 0 };

async function accessible(page, label) {
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}
const file = (mode) =>
  JSON.stringify({
    schema: "freightctl-partner-config/v1",
    account_groups: [{ id: config.group_id, label: "Demo contractors", members: [], account_inactivity: { inactive_days: 30 } }],
    folders: [{ path: "/config-demo", mode: "0750" }, { path: "/config-demo/inbox", mode }],
    account_templates: [{ id: config.template_id, label: "Demo supplier", namespace_root: "/config-demo/inbox", home_folders: true, permissions: ["list", "read", "write"], lifetime_days: 90 }],
    account_inactivity: { inactive_days: 90 },
    branding: { display_name: "Demo Partner", accent: "#176249", message: "" },
    workflows: [{ id: config.workflow_id, definition: config.workflow_definition }],
  }, null, 2);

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
  async function signIn() {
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
    return page;
  }
  const page = await signIn();
  await page.getByRole("button", { name: "Accounts", exact: true }).click();
  const panel = page.getByRole("region", { name: "Partner configuration" });
  const editor = panel.getByLabel("Configuration (JSON)");

  summary.phase = "invalid";
  await editor.fill(file("0778"));
  await panel.getByRole("button", { name: "Plan", exact: true }).click();
  await panel.getByRole("alert").getByText('mode "0778" is not an octal mode', { exact: false }).waitFor();
  summary.invalid_refused = true;

  summary.phase = "plan";
  await editor.fill(file("0770"));
  await panel.getByRole("button", { name: "Plan", exact: true }).click();
  await panel.getByRole("status").getByText("8 changes to make.", { exact: false }).waitFor();
  const plan = panel.getByRole("table", { name: "Configuration plan" });
  assert.equal(await plan.getByRole("cell", { name: "Create", exact: true }).count(), 7);
  // The approved workflow whose definition the file changes: a new draft
  // version for approval, never a change to what runs now.
  assert.equal(await plan.getByRole("cell", { name: "Workflow", exact: true }).count(), 1);
  assert.equal(await plan.getByRole("cell", { name: "Draft a new version for approval", exact: true }).count(), 1);
  assert.equal(await plan.getByRole("cell", { name: "Unused accounts rule", exact: true }).count(), 1);
  assert.equal(await plan.getByRole("cell", { name: "Group unused accounts rule", exact: true }).count(), 1);
  await accessible(page, "configuration plan");

  summary.phase = "stale";
  // Someone else makes the first folder while this plan is open.
  const other = await signIn();
  const make = other.getByRole("form", { name: "New folder" });
  await make.getByLabel("New folder name").fill("config-demo");
  await make.getByRole("button", { name: "Create folder" }).click();
  await other.getByText("Made the folder /config-demo.").waitFor();
  await panel.getByRole("button", { name: "Apply these 8 changes" }).click();
  await panel.getByRole("alert").getByText("The partner changed since this plan was made, so nothing was applied.", { exact: false }).waitFor();
  summary.stale_refused = true;

  summary.phase = "apply";
  await panel.getByRole("button", { name: "Plan", exact: true }).click();
  await panel.getByRole("status").getByText("7 changes to make.", { exact: false }).waitFor();
  assert.equal(await plan.getByRole("cell", { name: "No change", exact: true }).count(), 1, "the folder made meanwhile already matches");
  await panel.getByRole("button", { name: "Apply these 7 changes" }).click();
  await page.getByText("Applied 7 changes; the partner now matches the file.").waitFor();
  const applied = panel.getByRole("table", { name: "Applied changes" });
  summary.applied = await applied.getByRole("cell", { name: /^Done, now (revision|version) \d+$/ }).count();
  assert.equal(summary.applied, 7);

  summary.phase = "matched";
  await panel.getByRole("button", { name: "Plan", exact: true }).click();
  await panel.getByRole("status").getByText("The partner already matches this file.").waitFor();
  summary.matched = true;
  await accessible(page, "configuration matched");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
