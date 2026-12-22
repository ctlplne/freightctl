// Native served-browser proof for a secure form in a workspace that holds
// every new file. A real Chromium-family browser drives the embedded UI
// served by the real HTTPS API on real PostgreSQL as two people in separate
// profiles: somebody with only the form link sends two files, one of them
// broken, and is told they arrived; the form's owner sees both held, runs
// their checks and releases the good one, whose workflow then starts by
// itself, while the broken one says why it never will. Then somebody who
// manages intake, and does not own the form, does the same for a third file.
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
for (const file of [config.owner_credential, config.keeper_credential, config.link_file]) {
  const info = await lstat(file);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && file.startsWith(config.private + "/"));
}
const link = await readFile(config.link_file, "utf8");
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, told: [], started_by_release: false, accessibility: 0, external_requests: 0 };

async function accessible(page, label) {
  // Evaluated through the DevTools protocol, not an inline script, so the
  // page keeps its strict script-src 'self' policy.
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}
async function isolated(browser) {
  const context = await browser.newContext({ serviceWorkers: "block" });
  context.setDefaultTimeout(15000);
  // Only the served origin; nothing leaves the machine.
  await context.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  return context;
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

  summary.phase = "submitter";
  const submitter = await (await isolated(browser)).newPage();
  await submitter.goto(link);
  const fill = submitter.getByRole("form", { name: "Fill in Payroll files" });
  await fill.getByLabel(/^Files \(/).setInputFiles([config.good, config.bad]);
  await fill.getByRole("button", { name: "Send" }).click();
  const receipts = submitter.getByRole("region", { name: "Your submission receipts" });
  await receipts.getByText("All 2 files arrived, each as its own submission.", { exact: false }).waitFor();
  assert.equal(await receipts.getByText("Not started yet", { exact: true }).count(), 2);
  summary.told.push("submitter:arrived");
  await accessible(submitter, "receipts for held files");

  summary.phase = "owner-sees-held";
  async function signIn(credential) {
    const page = await (await isolated(browser)).newPage();
    await page.goto(origin.origin + "/");
    const login = page.locator("form");
    await login.getByLabel("Tenant ID").fill(config.tenant);
    await login.getByLabel("Partner ID").fill(config.partner);
    await login.getByLabel("Account credential file").setInputFiles(credential);
    await login.getByRole("button", { name: "Connect" }).click();
    await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
    return page;
  }
  const owner = await signIn(config.owner_credential);
  const panel = owner.getByRole("region", { name: "Secure forms" });
  const rows = panel.getByRole("table", { name: "Form submissions" });
  // The status the owner reads for one submission, found by its file name.
  const row = (name) => rows.getByRole("row").filter({ hasText: name });
  async function openSubmissions() {
    await owner.getByRole("button", { name: "Files", exact: true }).click();
    await owner.getByRole("button", { name: "Forms", exact: true }).click();
    await panel.getByRole("button", { name: "Show submissions to Payroll files" }).click();
    await row("payroll.csv").waitFor();
  }
  await openSubmissions();
  for (const name of ["payroll.csv", "broken.csv"]) {
    await row(name).getByText("File stored and held. Run its checks in Intake checks, then release it; its workflow then starts by itself.").waitFor();
    assert.equal(await row(name).getByRole("button").count(), 0, "a held file offers no start button");
  }
  summary.told.push("owner:held");
  await accessible(owner, "owner with held submissions");

  summary.phase = "owner-checks";
  async function check(name, verdict) {
    await owner.getByRole("button", { name: "Intake checks", exact: true }).click();
    await owner.getByRole("row").filter({ hasText: name }).getByRole("button", { name: "Inspect check", exact: true }).click();
    const [answer] = await Promise.all([
      owner.waitForResponse((r) => r.url().endsWith("/run") && r.request().method() === "POST"),
      owner.getByRole("button", { name: "Run required checks", exact: true }).click(),
    ]);
    assert.equal(answer.status(), 200);
    await verdict();
  }
  await check("broken.csv", () => owner.waitForResponse((r) => r.url().includes("/checks/") && r.request().method() === "GET"));
  await openSubmissions();
  await row("broken.csv").getByText("File stored, but its checks refused it. Its workflow will not start.").waitFor();
  summary.told.push("owner:refused");
  await check("payroll.csv", () => owner.getByText("Validation passed. These bytes remain held until you approve release.", { exact: true }).waitFor());
  await openSubmissions();
  await row("payroll.csv").getByText("File stored and held. Its checks passed: release it in Intake checks and its workflow starts by itself.").waitFor();
  summary.told.push("owner:passed");

  summary.phase = "owner-releases";
  await owner.getByRole("button", { name: "Intake checks", exact: true }).click();
  await owner.getByRole("row").filter({ hasText: "payroll.csv" }).getByRole("button", { name: "Inspect check", exact: true }).click();
  await owner.getByRole("button", { name: "Review release", exact: true }).click();
  const dialog = owner.getByRole("dialog");
  const [released] = await Promise.all([
    owner.waitForResponse((r) => r.url().endsWith("/release") && r.request().method() === "POST"),
    dialog.getByRole("button", { name: "Release file", exact: true }).click(),
  ]);
  assert.equal(released.status(), 200);
  await dialog.waitFor({ state: "hidden" });
  await openSubmissions();
  await row("payroll.csv").getByText("Workflow started", { exact: true }).waitFor();
  summary.started_by_release = true;
  await row("broken.csv").getByText("Its workflow will not start.", { exact: false }).waitFor();
  await accessible(owner, "owner after the release");

  summary.phase = "keeper-sees-everybody";
  await submitter.goto("about:blank");
  await submitter.goto(link);
  await fill.getByLabel(/^Files \(/).setInputFiles([config.later]);
  await fill.getByRole("button", { name: "Send" }).click();
  await submitter.getByRole("region", { name: "Your submission receipt" }).getByText("Its review has not started yet", { exact: false }).waitFor();
  const keeper = await signIn(config.keeper_credential);
  await keeper.getByRole("button", { name: "Intake checks", exact: true }).click();
  await keeper.getByText("No controlled intake revisions are visible to this account.").waitFor();
  await keeper.getByLabel("Files of all accounts").check();
  const theirs = keeper.getByRole("row").filter({ hasText: "later.csv" });
  await theirs.getByText(config.owner_id, { exact: true }).waitFor();
  await theirs.getByRole("button", { name: "Inspect check", exact: true }).click();
  await keeper.getByText("This file belongs to another account.", { exact: false }).waitFor();
  await keeper.getByRole("button", { name: "Run required checks", exact: true }).click();
  await keeper.getByText("Validation passed. These bytes remain held until you approve release.", { exact: true }).waitFor();
  await accessible(keeper, "checks of all accounts");
  await keeper.getByRole("button", { name: "Review release", exact: true }).click();
  const [done] = await Promise.all([
    keeper.waitForResponse((r) => r.url().endsWith("/release") && r.request().method() === "POST"),
    keeper.getByRole("dialog").getByRole("button", { name: "Release file", exact: true }).click(),
  ]);
  assert.equal(done.status(), 200);
  await openSubmissions();
  await row("later.csv").getByText("Workflow started", { exact: true }).waitFor();
  summary.told.push("keeper:released");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
