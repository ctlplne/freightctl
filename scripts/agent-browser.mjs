// Native served-browser proof for the remote agents view. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL, as an account manager: it reads each agent's health and
// last check-in, queues a collect and an update job, meets a client-side and
// a server-side refusal, cancels a job, rotates the agent to the credential
// it proposed (the fingerprint shown must be the one the agent proposed),
// schedules a recurring draining collect and pauses it, and revokes the agent,
// which cancels its remaining job and its recurring job. The Go test then reads the
// database to confirm each screen told the truth.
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
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
for (const v of [config.tenant, config.partner, config.agent_id]) assert.match(v, uuid);
assert.match(config.next_credential_sha256, /^[0-9a-f]{64}$/);
const info = await lstat(config.manager_credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, jobs: [], schedule: "", refusals: [], rotated_to: "", revoked: false, accessibility: 0, external_requests: 0 };

async function accessible(page, label) {
  // Evaluated through the DevTools protocol, not an inline script, so the
  // page keeps its strict script-src 'self' policy.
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
  context.setDefaultTimeout(15000);
  // Only the served origin; nothing leaves the machine.
  await context.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  page = await context.newPage();

  summary.phase = "sign-in";
  await page.goto(origin.origin + "/");
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(config.manager_credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("button", { name: "Remote agents" }).click();

  summary.phase = "list";
  const panel = page.getByRole("region", { name: "Remote agents" });
  const table = panel.getByRole("table", { name: "Agents in this partner" });
  const branch = table.getByRole("row").filter({ hasText: "Branch 7 server" });
  await branch.getByText("Online").waitFor();
  await branch.getByText("release-2 on linux/amd64", { exact: false }).waitFor();
  await table.getByRole("row").filter({ hasText: "Warehouse PC" }).getByText("Never checked in").waitFor();
  await accessible(page, "agent list");
  await branch.getByRole("button", { name: "Open agent Branch 7 server" }).click();
  const detail = panel.getByRole("region", { name: "Agent Branch 7 server" });
  await detail.getByText(config.agent_id).waitFor();
  await detail.getByText("checking in every 300 seconds", { exact: false }).waitFor();
  await accessible(page, "agent detail");

  const dialog = page.getByRole("dialog");
  const status = panel.getByRole("status");
  const jobs = detail.getByRole("table", { name: "Jobs for Branch 7 server, newest first" });
  async function queue(kind, folder, remote) {
    await detail.getByLabel("Kind").selectOption(kind);
    if (folder !== undefined) await detail.getByLabel("Agent folder name", { exact: false }).fill(folder);
    await detail.getByLabel(/as the agent sees it/).fill(remote);
    await detail.getByRole("button", { name: "Review job" }).click();
  }

  summary.phase = "queue-collect";
  await queue("collect", "outbox", "/in");
  await dialog.getByRole("heading", { name: "Review new job" }).waitFor();
  await dialog.getByText("Custody path: /in", { exact: false }).waitFor();
  await accessible(page, "job review");
  await dialog.getByRole("button", { name: "Apply reviewed change" }).click();
  const collected = /Queued collect job ([0-9a-f-]{36})\./.exec(await status.getByText("Queued collect job", { exact: false }).textContent());
  assert.ok(collected);
  summary.jobs.push(collected[1]);
  await jobs.getByRole("row").filter({ hasText: collected[1] }).getByText("Waiting for the agent").waitFor();

  summary.phase = "refusals";
  // The page refuses a delivery of the namespace root before asking.
  await queue("deliver", "inbox", "/");
  await panel.getByText("Name a folder the agent host offers", { exact: false }).waitFor();
  assert.equal(await dialog.isVisible(), false);
  summary.refusals.push("client:deliver_root");
  // The server refuses a collect into a folder that does not exist.
  await queue("collect", "outbox", "/missing");
  await dialog.getByRole("button", { name: "Apply reviewed change" }).click();
  await dialog.getByRole("alert").getByText("The change was not confirmed", { exact: false }).waitFor();
  summary.refusals.push("server:not_found");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await dialog.waitFor({ state: "hidden" });

  summary.phase = "queue-update";
  await queue("update", undefined, "/releases/2/release.json");
  await dialog.getByText("pinned signed it", { exact: false }).waitFor();
  await dialog.getByRole("button", { name: "Apply reviewed change" }).click();
  const updated = /Queued update job ([0-9a-f-]{36})\./.exec(await status.getByText("Queued update job", { exact: false }).textContent());
  assert.ok(updated);
  summary.jobs.push(updated[1]);
  await jobs.getByRole("row").filter({ hasText: updated[1] }).getByText("Waiting for the agent").waitFor();

  summary.phase = "schedule";
  const recurring = detail.getByRole("table", { name: "Recurring jobs for Branch 7 server, newest first" });
  await recurring.getByText("No recurring jobs.").waitFor();
  await detail.getByLabel("Kind").selectOption("collect");
  await detail.getByLabel("Repeat this job").check();
  await detail.getByLabel("Repeat every", { exact: false }).fill("5");
  await detail.getByLabel("Drain", { exact: false }).check();
  await detail.getByLabel("Agent folder name", { exact: false }).fill("outbox");
  await detail.getByLabel(/as the agent sees it/).fill("/in");
  await detail.getByRole("button", { name: "Review job" }).click();
  await dialog.getByRole("heading", { name: "Review recurring job" }).waitFor();
  await dialog.getByText("repeated every 5 minutes", { exact: false }).waitFor();
  await dialog.getByText("the next run starts at once", { exact: false }).waitFor();
  await accessible(page, "recurring job review");
  await dialog.getByRole("button", { name: "Apply reviewed change" }).click();
  const scheduled = /Scheduled recurring collect job ([0-9a-f-]{36})\./.exec(await status.getByText("Scheduled recurring collect job", { exact: false }).textContent());
  assert.ok(scheduled);
  summary.schedule = scheduled[1];
  const row = recurring.getByRole("row").filter({ hasText: scheduled[1] });
  await row.getByText("Every 5 min, draining full runs at once", { exact: false }).waitFor();
  await row.getByRole("button", { name: "Pause recurring job " + scheduled[1] }).click();
  await dialog.getByRole("heading", { name: "Review recurring job pause" }).waitFor();
  await dialog.getByRole("button", { name: "Apply reviewed change" }).click();
  await status.getByText(`Recurring job ${scheduled[1]} is paused.`).waitFor();
  await row.getByText("Paused; every 5 min; 0 runs so far").waitFor();
  await row.getByRole("button", { name: "Resume recurring job " + scheduled[1] }).waitFor();

  summary.phase = "cancel";
  await jobs.getByRole("button", { name: "Cancel job " + collected[1] }).click();
  await dialog.getByRole("heading", { name: "Review job cancellation" }).waitFor();
  await accessible(page, "cancel review");
  await dialog.getByRole("button", { name: "Apply reviewed change" }).click();
  await status.getByText(`Job ${collected[1]} is cancelled.`).waitFor();
  await jobs.getByRole("row").filter({ hasText: collected[1] }).getByText("Cancelled", { exact: true }).waitFor();

  summary.phase = "rotate";
  await detail.getByRole("button", { name: "Review credential rotation" }).click();
  await dialog.getByRole("heading", { name: "Review credential rotation" }).waitFor();
  summary.rotated_to = (await dialog.locator("code").textContent()) ?? "";
  assert.equal(summary.rotated_to, config.next_credential_sha256);
  await dialog.getByRole("button", { name: "Apply reviewed change" }).click();
  await status.getByText("Rotated Branch 7 server to the credential it proposed", { exact: false }).waitFor();

  summary.phase = "revoke";
  await detail.getByRole("button", { name: "Review revocation" }).click();
  await dialog.getByText("Revocation is permanent", { exact: false }).waitFor();
  await accessible(page, "revocation review");
  await dialog.getByRole("button", { name: "Apply reviewed change" }).click();
  await status.getByText("Revoked Branch 7 server.", { exact: false }).waitFor();
  await branch.getByText("Revoked").waitFor();
  await jobs.getByRole("row").filter({ hasText: updated[1] }).getByText("Cancelled when the agent was revoked").waitFor();
  await recurring.getByRole("row").filter({ hasText: summary.schedule }).getByText("Cancelled when the agent was revoked; 0 runs so far").waitFor();
  assert.equal(await recurring.getByRole("button").count(), 0);
  assert.equal(await detail.getByRole("button", { name: "Review revocation" }).isDisabled(), true);
  assert.equal(await detail.getByRole("button", { name: "Review job" }).isDisabled(), true);
  await detail.getByText("This agent is revoked; it takes no jobs.").waitFor();
  await accessible(page, "revoked agent");
  summary.revoked = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} catch (e) {
  // The protected log keeps what the screen said when a step failed.
  console.error((await page?.locator("main, body").first().innerText().catch(() => "")) ?? "");
  throw e;
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
