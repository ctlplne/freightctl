// Native served-browser proof for listing, queuing and cancelling direct
// deliveries. A real Chromium-family browser drives the embedded UI served
// by the real HTTPS API on real PostgreSQL: under Approvals an
// administrator sees their own deliveries listed (the draft and the
// ambiguous one, each with its state), inspects the draft from the list,
// reviews queuing it and confirms, then reviews cancelling it, confirms,
// and sees it cancelled in both the delivery and the list, after which the
// control is gone; the ambiguous delivery, looked up by its typed ID, is
// cancelled after a review that names the uncertainty. Nothing outside
// the served origin is reached and every state passes axe.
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
assert.equal(config.held_together.length, 2);
for (const id of [config.delivery, config.ambiguous_delivery, config.held_delivery, ...config.held_together]) assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, listed: false, filtered: false, held_cancelled_together: false, inspected: false, queued: false, cancelled: false, control_gone: false, ambiguous_cancelled: false, held_released: false, accessibility: 0, external_requests: 0 };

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

  summary.phase = "list";
  await page.getByRole("button", { name: "Approvals", exact: true }).click();
  const approvals = page.getByRole("region", { name: "Outbound dispatch approvals" });
  // The administrator's own deliveries are listed with their states, so
  // nobody copies an ID from the CLI.
  const list = approvals.getByRole("table", { name: "Your outbound deliveries" });
  const row = (id) => list.getByRole("row").filter({ hasText: id });
  const stateOf = async (id) => (await row(id).getByRole("cell").nth(2).innerText()).trim();
  await row(config.delivery).waitFor();
  assert.equal(await stateOf(config.delivery), "draft");
  assert.match(await stateOf(config.ambiguous_delivery), /^ambiguous \(the partner.s last answer was lost, so it may have the file already/);
  for (const id of [config.held_delivery, ...config.held_together]) assert.equal(await stateOf(id), "blocked (held after a restore)");
  assert.equal(await list.getByRole("row").count(), 7);
  summary.listed = true;
  await accessible(page, "the list of the administrator's deliveries");

  summary.phase = "filter";
  // Only the blocked ones, such as those a restore held, then all again.
  const filter = approvals.getByRole("combobox", { name: /Show deliveries/ });
  await filter.selectOption("blocked");
  await list.getByRole("row").filter({ hasText: config.delivery }).waitFor({ state: "detached" });
  assert.equal(await list.getByRole("row").count(), 4);
  assert.equal(await stateOf(config.held_delivery), "blocked (held after a restore)");
  await accessible(page, "the list filtered to blocked deliveries");
  await filter.selectOption("");
  await row(config.delivery).waitFor();
  assert.equal(await list.getByRole("row").count(), 7);
  summary.filtered = true;

  summary.phase = "together";
  // Two held deliveries cancelled together: each is listed in the review,
  // then cancelled by its own ordinary cancellation.
  for (const id of config.held_together) await list.getByRole("checkbox", { name: `Select held delivery ${id}` }).check();
  await approvals.getByRole("button", { name: "Review cancelling 2 held deliveries" }).click();
  const review = approvals.getByRole("group", { name: /^Cancel 2 held deliveries/ });
  await review.waitFor();
  for (const id of config.held_together) await review.getByText(id, { exact: true }).waitFor();
  await accessible(page, "reviewing two held deliveries cancelled together");
  await review.getByRole("button", { name: "Cancel 2 held deliveries" }).click();
  const decisions = approvals.getByRole("list", { name: "Held delivery decisions" });
  for (const id of config.held_together) assert.match(await decisions.getByRole("listitem").filter({ hasText: id }).innerText(), /: cancelled$/);
  for (const id of config.held_together) await row(id).getByRole("cell", { name: "cancelled", exact: true }).waitFor();
  summary.held_cancelled_together = true;

  summary.phase = "inspect";
  await list.getByRole("button", { name: `Inspect delivery ${config.delivery}` }).click();
  await approvals.getByRole("heading", { name: "Outbound delivery: draft", exact: true }).waitFor();
  summary.inspected = true;
  await accessible(page, "a draft delivery that can be queued or cancelled");

  summary.phase = "queue";
  await approvals.getByRole("button", { name: "Review queuing this delivery" }).click();
  const queue = page.getByRole("dialog", { name: "Queue outbound delivery" });
  await queue.waitFor();
  assert.match(await queue.innerText(), /nothing is sent by this step/);
  await accessible(page, "reviewing the queuing");
  await queue.getByRole("button", { name: "Confirm exact decision" }).click();
  await queue.waitFor({ state: "hidden" });
  await approvals.getByRole("heading", { name: "Outbound delivery: queued", exact: true }).waitFor();
  assert.equal(await approvals.getByRole("button", { name: "Review queuing this delivery" }).count(), 0);
  await row(config.delivery).getByRole("cell", { name: "queued", exact: true }).waitFor();
  summary.queued = true;

  summary.phase = "cancel";
  await approvals.getByRole("button", { name: "Review cancelling this delivery" }).click();
  const dialog = page.getByRole("dialog", { name: "Cancel outbound delivery" });
  await dialog.waitFor();
  assert.match(await dialog.innerText(), new RegExp(config.delivery));
  await accessible(page, "reviewing the cancellation");
  await dialog.getByRole("button", { name: "Confirm exact decision" }).click();
  await dialog.waitFor({ state: "hidden" });
  await approvals.getByRole("heading", { name: "Outbound delivery: cancelled", exact: true }).waitFor();
  await page.getByText(`Delivery ${config.delivery} is cancelled.`, { exact: false }).waitFor();
  // The delivery's own record says so too, read under this session.
  const [status, state] = await page.evaluate(async (href) => {
    const r = await fetch(href, { credentials: "same-origin" });
    return [r.status, (await r.json()).state];
  }, `/v1/tenants/${config.tenant}/partners/${config.partner}/outbound-deliveries/${config.delivery}`);
  assert.equal(status, 200);
  assert.equal(state, "cancelled");
  await row(config.delivery).getByRole("cell", { name: "cancelled", exact: true }).waitFor();
  summary.cancelled = true;
  assert.equal(await approvals.getByRole("button", { name: "Review cancelling this delivery" }).count(), 0);
  summary.control_gone = true;
  await accessible(page, "after the cancellation");

  summary.phase = "ambiguous";
  // An uncertain delivery may already be with the receiver: the review
  // says so, and cancelling ends its record without undoing anything.
  await approvals.getByLabel("Outbound delivery ID").fill(config.ambiguous_delivery);
  await approvals.getByRole("button", { name: "Inspect outbound delivery" }).click();
  await approvals.getByRole("heading", { name: "Outbound delivery: ambiguous", exact: true }).waitFor();
  await approvals.getByRole("button", { name: "Review cancelling this delivery" }).click();
  await dialog.waitFor();
  const words = await dialog.innerText();
  assert.match(words, /may already hold the file/);
  assert.match(words, /does not undo a delivery/);
  await accessible(page, "reviewing the cancellation of an uncertain delivery");
  await dialog.getByRole("button", { name: "Confirm exact decision" }).click();
  await dialog.waitFor({ state: "hidden" });
  await approvals.getByRole("heading", { name: "Outbound delivery: cancelled", exact: true }).waitFor();
  summary.ambiguous_cancelled = true;

  summary.phase = "held";
  // A delivery held after a restore from backup: the page says why, and its
  // owner releases it only after the receiver confirms it lacks the file.
  await list.getByRole("button", { name: `Inspect delivery ${config.held_delivery}` }).click();
  await approvals.getByRole("heading", { name: "Outbound delivery: blocked", exact: true }).waitFor();
  await approvals.getByText("Held after a restore from backup", { exact: false }).waitFor();
  await approvals.getByRole("button", { name: "Review releasing this delivery" }).click();
  const release = page.getByRole("dialog", { name: "Release held outbound delivery" });
  await release.waitFor();
  assert.match(await release.innerText(), /does not already have this file/);
  await accessible(page, "reviewing the release of a held delivery");
  await release.getByRole("button", { name: "Confirm exact decision" }).click();
  await release.waitFor({ state: "hidden" });
  await approvals.getByRole("heading", { name: "Outbound delivery: queued", exact: true }).waitFor();
  await row(config.held_delivery).getByRole("cell", { name: "queued", exact: true }).waitFor();
  summary.held_released = true;

  summary.phase = "again";
  // A delivery whose partner's server is down says so and until when it
  // waits. Its owner makes it due now; nothing is sent from here.
  assert.match(await stateOf(config.waiting_delivery), /^retry \(waits until \d{4}-\d\d-\d\d \d\d:\d\d UTC: the partner.s server could not be reached\)$/);
  await list.getByRole("button", { name: `Inspect delivery ${config.waiting_delivery}` }).click();
  await approvals.getByRole("heading", { name: "Outbound delivery: retry", exact: true }).waitFor();
  await approvals.getByRole("button", { name: "Review trying again now" }).click();
  const again = page.getByRole("dialog", { name: "Try outbound delivery again" });
  await again.waitFor();
  assert.match(await again.innerText(), /was tried 6 times and waits until[\s\S]*the partner cannot get the\s+file twice/);
  await accessible(page, "reviewing another try");
  await again.getByRole("button", { name: "Confirm exact decision" }).click();
  await again.waitFor({ state: "hidden" });
  await page.getByText(`Delivery ${config.waiting_delivery} is due now.`, { exact: false }).waitFor();
  summary.tried_again = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
