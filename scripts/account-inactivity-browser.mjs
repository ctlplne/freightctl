// Native served-browser proof for the account inactivity rule. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS
// API on real PostgreSQL: a rule that stops two unused accounts is shown in
// words, one account is reactivated, a preview warns before a shorter rule
// is saved, a longer one is saved, and the rule is turned off.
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
const summary = { phase: "launch", browser: "", node: process.version, rule_shown: false, reactivated: false, previewed: false, saved: false, turned_off: false, address_set: false, notices_changed: false, own_address_set: false, accessibility: 0, external_requests: 0 };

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
  const table = page.getByRole("table").filter({ has: page.locator("caption", { hasText: "Accounts in this partner" }) });
  const row = (label) => table.locator("tr", { has: page.getByRole("button", { name: `Review ${label}`, exact: true }) });
  const panel = page.getByRole("region", { name: "Unused accounts" });
  const notice = (text) => page.getByRole("status").filter({ hasText: text });

  summary.phase = "rule";
  await panel.getByText("On since ", { exact: false }).waitFor();
  assert.match(await panel.getByRole("status").innerText(), /an account unused for 30 days stops working until a manager reactivates it\. Account managers are never stopped\. 3 accounts are stopped now\.$/);
  await row("Worker").getByText("Last used 40 days ago", { exact: false }).waitFor();
  assert.match(await row("Worker").locator("small").innerText(), /^Last used 40 days ago · Stopped on \d{4}-\d{2}-\d{2}$/);
  assert.equal(await row("Worker").locator("td").nth(2).innerText(), "inactive");
  assert.equal(await row("Dormant").locator("td").nth(2).innerText(), "inactive");
  await page.evaluate(axe.source);
  const a = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(a, [], "inactivity rule accessibility");
  summary.accessibility++;
  summary.rule_shown = true;

  summary.phase = "reactivate";
  await row("Worker").getByRole("button", { name: "Reactivate Worker" }).click();
  await notice("Worker can sign in again.").waitFor();
  await row("Worker").getByText("Last used today", { exact: false }).waitFor();
  assert.match(await row("Worker").locator("small").innerText(), /^Last used today · Stops on \d{4}-\d{2}-\d{2} unless used$/);
  assert.equal(await row("Worker").locator("td").nth(2).innerText(), "active");
  await panel.getByText("2 accounts are stopped now.", { exact: false }).waitFor();
  assert.equal(await row("Dormant").getByRole("button", { name: "Reactivate Dormant" }).count(), 1);
  summary.reactivated = true;

  // Several at once: Idle, still stopped, and Worker, no longer stopped.
  summary.phase = "bulk-reactivate";
  await table.getByRole("checkbox", { name: "Select Idle", exact: true }).check();
  await table.getByRole("checkbox", { name: "Select Worker", exact: true }).check();
  const selection = page.getByRole("region", { name: "Selected accounts" });
  await selection.getByRole("button", { name: "Reactivate…" }).click();
  const confirm = selection.getByRole("group", { name: "Reactivate 2 accounts" });
  await confirm.getByText("Accounts that are not stopped are left as they are.", { exact: false }).waitFor();
  await confirm.getByRole("button", { name: "Reactivate 1 stopped account" }).click();
  // Every selected account handled: the selection clears, as after a bulk
  // revoke, and the notice counts what was done and what was left.
  await notice("Reactivate: 1 of 1 stopped account done (1 not stopped, left as they are).").waitFor();
  await selection.waitFor({ state: "detached" });
  await panel.getByText("1 account is stopped now.", { exact: false }).waitFor();
  await row("Idle").locator("td").nth(2).filter({ hasText: /^active$/ }).waitFor();
  assert.equal(await row("Worker").locator("td").nth(2).innerText(), "active");
  summary.bulk_reactivated = true;

  summary.phase = "preview";
  const days = panel.getByLabel("Stop accounts unused for (days)");
  await days.fill("7");
  await panel.getByText("Saving 7 days stops 1 account at once.").waitFor();
  await days.fill("6");
  await panel.getByText("Enter a number of days from 7 to 3650.").waitFor();
  assert.equal(await panel.getByRole("button", { name: "Save days" }).isDisabled(), true);
  summary.previewed = true;

  summary.phase = "save";
  await days.fill("60");
  await panel.getByText("Saving 60 days stops no account at once.").waitFor();
  await panel.getByRole("button", { name: "Save days" }).click();
  await notice("Inactivity rule saved: 60 days.").waitFor();
  await panel.getByText("an account unused for 60 days", { exact: false }).waitFor();
  await panel.getByText("No account is stopped now.", { exact: false }).waitFor();
  await row("Dormant").locator("td").nth(2).filter({ hasText: /^active$/ }).waitFor();
  summary.saved = true;

  // Where Worker's stop notice goes, set by its manager from its review.
  summary.phase = "address";
  await row("Worker").getByRole("button", { name: "Review Worker", exact: true }).click();
  const address = page.getByRole("region", { name: "Stop notice address for Worker" });
  const field = address.getByLabel("Notice address");
  await field.and(page.locator(":enabled")).waitFor();
  assert.equal(await field.inputValue(), "");
  await field.fill("worker@partner.example");
  await address.getByRole("button", { name: "Save address" }).click();
  await address.getByRole("status").filter({ hasText: "Stop notices for Worker go to worker@partner.example." }).waitFor();
  await address.getByRole("button", { name: "Remove address" }).waitFor();
  summary.address_set = true;

  // Mailing notices: on for 14 days through the operator's relay, off, and
  // on again for 7 days with the relay the form kept.
  summary.phase = "notices";
  const mail = panel.getByRole("region", { name: "Mail stop notices" });
  await mail.getByText("Off. Turn them on", { exact: false }).waitFor();
  await mail.getByLabel("Days ahead").selectOption("14");
  await mail.getByLabel("Relay address and port").fill("127.0.0.1:2525");
  await mail.getByLabel("Name on the relay's certificate").fill("relay.corp.example");
  await mail.getByLabel("CA file on the freightctl server").fill("/etc/freightctl/relay-ca.pem");
  await mail.getByLabel("SHA-256 of the CA file").fill("C".repeat(64));
  await mail.getByLabel("From address").fill("freightctl@corp.example");
  assert.equal(await mail.getByLabel("Password file on the freightctl server").count(), 0);
  await page.evaluate(axe.source);
  const b = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(b, [], "notice address and settings accessibility");
  summary.accessibility++;
  await mail.getByRole("button", { name: "Turn stop notices on" }).click();
  await notice("Stop notices are mailed 14 days before an account stops.").waitFor();
  await mail.getByText("On: an account with a notice address is mailed 14 days before it stops, from freightctl@corp.example through 127.0.0.1:2525.").waitFor();
  await mail.getByRole("button", { name: "Turn stop notices off" }).click();
  await notice("Stop notices are off.").waitFor();
  await mail.getByLabel("Days ahead").selectOption("7");
  assert.equal(await mail.getByLabel("Relay address and port").inputValue(), "127.0.0.1:2525");
  await mail.getByRole("button", { name: "Turn stop notices on" }).click();
  await notice("Stop notices are mailed 7 days before an account stops.").waitFor();
  await mail.getByText("is mailed 7 days before it stops", { exact: false }).waitFor();
  summary.notices_changed = true;

  summary.phase = "off";
  await panel.getByRole("button", { name: "Turn off" }).click();
  await notice("Inactivity rule turned off.").waitFor();
  await panel.getByText("Off: accounts are never stopped for being unused.").waitFor();
  await panel.getByRole("button", { name: "Turn on" }).waitFor();
  summary.turned_off = true;

  // How long links outlast their creator's sign-in: on for a week, longer,
  // and off again.
  summary.phase = "links";
  const links = page.getByRole("region", { name: "Links after sign-in" });
  await links.getByText("Off: what somebody hands out", { exact: false }).waitFor();
  const grace = links.getByLabel("Keep them working after a sign-in for (days)");
  await grace.fill("91");
  await links.getByText("Enter a number of days from 1 to 90.").waitFor();
  assert.equal(await links.getByRole("button", { name: "Turn on" }).isDisabled(), true);
  await grace.fill("7");
  await links.getByRole("button", { name: "Turn on" }).click();
  await notice("Link rule saved: 7 days.").waitFor();
  await links.getByText("On: it keeps working until 7 days after their latest sign-in.", { exact: false }).waitFor();
  await page.evaluate(axe.source);
  const l = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(l, [], "link rule accessibility");
  summary.accessibility++;
  await grace.fill("1");
  await links.getByRole("button", { name: "Save days" }).click();
  await links.getByText("On: it keeps working until 1 day after their latest sign-in.", { exact: false }).waitFor();
  await links.getByRole("button", { name: "Turn off" }).click();
  await notice("Link rule turned off.").waitFor();
  await links.getByText("Off: what somebody hands out", { exact: false }).waitFor();
  summary.links_ruled = true;

  // A stricter rule for one group: the Contractors group gets 14 days.
  summary.phase = "group";
  await page.getByRole("button", { name: "Edit Contractors", exact: true }).click();
  const group = page.getByRole("region", { name: "Unused accounts in Contractors" });
  await group.getByText("Off: this group's members follow the partner's rule only.").waitFor();
  const groupDays = group.getByLabel("Stop members unused for (days)");
  await groupDays.fill("14");
  await group.getByText("Turning the rule on stops no account at once: each gets 14 days from now.").waitFor();
  await group.getByRole("button", { name: "Turn on for this group" }).click();
  await notice("The unused-accounts rule of Contractors is saved: 14 days.").waitFor();
  await group.getByText("a member unused for 14 days stops working, even if the partner's rule allows longer", { exact: false }).waitFor();
  await page.evaluate(axe.source);
  const g = await page.evaluate(async () =>
    (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`),
  );
  assert.deepEqual(g, [], "group inactivity rule accessibility");
  summary.accessibility++;
  summary.group_rule_saved = true;

  // The manager's own address, from Sign-in security.
  summary.phase = "own";
  await page.getByRole("button", { name: "Sign-in security", exact: true }).click();
  const own = page.getByRole("region", { name: "Where your stop notice goes" });
  const mine = own.getByLabel("Notice address");
  await mine.and(page.locator(":enabled")).waitFor();
  await mine.fill("manager@partner.example");
  await own.getByRole("button", { name: "Save address" }).click();
  await own.getByRole("status").filter({ hasText: "Your stop notice goes to manager@partner.example." }).waitFor();
  summary.own_address_set = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
