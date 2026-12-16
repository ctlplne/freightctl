// Native served-browser proof for the file notifications view. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL, as the subscribing account: it reads the doorbell on
// /inbox, opens its details (one delivered and one refused notification, in
// words that do not overclaim), and revokes it after confirming. The Go test
// then reads the database to confirm the screen told the truth.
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
for (const v of [config.tenant, config.partner, config.subscription_id]) assert.match(v, uuid);
const info = await lstat(config.credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, listed: false, delivered: 0, failed: 0, revoked: false, accessibility: 0, external_requests: 0 };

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
  context.setDefaultTimeout(15000);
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
  await form.getByLabel("Account credential file").setInputFiles(config.credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("button", { name: "File notifications" }).click();

  summary.phase = "list";
  const panel = page.getByRole("region", { name: "File notifications" });
  const table = panel.getByRole("table", { name: "Your notification subscriptions" });
  const row = table.getByRole("row").filter({ hasText: "/inbox" });
  await row.getByText("names matching \\.csv$", { exact: false }).waitFor();
  await row.getByText("https://hooks.partner.example/hooks/files at 10.0.0.7:8443").waitFor();
  await row.getByText("Active").waitFor();
  // The page never asks for server file paths: no way to add a destination.
  assert.equal(await panel.getByRole("textbox").count(), 0);
  summary.listed = true;
  await accessible(page, "notification list");

  summary.phase = "details";
  await row.getByRole("button", { name: "Details for /inbox" }).click();
  const detail = panel.getByRole("region", { name: "Notification details" });
  const outcomes = detail.getByRole("list", { name: "Notifications by outcome" });
  await outcomes.getByText("Delivered: the receiver answered 2xx: 1").waitFor();
  await outcomes.getByText("Failed: refused by the receiver or no answer after 8 tries: 1").waitFor();
  const latest = detail.getByRole("list", { name: "Latest notifications" });
  await latest.getByRole("listitem").filter({ hasText: "/inbox/a.csv" }).getByText("last answer 204", { exact: false }).waitFor();
  await latest.getByRole("listitem").filter({ hasText: "/inbox/b.csv" }).getByText("last answer 400", { exact: false }).waitFor();
  await detail.getByText("it does not mean the receiver fetched or processed the file", { exact: false }).waitFor();
  summary.delivered = 1;
  summary.failed = 1;
  await accessible(page, "notification details");

  summary.phase = "revoke";
  await row.getByRole("button", { name: "Revoke notifications for /inbox" }).click();
  await row.getByRole("button", { name: "Confirm revoking notifications for /inbox" }).click();
  await panel.getByText("No notification subscriptions.").waitFor({ state: "detached" }).catch(() => {});
  await page.getByText("Revoked the notifications for /inbox", { exact: false }).waitFor();
  await table.getByRole("row").filter({ hasText: "/inbox" }).getByText("Revoked").waitFor();
  assert.equal(await table.getByRole("button", { name: "Revoke notifications for /inbox" }).count(), 0);
  await accessible(page, "revoked notification");
  summary.revoked = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} catch (e) {
  console.error((await page?.locator("main, body").first().innerText().catch(() => "")) ?? "");
  throw e;
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
