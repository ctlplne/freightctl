// Native served-browser audit history on real HTTPS and PostgreSQL.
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
assert.equal(config.ids.length, 3);
for (const path of [config.auditor_credential, config.ordinary_credential]) {
  const info = await lstat(path);
  assert.ok(info.isFile() && !info.isSymbolicLink());
  assert.equal(info.mode & 0o077, 0);
  assert.equal(info.size, 64);
}
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", pages: 0, ids: [], ordinary_denied: false, private_omitted: false, external_requests: 0, accessibility: 0 };

async function accessible(page) {
  await page.evaluate(axe.source);
  const violations = await page.evaluate(async () => (await window.axe.run(document, {
    runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] },
  })).violations.map((v) => v.id));
  assert.deepEqual(violations, []);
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

  summary.phase = "ordinary-role";
  const ordinary = await signIn(config.ordinary_credential);
  assert.equal(await ordinary.getByRole("button", { name: "Audit history", exact: true }).count(), 0);
  summary.ordinary_denied = true;

  summary.phase = "auditor-role";
  const auditor = await signIn(config.auditor_credential);
  const historyURL = origin.origin + `/v1/tenants/${config.tenant}/partners/${config.partner}/audit/history/search`;
  let requests = 0;
  auditor.on("request", (r) => {
    if (r.url() === historyURL && r.method() === "POST") requests++;
  });
  await auditor.getByRole("button", { name: "Audit history", exact: true }).click();
  const region = auditor.getByRole("region", { name: "Operator audit history", exact: true });
  await region.getByLabel("File or resource ID (optional)", { exact: true }).fill(config.resource);
  await region.getByLabel("Event type (optional)", { exact: true }).fill("AuditBrowserProof");
  await region.getByLabel("Actions per page", { exact: true }).selectOption("1");
  assert.equal(requests, 0);
  const table = region.getByRole("table", { name: "Recorded action metadata", exact: true });
  for (let index = 0; index < 3; index++) {
    summary.phase = `page-${index + 1}`;
    const response = auditor.waitForResponse((r) => r.url() === historyURL && r.request().method() === "POST");
    await region.getByRole("button", { name: index === 0 ? "Search recorded actions" : "Next action page", exact: true }).click();
    const result = await response;
    assert.equal(result.status(), 200);
    const raw = await result.text();
    assert.ok(!raw.includes("SECRET-AUDIT-BROWSER-PAYLOAD"));
    const page = JSON.parse(raw);
    assert.equal(page.payloads, "omitted");
    assert.equal(page.tenant_id, config.tenant);
    assert.equal(page.partner_id, config.partner);
    assert.equal(page.events.length, 1);
    const event = page.events[0];
    assert.deepEqual(Object.keys(event).sort(), ["actor_id", "event_id", "kind", "recorded_at", "resource_id"]);
    assert.equal(event.kind, "AuditBrowserProof");
    assert.equal(event.resource_id, config.resource);
    assert.ok(config.ids.includes(event.event_id));
    assert.ok(!summary.ids.includes(event.event_id));
    summary.ids.push(event.event_id);
    summary.pages++;
    await table.waitFor();
    assert.ok((await table.innerText()).includes(event.event_id));
    assert.ok(!(await auditor.locator("body").innerText()).includes("SECRET-AUDIT-BROWSER-PAYLOAD"));
    if (index < 2) assert.ok(page.next);
    else assert.equal(page.next, undefined);
    if (index === 0 || index === 2) await accessible(auditor);
  }
  assert.equal(requests, 3);
  assert.equal(await region.getByRole("button", { name: "Next action page", exact: true }).count(), 0);
  assert.equal(summary.external_requests, 0);
  summary.private_omitted = true;
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
