// Native browser proof for the reviewed, contracted AS2 replay decision.
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { request as httpsRequest } from "node:https";
import path from "node:path";

process.umask(0o077);
const require = createRequire(import.meta.url);
const { chromium } = require("../web/node_modules/playwright");
const config = JSON.parse(await readFile(process.argv[2], "utf8"));
const certificate = await readFile(config.certificate);
const spki = createHash("sha256")
  .update(new X509Certificate(certificate).publicKey.export({ format: "der", type: "spki" }))
  .digest("base64");
const browser = await chromium.launch({
  headless: true,
  chromiumSandbox: true,
  ...(process.env.FREIGHTCTL_BROWSER_CHANNEL === "chrome" ? { channel: "chrome" } : {}),
  ...(process.env.FREIGHTCTL_BROWSER_EXECUTABLE ? { executablePath: process.env.FREIGHTCTL_BROWSER_EXECUTABLE } : {}),
  args: [
    "--ignore-certificate-errors-spki-list=" + spki,
    "--disable-background-networking",
    "--disable-component-update",
    "--renderer-process-limit=1",
    "--js-flags=--max-old-space-size=128",
  ],
});
try {
  const context = await browser.newContext({ viewport: { width: 1320, height: 950 } });
  const page = await context.newPage();
  page.setDefaultTimeout(15000);
  const errors = [], egress = [], requests = [];
  page.on("pageerror", e => errors.push(e.message));
  page.on("request", request => {
    if (!request.url().startsWith(config.url + "/")) egress.push(new URL(request.url()).origin);
  });
  await page.goto(config.url);
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await page.getByLabel("Tenant ID", { exact: true }).fill(config.tenant);
  await page.getByLabel("Partner ID", { exact: true }).fill(config.partner);
  await page.getByLabel("Account credential file", { exact: true }).setInputFiles(config.token);
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await page.getByRole("button", { name: "Approvals", exact: true }).click();
  const region = page.getByRole("region", { name: "Outbound dispatch approvals" });
  await region.getByLabel("Outbound delivery ID", { exact: true }).fill(config.delivery_id);
  await region.getByRole("button", { name: "Inspect outbound delivery", exact: true }).click();
  await region.getByRole("heading", { name: "Outbound delivery: ambiguous", exact: true }).waitFor();
  await region.getByRole("button", { name: "Review contracted AS2 replay", exact: true }).click();
  const dialog = page.locator("dialog[open]");
  await dialog.getByRole("heading", { name: "Queue contracted AS2 replay", exact: true }).waitFor();
  const terms = await dialog.innerText();
  assert.ok(terms.includes(config.delivery_id));
  assert.ok(terms.includes(config.definition_hash));
  assert.ok(terms.includes("receiver may already hold the file"));
  assert.ok(!terms.includes(config.private_directory));
  await page.evaluate(await readFile(path.join(config.root, "web/node_modules/axe-core/axe.min.js"), "utf8"));
  const accessibility = await page.evaluate(async () => {
    const result = await window.axe.run(document, {
      runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] },
    });
    return result.violations.map(v => v.id);
  });
  assert.deepEqual(accessibility, []);
  const target = `${config.url}/v1/tenants/${config.tenant}/partners/${config.partner}/outbound-deliveries/${config.delivery_id}/retry`;
  await page.route(target, async route => {
    const request = route.request();
    const body = request.postDataJSON();
    assert.deepEqual(body, { definition_hash: config.definition_hash, expected_revision: config.expected_revision });
    const key = request.headers()["idempotency-key"];
    assert.match(key, /^[A-Za-z0-9._:-]{1,128}$/);
    const response = await new Promise((resolve, reject) => {
      const outbound = httpsRequest(target, {
        method: request.method(), headers: request.headers(), ca: certificate,
        rejectUnauthorized: true,
      }, incoming => {
        const chunks = [];
        let size = 0;
        incoming.on("data", chunk => {
          size += chunk.length;
          if (size > 4096) incoming.destroy(new Error("AS2 browser answer exceeded 4 KiB"));
          else chunks.push(chunk);
        });
        incoming.on("error", reject);
        incoming.on("end", () => resolve({ status: incoming.statusCode, body: Buffer.concat(chunks) }));
      });
      outbound.on("error", reject);
      outbound.end(request.postDataBuffer());
    });
    assert.equal(response.status, 200);
    const answer = JSON.parse(response.body.toString("utf8"));
    assert.equal(answer.id, config.delivery_id);
    assert.equal(answer.state, "retry");
    assert.equal(answer.revision, config.expected_revision + 1);
    requests.push({ key, body, replayed: answer.replayed });
    if (requests.length === 1) await route.abort("failed");
    else await route.fulfill({ status: response.status, contentType: "application/json", body: response.body });
  });
  const confirm = () => dialog.getByRole("button", { name: "Confirm exact decision", exact: true }).click();
  await confirm();
  await region.getByText(/Not confirmed\. Retry with the same key/).waitFor();
  await confirm();
  await dialog.waitFor({ state: "hidden" });
  assert.equal(requests.length, 2);
  assert.equal(requests[0].key, requests[1].key);
  assert.deepEqual(requests[0].body, requests[1].body);
  assert.deepEqual(requests.map(r => r.replayed), [false, true]);
  await region.getByRole("heading", { name: "Outbound delivery: retry", exact: true }).waitFor();
  assert.deepEqual(errors, []);
  assert.deepEqual(egress, []);
  await writeFile(config.output, JSON.stringify({ state: "passed", delivery_id: config.delivery_id,
    revision: config.expected_revision + 1, request_key: requests[0].key,
    lost_reply_recovered: true, accessibility_violations: accessibility.length,
    external_egress: egress.length, page_errors: errors.length }) + "\n", { mode: 0o600, flag: "wx" });
} catch (error) {
  console.error(String(error?.message || error).split("\n")[0]);
  process.exitCode = 1;
} finally {
  await browser.close();
}
