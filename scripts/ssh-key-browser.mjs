// Native served-browser proof for SSH keys. A real Chromium-family browser drives the
// embedded UI served by the real HTTPS API on real PostgreSQL: a partner is stopped
// before a private key leaves the browser, adds two public ones, by file and by
// pasting, and removes one; a manager then sees the other.
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { lstat, readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { request as httpsRequest } from "node:https";

process.umask(0o077);
const require = createRequire(import.meta.url);
const { chromium } = require("../web/node_modules/playwright");
const axe = require("../web/node_modules/axe-core");
const config = JSON.parse(await readFile(process.argv[2], "utf8"));
const origin = new URL(config.origin);
assert.equal(origin.origin, config.origin);
assert.equal(origin.protocol, "https:");
assert.equal(origin.hostname, "127.0.0.1");
for (const credential of [config.credential, config.manager]) {
  const info = await lstat(credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
const certificate = new X509Certificate(Buffer.from(config.certificate_der, "base64"));
const pin = createHash("sha256")
  .update(certificate.publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, private_stopped: false, added: 0, removed: false, managed: false, accessibility: 0, external_requests: 0 };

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
  const sent = [];
  context.on("request", (r) => r.method() === "POST" && sent.push(r.url() + " " + (r.postData() ?? "")));
  async function signIn(credential) {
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
  async function check(page, what) {
    await page.evaluate(axe.source);
    const found = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id + " " + v.nodes.map((n) => n.target).join(" ")));
    assert.deepEqual(found, [], what);
    summary.accessibility++;
  }
  const page = await signIn(config.credential);
  await page.getByRole("button", { name: "Sign-in security", exact: true }).click();
  const section = page.getByRole("region", { name: "SFTP access" });
  await section.getByText("No keys yet, so you cannot sign in over SFTP.").waitFor();
  await section.getByText(config.username, { exact: true }).waitFor();

  summary.phase = "private";
  const add = section.getByRole("form", { name: "Add a key to SFTP access" }),
    button = add.getByRole("button", { name: "Add key" }),
    text = add.getByRole("textbox", { name: /^Public key/ }),
    name = add.getByRole("textbox", { name: /^Name/ });
  const secret = await readFile(config.laptop, "utf8");
  await add.getByLabel("or choose the file").setInputFiles(config.laptop);
  await add.getByText(/^That is the private half/).waitFor();
  assert.equal(await text.inputValue(), "", "the private key is on the page");
  assert.ok(await button.isDisabled(), "a private key could be sent");
  assert.ok(!sent.some((s) => s.includes(secret.split("\n")[1])), "the private key left the browser");
  summary.private_stopped = true;

  summary.phase = "add";
  await add.getByLabel("or choose the file").setInputFiles(config.laptop + ".pub");
  assert.equal(await name.inputValue(), "anna@laptop");
  await button.click();
  await page.getByText("anna@laptop can sign in over SFTP from now on.").waitFor();
  summary.added++;
  await text.fill("my key");
  await add.getByText(/^That is not an SSH public key/).waitFor();
  assert.ok(await button.isDisabled(), "words could be sent as a key");
  await text.fill(await readFile(config.server + ".putty", "utf8"));
  await name.fill("Backup server");
  // Let PostgreSQL commit the second registration, then lose its HTTPS
  // reply. Serve the retry normally and compare the two event receipts.
  summary.phase = "lost reply";
  const endpoint = origin.origin + "/v1/tenants/" + config.tenant + "/partners/" + config.partner + "/ssh-keys";
  let first, operation;
  await page.route(endpoint, async (route) => {
    const request = route.request();
    assert.equal(request.method(), "POST");
    const headers = await request.allHeaders();
    operation = headers["idempotency-key"];
    assert.match(operation, /^[A-Za-z0-9._:-]{1,128}$/);
    first = await new Promise((resolve, reject) => {
      const outgoing = httpsRequest(endpoint, { method: "POST", headers, ca: certificate.toString(), rejectUnauthorized: true }, (response) => {
        const chunks = [];
        let length = 0;
        response.on("data", (chunk) => {
          length += chunk.length;
          if (length > 4096) response.destroy(new Error("oversized key receipt"));
          else chunks.push(chunk);
        });
        response.on("error", reject);
        response.on("end", () => resolve({ status: response.statusCode, body: Buffer.concat(chunks) }));
      });
      outgoing.on("error", reject);
      outgoing.end(request.postDataBuffer());
    });
    await route.abort("failed");
  }, { times: 1 });
  const lost = page.waitForEvent("requestfailed", (r) => r.url() === endpoint);
  await button.click();
  await lost;
  assert.equal(first.status, 201);
  const original = JSON.parse(first.body.toString("utf8"));
  assert.equal(original.replayed, false);
  const retry = page.waitForResponse((r) => r.url() === endpoint && r.request().method() === "POST");
  await button.click();
  const answer = await retry;
  assert.equal(answer.status(), 200);
  assert.equal(answer.request().headers()["idempotency-key"], operation);
  assert.deepEqual(await answer.json(), { ...original, replayed: true });
  await page.getByText(/^The server already recorded Backup server/).waitFor();
  summary.recovered = true;
  summary.added++;
  const table = section.getByRole("table", { name: "SFTP access, registered" });
  await table.getByRole("cell", { name: "Backup server", exact: true }).waitFor();
  assert.equal(await table.getByRole("row").count(), 3);
  await check(page, "SFTP access");

  summary.phase = "remove";
  await table.getByRole("button", { name: "Remove anna@laptop" }).click();
  const sure = section.getByRole("group", { name: "Confirm removing the key" });
  await sure.getByRole("button", { name: "Keep it" }).click();
  await table.getByRole("button", { name: "Remove anna@laptop" }).click();
  await sure.getByRole("button", { name: "Remove the key" }).click();
  await page.getByText("anna@laptop can no longer sign in.").waitFor();
  await table.getByRole("cell", { name: "anna@laptop", exact: true }).waitFor({ state: "detached" });
  summary.removed = true;
  await page.close();
  await context.clearCookies();

  summary.phase = "manager";
  const manager = await signIn(config.manager);
  await manager.getByRole("button", { name: "Accounts", exact: true }).click();
  await manager.getByRole("button", { name: /Acme Supplier/ }).first().click();
  const theirs = manager.getByRole("region", { name: "SSH keys of Acme Supplier" });
  await theirs.getByRole("cell", { name: "Backup server", exact: true }).waitFor();
  summary.managed = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
