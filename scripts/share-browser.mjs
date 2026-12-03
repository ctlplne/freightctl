// Native served-browser proof for share links. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL, as two different people: the creator (signed in with a
// credential file) and the recipient (a fresh browser profile with no account,
// opening the link). The recipient's file arrives as a native download and
// Node's own SHA-256 checks it against the revision the creator shared.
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
for (const v of [config.tenant, config.partner, config.file_id]) assert.match(v, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
assert.match(config.file_sha256, /^[0-9a-f]{64}$/);
const info = await lstat(config.credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, downloads: 0, refusals: [], secret_left_address_bar: false, accessibility: 0, external_requests: 0 };

async function accessible(page, label) {
  // Evaluated through the DevTools protocol, not an inline script, so the
  // page keeps its strict script-src 'self' policy.
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}
async function isolated(browser) {
  const context = await browser.newContext({ serviceWorkers: "block", acceptDownloads: true });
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

  summary.phase = "creator";
  const creator = await (await isolated(browser)).newPage();
  await creator.goto(origin.origin + "/");
  const form = creator.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(config.credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await creator.getByRole("button", { name: "Share links" }).click();
  const panel = creator.getByRole("region", { name: "Share links" });
  await panel.getByText("No share links yet.").waitFor();
  const create = panel.getByRole("form", { name: "Create a share link" });
  await create.getByLabel("File ID").fill(config.file_id);
  await create.getByLabel("Save as").fill("q4-manifest.bin");
  await create.getByLabel("Recipient").fill("Acme receiving desk");
  await create.getByLabel("Expires after").selectOption({ label: "1 day" });
  await create.getByLabel("Downloads allowed").fill("2");
  await create.getByRole("button", { name: "Create link" }).click();
  const fresh = panel.getByRole("region", { name: "New share link" });
  const link = (await fresh.getByLabel("Share link").textContent()) ?? "";
  const passcode = (await fresh.getByLabel("Share passcode").textContent()) ?? "";
  assert.ok(link.startsWith(origin.origin + "/#share=" + config.tenant + "/" + config.partner + "/"));
  assert.match(passcode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  await panel.getByRole("table", { name: "Your share links" }).getByText("Acme receiving desk").waitFor();
  await accessible(creator, "creator panel with a new link");

  summary.phase = "recipient";
  const recipientContext = await isolated(browser);
  const recipient = await recipientContext.newPage();
  await recipient.goto(link);
  await recipient.getByRole("heading", { name: "Download a shared file" }).waitFor();
  // The secret leaves the address bar and history as soon as the page reads it.
  await recipient.waitForURL(origin.origin + "/");
  summary.secret_left_address_bar = !recipient.url().includes("#share=");
  assert.ok(summary.secret_left_address_bar);
  await accessible(recipient, "recipient page");
  const ask = recipient.getByRole("form", { name: "Download with passcode" });
  await ask.getByLabel("Passcode").fill("ZZZZZ-ZZZZZ");
  await ask.getByRole("button", { name: "Download" }).click();
  await recipient.getByRole("alert").getByText("That passcode was not accepted", { exact: false }).waitFor();
  summary.refusals.push("share_passcode_rejected");
  // People type it loosely: lower case, a space instead of the dash.
  await ask.getByLabel("Passcode").fill(passcode.toLowerCase().replace("-", " "));
  const [download] = await Promise.all([recipient.waitForEvent("download"), ask.getByRole("button", { name: "Download" }).click()]);
  assert.equal(download.suggestedFilename(), "q4-manifest.bin");
  const saved = await readFile(await download.path());
  assert.equal(saved.length, config.file_size);
  assert.equal(createHash("sha256").update(saved).digest("hex"), config.file_sha256);
  summary.downloads++;
  await recipient.getByRole("status", { name: "Download started" }).getByText("Downloads left on this link: 1.").waitFor();
  assert.equal(await recipient.getByLabel("Expected SHA-256").textContent(), config.file_sha256);
  await accessible(recipient, "recipient after download");

  summary.phase = "creator-review";
  const details = panel.getByRole("button", { name: "Details for Acme receiving desk" });
  const attempts = panel.getByRole("list", { name: "Download attempts" });
  // The server records the outcome after the last byte; look until it shows.
  for (let i = 0; ; i++) {
    await details.click();
    if (await attempts.getByText("Completed", { exact: false }).count()) break;
    assert.ok(i < 20, "completed retrieval not shown");
    await creator.waitForTimeout(250);
  }
  await panel.getByRole("button", { name: "Recall link for Acme receiving desk" }).click();
  await creator.getByText("Recalled the link for Acme receiving desk", { exact: false }).waitFor();
  await panel.getByRole("table", { name: "Your share links" }).getByText("Recalled").waitFor();
  await accessible(creator, "creator panel after recall");

  summary.phase = "after-recall";
  await ask.getByLabel("Passcode").fill(passcode);
  await ask.getByRole("button", { name: "Download" }).click();
  await recipient.getByRole("alert").getByText("The sender recalled this link.").waitFor();
  summary.refusals.push("share_recalled");
  assert.equal((await recipientContext.cookies(origin.origin)).filter((c) => c.name === "__Host-freightctl-session").length, 0, "the recipient never signed in");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
