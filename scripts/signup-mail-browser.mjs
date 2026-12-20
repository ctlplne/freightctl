// Native served-browser proof for emailed sign-up passcodes. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL. The inviter (signed in with a credential file) sees
// "Approve and email the passcode" only for a request at a domain this
// server may email, and uses it for Dana. The email reaches the stock
// relay's spool, where this script reads it as Dana's mail client would: it
// holds the passcode and no link. Dana, in a fresh browser profile, opens the
// request link she kept when she asked, types the passcode from the email,
// saves her credential and signs in.
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { lstat, readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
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
{
  const info = await lstat(config.inviter_credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
assert.ok(config.dana_link.startsWith(origin.origin + "/#request=" + config.tenant + "/" + config.partner + "/"), "request link shape");
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, offered: false, outside_not_offered: false, mailed: false, link_in_email: false, redeemed: false, signed_in: false, accessibility: 0, external_requests: 0 };

async function accessible(page, label) {
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}
async function isolated(browser) {
  const context = await browser.newContext({ serviceWorkers: "block", acceptDownloads: true });
  context.setDefaultTimeout(15000);
  await context.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  return context;
}
async function connect(page, credential) {
  const form = page.locator("form").first();
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
}
async function mailbox() {
  const names = (await readdir(config.spool)).filter((n) => n.endsWith(".eml")).sort();
  return Promise.all(names.map(async (n) => {
    const raw = await readFile(join(config.spool, n), "latin1");
    const body = raw.slice(raw.indexOf("\n\n") + 2).replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    return { raw, body: Buffer.from(body, "latin1").toString("utf8") };
  }));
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

  summary.phase = "inviter";
  const inviter = await (await isolated(browser)).newPage();
  await inviter.goto(origin.origin + "/");
  await connect(inviter, config.inviter_credential);
  await inviter.getByRole("button", { name: "Guests", exact: true }).click();
  const signups = inviter.getByRole("region", { name: "Guest sign-up" });
  const requests = signups.getByRole("table", { name: "Requests to your sign-up forms" });
  const mailDana = requests.getByRole("button", { name: "Approve and email the passcode to dana@partner.example" });
  await mailDana.waitFor();
  summary.offered = true;
  // Eve's address is outside the domains this server may email.
  await requests.getByRole("button", { name: "Approve Eve", exact: true }).waitFor();
  assert.equal(await requests.getByRole("button", { name: /^Approve and email the passcode to eve@/ }).count(), 0, "email offered for an outside address");
  summary.outside_not_offered = true;
  await accessible(inviter, "sign-up requests offering to email the passcode");
  await mailDana.click();
  await inviter.getByText("Approved Dana and emailed the passcode to dana@partner.example", { exact: false }).waitFor();

  summary.phase = "mail";
  const messages = await mailbox();
  assert.equal(messages.length, 1);
  const found = /Your passcode is: ([0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5})/.exec(messages[0].body);
  assert.ok(found, "the email holds no passcode");
  summary.link_in_email = messages[0].body.includes("#request=") || messages[0].body.includes("#invite=") || messages[0].raw.includes(config.dana_link.split("/").pop());
  assert.equal(summary.link_in_email, false);
  summary.mailed = true;

  summary.phase = "dana";
  const dana = await (await isolated(browser)).newPage();
  await dana.goto(config.dana_link);
  await dana.getByRole("heading", { name: "Accept a guest invitation" }).waitFor();
  await dana.waitForURL(origin.origin + "/");
  const accept = dana.getByRole("form", { name: "Accept invitation with passcode" });
  await accept.getByLabel("Passcode").fill(found[1]);
  await accept.getByRole("button", { name: "Accept invitation" }).click();
  const welcome = dana.getByRole("region", { name: "Your guest credential" });
  await welcome.getByRole("heading", { name: "Welcome, Dana" }).waitFor();
  const [saved] = await Promise.all([dana.waitForEvent("download"), welcome.getByRole("button", { name: "Download credential file" }).click()]);
  await saved.saveAs(config.dana_credential);
  assert.match((await readFile(config.dana_credential)).toString("latin1"), /^[0-9a-f]{64}\n$/);
  summary.redeemed = true;
  await accessible(dana, "request page with the credential");
  await welcome.getByRole("button", { name: "I saved it: go to sign in" }).click();
  await dana.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await connect(dana, config.dana_credential);
  summary.signed_in = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
