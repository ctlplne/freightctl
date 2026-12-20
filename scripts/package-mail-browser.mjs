// Native served-browser proof for emailed guest package links. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL as three people: the sender (who has freightctl email
// the link; the form offers only the configured domain), the approver (who
// approves the exact list in their own browser) and the recipient (a fresh
// profile with no account) who opens the link from the email in the stock
// relay's spool, types the passcode the sender passes on separately and
// downloads the exact bytes.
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
for (const c of [config.sender_credential, config.approver_credential]) {
  const info = await lstat(c);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, offered: false, outside_refused: false, mailed: false, passcode_in_email: false, approved: false, downloaded: false, accessibility: 0, external_requests: 0 };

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
async function signIn(browser, credential) {
  const page = await (await isolated(browser)).newPage();
  await page.goto(origin.origin + "/");
  const form = page.locator("form").first();
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await page.getByRole("button", { name: "Guest packages", exact: true }).click();
  return page;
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

  summary.phase = "sender";
  const sender = await signIn(browser, config.sender_credential);
  const panel = sender.getByRole("region", { name: "Guest packages" });
  const propose = panel.getByRole("form", { name: "Propose a guest package" });
  const email = propose.getByLabel("Email the link to (optional)");
  await email.waitFor();
  await propose.getByText("only to addresses at partner.example", { exact: false }).waitFor();
  summary.offered = true;
  await propose.getByLabel("Recipient").fill("Ana at Acme");
  await propose.getByLabel("Approver account ID").fill(config.approver_id);
  await propose.getByLabel("File 1 ID").fill(config.file.id);
  await propose.getByLabel("File 1 saves as").fill(config.file.name);
  await propose.getByLabel("Expires after").selectOption({ label: "1 day" });
  await propose.getByLabel("Downloads allowed per file").fill("1");
  const send = propose.getByRole("button", { name: "Propose package" });
  await email.fill("eve@other.example");
  await propose.getByText("Use an address at partner.example.").waitFor();
  assert.ok(await send.isDisabled(), "an address outside the domains can be sent");
  summary.outside_refused = true;
  await email.fill("ana@partner.example");
  await accessible(sender, "package form offering to email the link");
  await send.click();
  await sender.getByText("its link emailed to ana@partner.example", { exact: false }).waitFor();
  const passcode = (await panel.getByRole("region", { name: "New guest package" }).getByLabel("Package passcode").textContent()) ?? "";
  assert.match(passcode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);

  summary.phase = "mail";
  const messages = await mailbox();
  assert.equal(messages.length, 1);
  const prefix = origin.origin + "/#package=" + config.tenant + "/" + config.partner + "/";
  const at = messages[0].body.indexOf(prefix);
  assert.ok(at >= 0, "the email holds no package link to this server");
  const link = messages[0].body.slice(at).split(/\s/)[0];
  assert.match(link.slice(prefix.length), /^[0-9a-f-]{36}\/[0-9a-f]{64}$/);
  assert.ok(messages[0].body.includes(config.file.name) && messages[0].body.includes(config.file.sha256), "the email does not list the exact file");
  summary.passcode_in_email = messages[0].raw.includes(passcode) || messages[0].body.includes(passcode);
  assert.equal(summary.passcode_in_email, false);
  summary.mailed = true;

  summary.phase = "approver";
  const approver = await signIn(browser, config.approver_credential);
  const review = approver.getByRole("region", { name: "Guest packages" });
  await review.getByRole("button", { name: "Review package for Ana at Acme" }).click();
  const details = review.getByRole("region", { name: "Guest package details" });
  await details.getByRole("button", { name: "Approve this exact list" }).click();
  await approver.getByText("Approved the package for Ana at Acme", { exact: false }).waitFor();
  summary.approved = true;

  summary.phase = "recipient";
  const recipient = await (await isolated(browser)).newPage();
  await recipient.goto(link);
  await recipient.getByRole("heading", { name: "Download a package" }).waitFor();
  await recipient.waitForURL(origin.origin + "/");
  await accessible(recipient, "package page from the email");
  const ask = recipient.getByRole("form", { name: "Open package with passcode" });
  await ask.getByLabel("Passcode").fill(passcode);
  await ask.getByRole("button", { name: "Open package" }).click();
  const list = recipient.getByRole("table", { name: "Files you can download" });
  await list.getByText(config.file.name).waitFor();
  const [download] = await Promise.all([recipient.waitForEvent("download"), list.getByRole("button", { name: "Download " + config.file.name }).click()]);
  const saved = await readFile(await download.path());
  assert.equal(saved.length, config.file.size);
  assert.equal(createHash("sha256").update(saved).digest("hex"), config.file.sha256);
  summary.downloaded = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
