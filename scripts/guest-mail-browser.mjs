// Native served-browser proof for emailed guest invitations. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL. The inviter (signed in with a credential file) has
// freightctl email an invitation from the Guests form; the form offers only
// the configured domain. The email goes through the stock relay to its spool,
// where this script reads it as a mail client would and takes the link. The
// guest, in a fresh browser profile with no account, accepts the invitation
// with the passcode the inviter passes on separately, saves the credential
// file and signs in with it.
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
for (const v of [config.tenant, config.partner]) assert.match(v, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
const info = await lstat(config.credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, offered: false, outside_refused: false, mailed: false, passcode_in_email: false, redeemed: false, signed_in: false, accessibility: 0, external_requests: 0 };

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
  await connect(inviter, config.credential);
  await inviter.getByRole("button", { name: "Guests", exact: true }).click();
  const invite = inviter.getByRole("form", { name: "Invite a guest" });
  const email = invite.getByLabel("Email the invitation to (optional)");
  await email.waitFor();
  await invite.getByText("only to addresses at partner.example", { exact: false }).waitFor();
  summary.offered = true;
  await invite.getByLabel("Guest name").fill("Ana at Acme");
  await invite.getByLabel("Folder", { exact: true }).fill("/clients");
  await invite.getByLabel("Account expires after").selectOption({ label: "7 days" });
  await invite.getByLabel("Invitation expires after").selectOption({ label: "1 day" });
  const send = invite.getByRole("button", { name: "Invite guest" });
  await email.fill("eve@other.example");
  await invite.getByText("Use an address at partner.example.").waitFor();
  assert.ok(await send.isDisabled(), "an address outside the domains can be sent");
  summary.outside_refused = true;
  await email.fill("ana@partner.example");
  await accessible(inviter, "invite form offering to email the invitation");
  await send.click();
  await inviter.getByText("emailed the link to ana@partner.example", { exact: false }).waitFor();
  const passcode = (await inviter.getByRole("region", { name: "New guest invitation" }).getByLabel("Invitation passcode").textContent()) ?? "";
  assert.match(passcode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);

  summary.phase = "mail";
  const messages = await mailbox();
  assert.equal(messages.length, 1);
  const prefix = origin.origin + "/#invite=" + config.tenant + "/" + config.partner + "/";
  const at = messages[0].body.indexOf(prefix);
  assert.ok(at >= 0, "the email holds no invitation link to this server");
  const link = messages[0].body.slice(at).split(/\s/)[0];
  assert.match(link.slice(prefix.length), /^[0-9a-f-]{36}\/[0-9a-f]{64}$/);
  summary.passcode_in_email = messages[0].raw.includes(passcode) || messages[0].body.includes(passcode);
  assert.equal(summary.passcode_in_email, false);
  summary.mailed = true;

  summary.phase = "guest";
  const guest = await (await isolated(browser)).newPage();
  await guest.goto(link);
  await guest.getByRole("heading", { name: "Accept a guest invitation" }).waitFor();
  await guest.waitForURL(origin.origin + "/");
  const ask = guest.getByRole("form", { name: "Accept invitation with passcode" });
  await ask.getByLabel("Passcode").fill(passcode);
  await ask.getByRole("button", { name: "Accept invitation" }).click();
  const welcome = guest.getByRole("region", { name: "Your guest credential" });
  await welcome.getByRole("heading", { name: "Welcome, Ana at Acme" }).waitFor();
  const [saved] = await Promise.all([guest.waitForEvent("download"), welcome.getByRole("button", { name: "Download credential file" }).click()]);
  await saved.saveAs(config.guest_credential);
  assert.match((await readFile(config.guest_credential)).toString("latin1"), /^[0-9a-f]{64}\n$/);
  summary.redeemed = true;
  await accessible(guest, "invitation page from the email with the credential");
  await welcome.getByRole("button", { name: "I saved it: go to sign in" }).click();

  summary.phase = "guest-signed-in";
  await guest.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await connect(guest, config.guest_credential);
  summary.signed_in = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
