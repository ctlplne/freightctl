// Native served-browser proof for emailed share links. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL. The creator (signed in with a credential file) asks
// freightctl to email a link; the form offers only the configured domain. The
// email goes through the stock relay to its spool, where this script reads
// it as a mail client would (quoted-printable decoded), takes the link from
// it, and opens it as the recipient: a fresh browser profile with no account
// that types the passcode the creator passes on separately. Node's own
// SHA-256 checks the native download against the shared revision.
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
for (const v of [config.tenant, config.partner, config.file_id]) assert.match(v, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
assert.match(config.file_sha256, /^[0-9a-f]{64}$/);
const info = await lstat(config.credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, offered: false, outside_refused: false, mailed: false, downloaded: false, passcode_in_email: false, accessibility: 0, external_requests: 0 };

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
// The relay's spool holds each accepted message as an .eml file. Decode the
// quoted-printable body the way a mail client does.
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

  summary.phase = "creator";
  const creator = await (await isolated(browser)).newPage();
  await creator.goto(origin.origin + "/");
  const signIn = creator.locator("form").first();
  await signIn.getByLabel("Tenant ID").fill(config.tenant);
  await signIn.getByLabel("Partner ID").fill(config.partner);
  await signIn.getByLabel("Account credential file").setInputFiles(config.credential);
  await signIn.getByRole("button", { name: "Connect" }).click();
  await creator.getByRole("button", { name: "Share links" }).click();
  const panel = creator.getByRole("region", { name: "Share links" });
  const create = panel.getByRole("form", { name: "Create a share link" });
  const email = create.getByLabel("Email the link to (optional)");
  await email.waitFor();
  await panel.getByText("only to addresses at partner.example", { exact: false }).waitFor();
  summary.offered = true;
  await create.getByLabel("File ID").fill(config.file_id);
  await create.getByLabel("Save as").fill("manifest.bin");
  await create.getByLabel("Recipient").fill("Ana at Acme");
  await create.getByLabel("Expires after").selectOption({ label: "1 day" });
  await create.getByLabel("Downloads allowed").fill("2");
  const send = create.getByRole("button", { name: "Create link" });
  await email.fill("eve@other.example");
  await panel.getByText("Use an address at partner.example.").waitFor();
  assert.ok(await send.isDisabled(), "an address outside the domains can be sent");
  summary.outside_refused = true;
  await email.fill("ana@partner.example");
  await accessible(creator, "share form offering to email the link");
  await send.click();
  await creator.getByText("Link created and emailed to ana@partner.example", { exact: false }).waitFor();
  const passcode = (await panel.getByRole("region", { name: "New share link" }).getByLabel("Share passcode").textContent()) ?? "";
  assert.match(passcode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  await panel.getByRole("table", { name: "Your share links" }).getByText("emailed to ana@partner.example", { exact: false }).waitFor();

  summary.phase = "mail";
  const messages = await mailbox();
  assert.equal(messages.length, 1);
  const prefix = origin.origin + "/#share=" + config.tenant + "/" + config.partner + "/";
  const at = messages[0].body.indexOf(prefix);
  assert.ok(at >= 0, "the email holds no link to this server");
  const link = messages[0].body.slice(at).split(/\s/)[0];
  assert.match(link.slice(prefix.length), /^[0-9a-f-]{36}\/[0-9a-f]{64}$/);
  summary.passcode_in_email = messages[0].raw.includes(passcode) || messages[0].body.includes(passcode);
  assert.equal(summary.passcode_in_email, false);
  summary.mailed = true;

  summary.phase = "recipient";
  const recipient = await (await isolated(browser)).newPage();
  await recipient.goto(link);
  await recipient.getByRole("heading", { name: "Download a shared file" }).waitFor();
  await recipient.waitForURL(origin.origin + "/");
  await accessible(recipient, "recipient page from the email");
  const ask = recipient.getByRole("form", { name: "Download with passcode" });
  await ask.getByLabel("Passcode").fill(passcode);
  const [download] = await Promise.all([recipient.waitForEvent("download"), ask.getByRole("button", { name: "Download" }).click()]);
  assert.equal(download.suggestedFilename(), "manifest.bin");
  const saved = await readFile(await download.path());
  assert.equal(saved.length, config.file_size);
  assert.equal(createHash("sha256").update(saved).digest("hex"), config.file_sha256);
  summary.downloaded = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
