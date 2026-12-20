// Native served-browser proof for emailed secure form links. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL as two people in separate profiles: the form owner, who
// has freightctl email the link (the panel offers only the configured domain
// and keeps Publish off for any other), and a submitter with no account who
// opens the link from the email in the stock relay's spool, types the
// passcode the owner passes on separately and sends one file.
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
  const info = await lstat(config.owner_credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
assert.ok(config.upload.startsWith(config.private + "/"));
const upload = await readFile(config.upload);
const uploadSHA = createHash("sha256").update(upload).digest("hex");
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, offered: false, outside_refused: false, mailed: false, listed: false, passcode_in_email: false, file_sha256: "", accessibility: 0, external_requests: 0 };

async function accessible(page, label) {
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

  summary.phase = "owner";
  const owner = await (await isolated(browser)).newPage();
  await owner.goto(origin.origin + "/");
  const login = owner.locator("form");
  await login.getByLabel("Tenant ID").fill(config.tenant);
  await login.getByLabel("Partner ID").fill(config.partner);
  await login.getByLabel("Account credential file").setInputFiles(config.owner_credential);
  await login.getByRole("button", { name: "Connect" }).click();
  await owner.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await owner.getByRole("button", { name: "Forms", exact: true }).click();
  const panel = owner.getByRole("region", { name: "Secure forms" });
  await panel.getByText("No forms yet.").waitFor();
  const publish = panel.getByRole("form", { name: "Publish a form" });
  const email = publish.getByLabel("Email the link to (optional)");
  await email.waitFor();
  await publish.getByText("only to addresses at partner.example", { exact: false }).waitFor();
  summary.offered = true;
  await publish.getByLabel("Form title").fill("Supplier statements");
  await publish.getByLabel("Question 1", { exact: true }).fill("Company");
  await publish.getByLabel("Inbox folder").fill("/statements");
  await publish.getByLabel("Allowed file types").fill(".csv");
  await publish.getByLabel("Largest file").selectOption({ label: "1 MiB" });
  await publish.getByLabel("Choose the workflow").selectOption({ label: config.workflow_name + ", version " + config.workflow_version });
  await publish.getByText("Approved: “" + config.workflow_name + "”", { exact: false }).waitFor();
  await publish.getByLabel("Ask submitters for a passcode too").check();
  const send = publish.getByRole("button", { name: "Publish form" });
  await email.fill("eve@other.example");
  await publish.getByText("Use an address at partner.example.").waitFor();
  assert.ok(await send.isDisabled(), "an address outside the domains can be sent");
  summary.outside_refused = true;
  await email.fill("ana@partner.example");
  await accessible(owner, "form panel offering to email the link");
  await send.click();
  await owner.getByText("emailed its link to ana@partner.example", { exact: false }).waitFor();
  const fresh = panel.getByRole("region", { name: "New form link" });
  const passcode = (await fresh.getByLabel("Form passcode").textContent()) ?? "";
  assert.match(passcode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  await panel.getByRole("table", { name: "Your forms" }).getByText("emailed to ana@partner.example", { exact: false }).waitFor();
  summary.listed = true;
  await fresh.getByRole("button", { name: "I copied it" }).click();

  summary.phase = "mail";
  const messages = await mailbox();
  assert.equal(messages.length, 1);
  const prefix = origin.origin + "/#form=" + config.tenant + "/" + config.partner + "/";
  const at = messages[0].body.indexOf(prefix);
  assert.ok(at >= 0, "the email holds no form link to this server");
  const link = messages[0].body.slice(at).split(/\s/)[0];
  assert.match(link.slice(prefix.length), /^[0-9a-f-]{36}\/[0-9a-f]{64}$/);
  assert.ok(messages[0].body.includes("Supplier statements"), "the email does not name the form");
  summary.passcode_in_email = messages[0].raw.includes(passcode) || messages[0].body.includes(passcode);
  assert.equal(summary.passcode_in_email, false);
  summary.mailed = true;

  summary.phase = "submitter";
  const submitter = await (await isolated(browser)).newPage();
  await submitter.goto(link);
  await submitter.getByRole("heading", { name: "Supplier statements" }).waitFor();
  await submitter.waitForURL(origin.origin + "/");
  await accessible(submitter, "form page from the email");
  const fill = submitter.getByRole("form", { name: "Fill in Supplier statements" });
  await fill.getByLabel("Company", { exact: false }).fill("Acme");
  await fill.getByLabel(/^File \(/).setInputFiles(config.upload);
  await fill.getByLabel("Passcode", { exact: false }).fill(passcode);
  await fill.getByRole("button", { name: "Send" }).click();
  const receipt = submitter.getByRole("region", { name: "Your submission receipt" });
  await receipt.getByText("Its review has started.").waitFor();
  summary.file_sha256 = (await receipt.getByLabel("File fingerprint").textContent()) ?? "";
  assert.equal(summary.file_sha256, uploadSHA, "the receipt names the exact bytes chosen");
  await accessible(submitter, "submission receipt");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
