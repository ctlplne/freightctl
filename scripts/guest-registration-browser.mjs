// Native served-browser proof for self-service guest sign-up. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL as four people in separate profiles: an inviter who
// publishes a sign-up form and approves a request, a stranger (Dana) who
// starts with nothing but the form's link, asks for access, keeps her
// request link, receives the passcode and collects her own credential, a
// second stranger (Eve) whose request an account manager declines, and a
// latecomer who finds the form closed.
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
for (const v of [config.tenant, config.partner]) assert.match(v, uuid);
assert.match(config.file.sha256, /^[0-9a-f]{64}$/);
for (const credential of [config.manager_credential, config.inviter_credential]) {
  const info = await lstat(credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
assert.ok(config.guest_credential.startsWith(config.private + "/"));
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = {
  phase: "launch", browser: "", node: process.version, form_id_prefix: "", request_id_prefix: "", guest_id_prefix: "", downloads: 0, refusals: [],
  secrets_left_address_bar: 0, credential_saved: false, confined: false, declined_seen: false, accessibility: 0, external_requests: 0,
};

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
async function connect(page, credential) {
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
}
async function signIn(browser, credential) {
  const page = await (await isolated(browser)).newPage();
  await page.goto(origin.origin + "/");
  await connect(page, credential);
  await page.getByRole("button", { name: "Guests", exact: true }).click();
  return page;
}
async function guestsAgain(page) {
  await page.getByRole("button", { name: "Files", exact: true }).click();
  await page.getByRole("button", { name: "Guests", exact: true }).click();
}
// Open a link that carries a secret in its fragment; the page must take it
// out of the address bar and history at once.
async function openSecretLink(page, link, heading, marker) {
  await page.goto(link);
  await page.getByRole("heading", { name: heading }).waitFor();
  await page.waitForURL(origin.origin + "/");
  assert.ok(!page.url().includes(marker), "a secret stayed in the address bar");
  summary.secrets_left_address_bar++;
}
async function ask(page, name, email, organization, message) {
  const form = page.getByRole("form", { name: "Ask for access" });
  await form.getByLabel("Your name").fill(name);
  await form.getByLabel("Email address").fill(email);
  await form.getByLabel("Organization (optional)").fill(organization);
  await form.getByLabel("Why you need access (optional)").fill(message);
  await form.getByRole("button", { name: "Send request" }).click();
  const saved = page.getByRole("region", { name: "Your request link" });
  const link = (await saved.getByLabel("Request link").textContent()) ?? "";
  assert.ok(link.startsWith(origin.origin + "/#request=" + config.tenant + "/" + config.partner + "/"), "request link shape");
  return link;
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

  summary.phase = "inviter-publishes";
  const inviter = await signIn(browser, config.inviter_credential);
  const signups = inviter.getByRole("region", { name: "Guest sign-up" });
  await signups.getByText("No sign-up forms yet.").waitFor();
  const publish = signups.getByRole("form", { name: "Publish a sign-up form" });
  await publish.getByLabel("Form name").fill("Supplier invoice uploads");
  await publish.getByLabel("Folder", { exact: true }).fill("/internal");
  await signups.getByText("That folder is not inside a folder delegated to you.").waitFor();
  assert.ok(await publish.getByRole("button", { name: "Publish sign-up form" }).isDisabled(), "the form refuses a folder outside the delegation");
  await publish.getByLabel("Folder", { exact: true }).fill("/suppliers/inbound");
  await publish.getByLabel("download files (read)").check();
  await publish.getByLabel("Each guest account lasts").selectOption({ label: "7 days" });
  await publish.getByLabel("Takes requests for").selectOption({ label: "7 days" });
  await publish.getByLabel("Most requests").fill("10");
  await publish.getByRole("button", { name: "Publish sign-up form" }).click();
  const issued = signups.getByRole("region", { name: "New sign-up link" });
  const signupLink = (await issued.getByLabel("Sign-up link").textContent()) ?? "";
  assert.ok(signupLink.startsWith(origin.origin + "/#register=" + config.tenant + "/" + config.partner + "/"), "sign-up link shape");
  summary.form_id_prefix = signupLink.split("/#register=")[1].split("/")[2].slice(0, 8);
  const forms = signups.getByRole("table", { name: "Your sign-up forms" });
  await forms.getByText("Taking requests").waitFor();
  await accessible(inviter, "inviter with a new sign-up link");
  await issued.getByRole("button", { name: "I copied it" }).click();

  summary.phase = "dana-asks";
  const dana = await (await isolated(browser)).newPage();
  await openSecretLink(dana, signupLink, "Ask for guest access", "#register=");
  await dana.getByText("Supplier invoice uploads.", { exact: false }).waitFor();
  const askForm = dana.getByRole("form", { name: "Ask for access" });
  await askForm.getByLabel("Your name").fill("Dana Supplier");
  await askForm.getByLabel("Email address").fill("Dana <dana@supplier.example>");
  assert.ok(await askForm.getByRole("button", { name: "Send request" }).isDisabled(), "the page refuses a display-name address");
  await accessible(dana, "sign-up form");
  const danaLink = await ask(dana, "Dana Supplier", "dana@supplier.example", "Supplier Ltd", "Monthly invoices for the Acme account.\nThank you.");
  summary.request_id_prefix = danaLink.split("/#request=")[1].split("/")[2].slice(0, 8);
  await accessible(dana, "sign-up request link");
  await openSecretLink(dana, danaLink, "Your guest access request", "#request=");
  await dana.getByRole("status").getByText("Your request is waiting for a decision.", { exact: false }).waitFor();
  await accessible(dana, "pending request");

  summary.phase = "inviter-approves";
  await guestsAgain(inviter);
  const requests = signups.getByRole("table", { name: "Requests to your sign-up forms" });
  await requests.getByText("dana@supplier.example").waitFor();
  await requests.getByText("Monthly invoices for the Acme account.", { exact: false }).waitFor();
  await signups.getByLabel("Approval passcodes work for").selectOption({ label: "1 day" });
  await requests.getByRole("button", { name: "Approve Dana Supplier" }).click();
  const sent = signups.getByRole("region", { name: "Approved request passcode" });
  const passcode = (await sent.getByLabel("Approval passcode").textContent()) ?? "";
  assert.match(passcode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  await inviter.getByRole("table", { name: "Your guests" }).getByText("Invited, not yet signed up").waitFor();
  await requests.getByText("Approved", { exact: true }).waitFor();
  await accessible(inviter, "inviter after approving");
  await sent.getByRole("button", { name: "I sent it" }).click();

  summary.phase = "dana-collects";
  await openSecretLink(dana, danaLink, "Accept a guest invitation", "#request=");
  const accept = dana.getByRole("form", { name: "Accept invitation with passcode" });
  await accept.getByLabel("Passcode").fill(passcode === "ZZZZZ-ZZZZZ" ? "YYYYY-YYYYY" : "ZZZZZ-ZZZZZ");
  await accept.getByRole("button", { name: "Accept invitation" }).click();
  await dana.getByRole("alert").getByText("That passcode was not accepted", { exact: false }).waitFor();
  summary.refusals.push("invitation_passcode_rejected");
  await accept.getByLabel("Passcode").fill(passcode);
  await accept.getByRole("button", { name: "Accept invitation" }).click();
  const welcome = dana.getByRole("region", { name: "Your guest credential" });
  await welcome.getByRole("heading", { name: "Welcome, Dana Supplier" }).waitFor();
  const [saved] = await Promise.all([dana.waitForEvent("download"), welcome.getByRole("button", { name: "Download credential file" }).click()]);
  assert.match(saved.suggestedFilename(), /^freightctl-guest-[0-9a-f]{8}\.credential$/);
  await saved.saveAs(config.guest_credential);
  assert.match((await readFile(config.guest_credential)).toString("latin1"), /^[0-9a-f]{64}\n$/);
  summary.guest_id_prefix = saved.suggestedFilename().slice(17, 25);
  summary.credential_saved = true;
  await accessible(dana, "invitation page with the credential");
  await welcome.getByRole("button", { name: "I saved it: go to sign in" }).click();
  await dana.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await connect(dana, config.guest_credential);
  const files = dana.getByRole("table", { name: "Published files in /" });
  await files.getByText(config.file.name).first().waitFor();
  const listing = (await files.textContent()) ?? "";
  summary.confined = !listing.includes(config.outside_name) && !listing.includes("suppliers");
  assert.ok(summary.confined, "the guest sees only the form's folder, as its own root");
  const [download] = await Promise.all([dana.waitForEvent("download"), files.getByRole("link", { name: "Download " + config.file.name }).click()]);
  const body = await readFile(await download.path());
  assert.equal(body.length, config.file.size);
  assert.equal(createHash("sha256").update(body).digest("hex"), config.file.sha256);
  summary.downloads++;
  await accessible(dana, "approved guest workspace");

  summary.phase = "manager-declines";
  const eve = await (await isolated(browser)).newPage();
  await openSecretLink(eve, signupLink, "Ask for guest access", "#register=");
  const eveLink = await ask(eve, "Eve Unknown", "eve@unknown.example", "", "");
  const manager = await signIn(browser, config.manager_credential);
  const managed = manager.getByRole("region", { name: "Guest sign-up" });
  const all = managed.getByRole("table", { name: "All sign-up requests" });
  await all.getByText("eve@unknown.example").waitFor();
  assert.equal(await all.getByRole("button", { name: "Approve Eve Unknown" }).count(), 0, "an account manager is offered no approval");
  await all.getByRole("button", { name: "Decline Eve Unknown" }).click();
  await manager.getByText("Declined Eve Unknown.", { exact: false }).waitFor();
  await all.getByText("Declined", { exact: true }).waitFor();
  await accessible(manager, "manager after declining");
  await openSecretLink(eve, eveLink, "Your guest access request", "#request=");
  await eve.getByRole("status").getByText("Your request was declined. Nothing was granted.").waitFor();
  summary.declined_seen = true;
  await accessible(eve, "declined request");

  summary.phase = "inviter-closes";
  await guestsAgain(inviter);
  await forms.getByRole("button", { name: "Close Supplier invoice uploads" }).click();
  await inviter.getByText("Closed Supplier invoice uploads.", { exact: false }).waitFor();
  await forms.getByText("Closed", { exact: true }).waitFor();
  const late = await (await isolated(browser)).newPage();
  await openSecretLink(late, signupLink, "Ask for guest access", "#register=");
  await late.getByRole("alert").getByText("This sign-up form is closed or has expired.", { exact: false }).waitFor();
  assert.equal(await late.getByRole("form", { name: "Ask for access" }).count(), 0, "a closed form offered its questions");
  summary.refusals.push("registration_form_closed");
  await accessible(late, "closed sign-up form");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
