// Native served-browser proof for temporary guest accounts. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL, as three people in three separate profiles: an account
// manager who delegates a folder, a regular inviter who invites a guest, and
// the guest, who opens the invitation link, enters the passcode, saves their
// own credential file, signs in with it, sees only the delegated folder and
// downloads a file natively. The inviter then revokes the guest and the
// guest's signed-in browser loses access.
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
for (const v of [config.tenant, config.partner, config.inviter_id]) assert.match(v, uuid);
assert.match(config.file.sha256, /^[0-9a-f]{64}$/);
for (const credential of [config.manager_credential, config.inviter_credential]) {
  const info = await lstat(credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
assert.ok(config.guest_credential.startsWith(config.private + "/"));
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, guest_id_prefix: "", downloads: 0, refusals: [], secret_left_address_bar: false, credential_saved: false, confined: false, revoked_signed_out: false, accessibility: 0, external_requests: 0 };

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
async function submit(page, credential) {
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(credential);
  await form.getByRole("button", { name: "Connect" }).click();
}
async function connect(page, credential) {
  await submit(page, credential);
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
}
async function signIn(browser, credential) {
  const page = await (await isolated(browser)).newPage();
  await page.goto(origin.origin + "/");
  await connect(page, credential);
  await page.getByRole("button", { name: "Guests", exact: true }).click();
  return page;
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

  summary.phase = "inviter-before-delegation";
  const inviter = await signIn(browser, config.inviter_credential);
  const guests = inviter.getByRole("region", { name: "Guest accounts" });
  await guests.getByText("No folders are delegated to you for guests.", { exact: false }).waitFor();
  assert.equal(await guests.getByRole("form", { name: "Invite a guest" }).count(), 0);
  assert.equal(await guests.getByRole("region", { name: "Guest delegations" }).count(), 0, "a regular account sees no delegation controls");

  summary.phase = "manager";
  const manager = await signIn(browser, config.manager_credential);
  const delegations = manager.getByRole("region", { name: "Guest delegations" });
  await delegations.getByText("No delegations yet.").waitFor();
  const delegate = delegations.getByRole("form", { name: "Delegate guest folders" });
  // The inviter is chosen by name from the partner's accounts, not typed.
  await delegate.getByLabel("Choose the inviter").selectOption(config.inviter_id);
  assert.equal(await delegate.getByLabel("Inviter account ID").inputValue(), config.inviter_id);
  // Folders are picked from Files, one at a time, and join the list once.
  await delegate.getByRole("button", { name: "Add a folder from Files" }).click();
  const picker = delegate.getByRole("group", { name: "Choose a folder" });
  await picker.getByRole("button", { name: "Open clients" }).click();
  await picker.getByRole("button", { name: "Open acme" }).click();
  await picker.getByRole("button", { name: "Use /clients/acme" }).click();
  assert.equal(await delegate.getByLabel("Folders, one per line", { exact: false }).inputValue(), "/clients/acme");
  await delegate.getByRole("button", { name: "Add a folder from Files" }).click();
  await delegate.getByRole("group", { name: "Choose a folder" }).getByRole("button", { name: "Open clients" }).click();
  await delegate.getByRole("group", { name: "Choose a folder" }).getByRole("button", { name: "Open acme" }).click();
  await delegate.getByRole("group", { name: "Choose a folder" }).getByRole("button", { name: "Use /clients/acme" }).click();
  assert.equal(await delegate.getByLabel("Folders, one per line", { exact: false }).inputValue(), "/clients/acme", "a folder already listed is not added twice");
  await delegate.getByLabel("Upload files (write)").check();
  await delegate.getByLabel("Longest guest lifetime in days").fill("7");
  await delegate.getByLabel("Most open guests").fill("5");
  await delegate.getByRole("button", { name: "Delegate" }).click();
  await manager.getByText("Saved the delegation.", { exact: false }).waitFor();
  await delegations.getByRole("table", { name: "Guest delegations" }).getByText(config.inviter_id).waitFor();
  await accessible(manager, "manager delegations");

  summary.phase = "inviter";
  await inviter.getByRole("button", { name: "Files", exact: true }).click();
  await inviter.getByRole("button", { name: "Guests", exact: true }).click();
  const invite = guests.getByRole("form", { name: "Invite a guest" });
  await invite.getByLabel("Guest name").fill("Acme auditor");
  await invite.getByLabel("Folder", { exact: true }).fill("/internal");
  await guests.getByText("That folder is not inside a folder delegated to you.").waitFor();
  assert.ok(await invite.getByRole("button", { name: "Invite guest" }).isDisabled(), "the form refuses a folder outside the delegation");
  await invite.getByLabel("Folder", { exact: true }).fill("/clients/acme");
  await invite.getByLabel("Upload files (write)").check();
  await invite.getByLabel("Account expires after").selectOption({ label: "7 days" });
  await invite.getByLabel("Invitation expires after").selectOption({ label: "1 day" });
  await invite.getByRole("button", { name: "Invite guest" }).click();
  const fresh = guests.getByRole("region", { name: "New guest invitation" });
  const link = (await fresh.getByLabel("Invitation link").textContent()) ?? "";
  const passcode = (await fresh.getByLabel("Invitation passcode").textContent()) ?? "";
  assert.ok(link.startsWith(origin.origin + "/#invite=" + config.tenant + "/" + config.partner + "/"));
  assert.match(passcode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  const listed = guests.getByRole("table", { name: "Your guests" });
  await listed.getByText("Invited, not yet signed up").waitFor();
  await accessible(inviter, "inviter with an invited guest");

  summary.phase = "guest-redeem";
  const guestContext = await isolated(browser);
  const guest = await guestContext.newPage();
  await guest.goto(link);
  await guest.getByRole("heading", { name: "Accept a guest invitation" }).waitFor();
  await guest.waitForURL(origin.origin + "/");
  summary.secret_left_address_bar = !guest.url().includes("#invite=");
  assert.ok(summary.secret_left_address_bar);
  const ask = guest.getByRole("form", { name: "Accept invitation with passcode" });
  await ask.getByLabel("Passcode").fill(passcode === "ZZZZZ-ZZZZZ" ? "YYYYY-YYYYY" : "ZZZZZ-ZZZZZ");
  await ask.getByRole("button", { name: "Accept invitation" }).click();
  await guest.getByRole("alert").getByText("That passcode was not accepted", { exact: false }).waitFor();
  summary.refusals.push("invitation_passcode_rejected");
  await accessible(guest, "invitation page after a wrong passcode");
  await ask.getByLabel("Passcode").fill(passcode.toLowerCase().replace("-", " "));
  await ask.getByRole("button", { name: "Accept invitation" }).click();
  const welcome = guest.getByRole("region", { name: "Your guest credential" });
  await welcome.getByRole("heading", { name: "Welcome, Acme auditor" }).waitFor();
  assert.equal(await welcome.getByLabel("Tenant ID to sign in with").textContent(), config.tenant);
  assert.equal(await welcome.getByLabel("Partner ID to sign in with").textContent(), config.partner);
  const [saved] = await Promise.all([guest.waitForEvent("download"), welcome.getByRole("button", { name: "Download credential file" }).click()]);
  assert.match(saved.suggestedFilename(), /^freightctl-guest-[0-9a-f]{8}\.credential$/);
  await saved.saveAs(config.guest_credential);
  const bytes = await readFile(config.guest_credential);
  assert.match(bytes.toString("latin1"), /^[0-9a-f]{64}\n$/);
  summary.guest_id_prefix = saved.suggestedFilename().slice(17, 25);
  summary.credential_saved = true;
  await accessible(guest, "invitation page with the credential");
  await welcome.getByRole("button", { name: "I saved it: go to sign in" }).click();

  summary.phase = "guest-signed-in";
  await guest.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await connect(guest, config.guest_credential);
  const files = guest.getByRole("table", { name: "Published files in /" });
  await files.getByText(config.file.name).first().waitFor();
  const text = (await files.textContent()) ?? "";
  summary.confined = !text.includes(config.outside_name) && !text.includes("clients");
  assert.ok(summary.confined, "the guest sees only the delegated folder, as its own root");
  const [download] = await Promise.all([guest.waitForEvent("download"), files.getByRole("link", { name: "Download " + config.file.name }).click()]);
  const body = await readFile(await download.path());
  assert.equal(body.length, config.file.size);
  assert.equal(createHash("sha256").update(body).digest("hex"), config.file.sha256);
  summary.downloads++;
  await accessible(guest, "guest workspace");

  summary.phase = "inviter-sees-active";
  for (let i = 0; ; i++) {
    await inviter.getByRole("button", { name: "Files", exact: true }).click();
    await inviter.getByRole("button", { name: "Guests", exact: true }).click();
    await listed.getByRole("button", { name: "Revoke Acme auditor" }).waitFor();
    if ((await listed.getByText("Active", { exact: true }).count()) === 1) break;
    assert.ok(i < 20, "the inviter never saw the guest become active");
    await inviter.waitForTimeout(250);
  }
  await listed.getByRole("button", { name: "Revoke Acme auditor" }).click();
  await inviter.getByText("Revoked Acme auditor.", { exact: false }).waitFor();
  await listed.getByText("Revoked", { exact: true }).waitFor();
  await accessible(inviter, "inviter after revoking");

  summary.phase = "guest-after-revoke";
  await guest.reload();
  await guest.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  summary.revoked_signed_out = true;
  await submit(guest, config.guest_credential);
  await guest.getByRole("alert").waitFor();
  assert.equal(await guest.getByRole("heading", { name: "Files", exact: true }).count(), 0, "a revoked guest credential signed in");
  summary.refusals.push("guest_revoked_sign_in");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
