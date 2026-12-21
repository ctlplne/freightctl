// Native served-browser proof for emailed guest invitations. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL. The inviter (signed in with a credential file) has
// freightctl email an invitation from the Guests form; the form offers only
// the configured domain. The email goes through the stock relay to its spool,
// where this script reads it as a mail client would and takes the link. The
// inviter replaces a lost first link while keeping the guest account. The
// old link is refused. The guest, in a fresh browser profile with no account,
// accepts the replacement invitation with the passcode the inviter passes
// on separately, saves the credential file and signs in with it. Then the inviter recovers the guest from the
// Guests table with an emailed invitation (an address outside the domains
// keeps Send recovery off); the guest accepts it from the second email, the
// new credential signs in, and the old one is refused.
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
const summary = { phase: "launch", browser: "", node: process.version, offered: false, outside_refused: false, mailed: false, passcode_in_email: false, reinvite_offered: false, failed_mail_kept_guest: false, failed_link_refused: false, reinvited: false, old_link_refused: false, redeemed: false, signed_in: false, recover_hidden_while_invited: false, recovery_mailed: false, recovered: false, old_credential_refused: false, accessibility: 0, external_requests: 0 };

async function armLostMailReply() {
  await writeFile(config.fail_mail_arm, "arm\n", { mode: 0o600 });
  const until = Date.now() + 10000;
  while (Date.now() < until) {
    try {
      assert.equal(await readFile(config.fail_mail_ready, "utf8"), "armed\n");
      return;
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error("relay was not armed to lose the reply");
}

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
  // Recovery replaces a credential the guest holds: a guest who has not
  // accepted yet is not offered Recover (the server would refuse it).
  const guestsTable = inviter.getByRole("table", { name: /^(Your|All) guests$/ });
  await guestsTable.getByText("Ana at Acme").waitFor();
  assert.equal(await guestsTable.getByRole("button", { name: "Recover Ana at Acme with a new invitation" }).count(), 0, "Recover is offered before the guest accepted");
  summary.recover_hidden_while_invited = true;
  const pendingRow = guestsTable.getByRole("row").filter({ hasText: "Ana at Acme" });
  const guestID = (await pendingRow.locator("code").first().textContent())?.trim();
  assert.match(guestID, /^[0-9a-f-]{36}$/);
  await pendingRow.getByRole("button", { name: "Re-invite Ana at Acme with a new invitation" }).waitFor();
  summary.reinvite_offered = true;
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

  // Ana has not accepted yet. Re-invite the same guest after losing the
  // first link: the old link closes, and the new email carries a fresh one.
  summary.phase = "reinvite";
  await pendingRow.getByRole("button", { name: "Re-invite Ana at Acme with a new invitation" }).click();
  const reinvite = inviter.getByRole("form", { name: "Re-invite Ana at Acme" });
  const reinviteEmail = reinvite.getByLabel("Email the new invitation to (optional)");
  const sendReinvite = reinvite.getByRole("button", { name: "Send new invitation" });
  await reinviteEmail.fill("eve@other.example");
  await reinvite.getByText("Use an address at partner.example.").waitFor();
  assert.ok(await sendReinvite.isDisabled(), "a re-invitation to an unapproved domain can be sent");
  await reinviteEmail.fill("ana@partner.example");
  await accessible(inviter, "re-invite panel for a pending guest");
  await armLostMailReply();
  await sendReinvite.click();
  await inviter.getByRole("alert").filter({ hasText: "An existing pending guest stays invited and can be re-invited." }).waitFor();
  assert.equal(await inviter.getByRole("region", { name: "New guest invitation" }).count(), 0, "the withdrawn link is still shown");
  assert.equal((await pendingRow.locator("code").first().textContent())?.trim(), guestID);
  await pendingRow.getByText("Invited, not yet signed up").waitFor();
  const failedMessages = await mailbox();
  assert.equal(failedMessages.length, 2, "the relay did not keep the email with an unconfirmed reply");
  const failedAt = failedMessages[1].body.indexOf(prefix);
  assert.ok(failedAt >= 0, "the failed email has no invitation link");
  const failedLink = failedMessages[1].body.slice(failedAt).split(/\s/)[0];
  assert.notEqual(failedLink, link);
  summary.failed_mail_kept_guest = true;

  // The relay delivered bytes but freightctl received no success reply. A
  // recipient must not be able to use that unconfirmed link.
  const unconfirmed = await (await isolated(browser)).newPage();
  await unconfirmed.goto(failedLink);
  const unconfirmedAsk = unconfirmed.getByRole("form", { name: "Accept invitation with passcode" });
  await unconfirmedAsk.getByLabel("Passcode").fill(passcode);
  await unconfirmedAsk.getByRole("button", { name: "Accept invitation" }).click();
  await unconfirmed.getByRole("alert").filter({ hasText: "This invitation was used or replaced." }).waitFor();
  assert.equal(await unconfirmed.getByRole("region", { name: "Your guest credential" }).count(), 0);
  summary.failed_link_refused = true;

  summary.phase = "retry-reinvite";
  await sendReinvite.click();
  await inviter.getByText("Their guest account stays the same.", { exact: false }).waitFor();
  assert.equal((await pendingRow.locator("code").first().textContent())?.trim(), guestID);
  const newPasscode = (await inviter.getByRole("region", { name: "New guest invitation" }).getByLabel("Invitation passcode").textContent()) ?? "";
  assert.match(newPasscode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  const reinviteMessages = await mailbox();
  assert.equal(reinviteMessages.length, 3);
  const newAt = reinviteMessages[2].body.indexOf(prefix);
  assert.ok(newAt >= 0, "the re-invitation email holds no link");
  const newLink = reinviteMessages[2].body.slice(newAt).split(/\s/)[0];
  assert.notEqual(newLink, link);
  assert.notEqual(newLink, failedLink);
  assert.ok(!reinviteMessages[2].raw.includes(newPasscode) && !reinviteMessages[2].body.includes(newPasscode), "the re-invitation email contains the passcode");
  summary.reinvited = true;

  const staleLink = await (await isolated(browser)).newPage();
  await staleLink.goto(link);
  const staleAsk = staleLink.getByRole("form", { name: "Accept invitation with passcode" });
  await staleAsk.getByLabel("Passcode").fill(passcode);
  await staleAsk.getByRole("button", { name: "Accept invitation" }).click();
  await staleLink.getByRole("alert").filter({ hasText: "This invitation was used or replaced." }).waitFor();
  assert.equal(await staleLink.getByRole("region", { name: "Your guest credential" }).count(), 0);
  summary.old_link_refused = true;

  summary.phase = "guest";
  const guest = await (await isolated(browser)).newPage();
  await guest.goto(newLink);
  await guest.getByRole("heading", { name: "Accept a guest invitation" }).waitFor();
  await guest.waitForURL(origin.origin + "/");
  const ask = guest.getByRole("form", { name: "Accept invitation with passcode" });
  await ask.getByLabel("Passcode").fill(newPasscode);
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

  summary.phase = "recover";
  // Once Ana holds a credential, the refreshed table offers Recover.
  for (let i = 0; (await guestsTable.getByRole("button", { name: "Recover Ana at Acme with a new invitation" }).count()) === 0; i++) {
    assert.ok(i < 40, "Recover never appeared for the active guest");
    await inviter.getByRole("button", { name: "Files", exact: true }).click();
    await inviter.getByRole("button", { name: "Guests", exact: true }).click();
    await inviter.waitForTimeout(250);
  }
  await guestsTable.getByRole("button", { name: "Recover Ana at Acme with a new invitation" }).click();
  const recover = inviter.getByRole("form", { name: "Recover Ana at Acme" });
  const recoverEmail = recover.getByLabel("Email the new invitation to (optional)");
  const sendRecovery = recover.getByRole("button", { name: "Send recovery" });
  await recoverEmail.fill("eve@other.example");
  await recover.getByText("Use an address at partner.example.").waitFor();
  assert.ok(await sendRecovery.isDisabled(), "a recovery to an address outside the domains can be sent");
  await recoverEmail.fill("ana@partner.example");
  await accessible(inviter, "recover panel offering to email the new invitation");
  await sendRecovery.click();
  await inviter.getByText("New invitation for Ana at Acme emailed to ana@partner.example", { exact: false }).waitFor();
  const recoveryPasscode = (await inviter.getByRole("region", { name: "New guest invitation" }).getByLabel("Invitation passcode").textContent()) ?? "";
  assert.match(recoveryPasscode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  const both = await mailbox();
  assert.equal(both.length, 4);
  const at2 = both[3].body.indexOf(prefix);
  assert.ok(at2 >= 0, "the recovery email holds no invitation link to this server");
  const recoveryLink = both[3].body.slice(at2).split(/\s/)[0];
  assert.notEqual(recoveryLink, newLink, "the recovery email repeats the re-invitation");
  assert.ok(!both[3].raw.includes(recoveryPasscode) && !both[3].body.includes(recoveryPasscode), "the recovery passcode is in the email");
  summary.recovery_mailed = true;

  summary.phase = "recovered";
  const back = await (await isolated(browser)).newPage();
  await back.goto(recoveryLink);
  await back.getByRole("heading", { name: "Accept a guest invitation" }).waitFor();
  const askAgain = back.getByRole("form", { name: "Accept invitation with passcode" });
  await askAgain.getByLabel("Passcode").fill(recoveryPasscode);
  await askAgain.getByRole("button", { name: "Accept invitation" }).click();
  const welcomeBack = back.getByRole("region", { name: "Your guest credential" });
  await welcomeBack.getByRole("heading", { name: "Welcome, Ana at Acme" }).waitFor();
  const [renewed] = await Promise.all([back.waitForEvent("download"), welcomeBack.getByRole("button", { name: "Download credential file" }).click()]);
  await renewed.saveAs(config.guest_credential_2);
  await welcomeBack.getByRole("button", { name: "I saved it: go to sign in" }).click();
  await back.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await connect(back, config.guest_credential_2);
  summary.recovered = true;
  // The credential from the first invitation no longer opens anything.
  const stale = await (await isolated(browser)).newPage();
  await stale.goto(origin.origin + "/");
  const staleForm = stale.locator("form").first();
  await staleForm.getByLabel("Tenant ID").fill(config.tenant);
  await staleForm.getByLabel("Partner ID").fill(config.partner);
  await staleForm.getByLabel("Account credential file").setInputFiles(config.guest_credential);
  await staleForm.getByRole("button", { name: "Connect" }).click();
  await stale.getByRole("alert").first().waitFor();
  assert.equal(await stale.getByRole("heading", { name: "Files", exact: true }).count(), 0, "the old credential still signs in");
  summary.old_credential_refused = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
