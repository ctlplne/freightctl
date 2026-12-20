// Native served-browser proof for passkeys. A real Chromium-family browser
// drives the embedded UI served by the real HTTPS API on real PostgreSQL at
// https://localhost (browsers refuse passkeys on bare IP addresses). The
// security key is the browser's own WebAuthn virtual authenticator, added
// through the DevTools protocol: it makes the key pair, keeps the private
// key and signs each challenge, exactly where a USB key would. The phone app
// for the six-digit codes is this script's RFC 6238 arithmetic with Node's
// HMAC-SHA1, independent of freightctl's Go code.
import assert from "node:assert/strict";
import { createHash, createHmac, X509Certificate } from "node:crypto";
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
assert.equal(origin.hostname, "localhost");
for (const v of [config.tenant, config.partner, config.person_account]) assert.match(v, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
for (const f of [config.credential, config.admin_credential]) {
  const info = await lstat(f);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, sign_ins: 0, passkey_sign_ins: 0, refusals: [], credentials: 0, sign_count: 0, rp_id: "", manager_removed: false, accessibility: 0, external_requests: 0 };

function base32(text) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0;
  const out = [];
  for (const c of text.replace(/\s+/g, "")) {
    const i = alphabet.indexOf(c);
    assert.ok(i >= 0, "authenticator key must be base32");
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function totpAt(key, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", key).update(counter).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, "0");
}
const stepNow = () => Math.floor(Date.now() / 1000 / 30);
async function freshStep() {
  // Stay clear of a 30-second boundary so the chosen step stays acceptable.
  while (Math.floor(Date.now() / 1000) % 30 > 20) await new Promise((r) => setTimeout(r, 250));
}
// Each step is spent once: always a step newer than the last one used, and
// at most one ahead of now (the server accepts the previous, current and
// next steps). A fast run waits for the next 30-second step when needed.
let lastStep = 0;
async function nextCode(key) {
  for (;;) {
    await freshStep();
    const step = Math.max(stepNow() - 1, lastStep + 1);
    if (step <= stepNow() + 1) {
      lastStep = step;
      return totpAt(key, step);
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}
async function accessible(page, label) {
  // Evaluated through the DevTools protocol, not an inline script, so the
  // page keeps its strict script-src 'self' policy.
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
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
  const page = await context.newPage();
  // The security key: a CTAP2 USB key that answers when touched (presence is
  // simulated), with no PIN, as most hardware keys ship.
  const devtools = await context.newCDPSession(page);
  await devtools.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId } = await devtools.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: false, hasUserVerification: false, automaticPresenceSimulation: true },
  });
  const keyCredentials = async () => (await devtools.send("WebAuthn.getCredentials", { authenticatorId })).credentials;
  const alert = page.getByRole("alert");
  const form = page.locator("form");
  async function connect(credential = config.credential) {
    await page.goto(origin.origin + "/");
    await form.getByLabel("Tenant ID").fill(config.tenant);
    await form.getByLabel("Partner ID").fill(config.partner);
    await form.getByLabel("Account credential file").setInputFiles(credential);
    await form.getByRole("button", { name: "Connect" }).click();
  }
  async function signedIn() {
    await page.getByRole("button", { name: "Sign-in security" }).waitFor();
    summary.sign_ins++;
  }
  async function secondStep() {
    await form.getByLabel("Authentication code").waitFor();
    await alert.getByText("This account uses two-step sign-in", { exact: false }).waitFor();
  }
  async function signOut() {
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByLabel("Tenant ID").waitFor();
  }
  const panel = page.getByRole("region", { name: "Two-step sign-in" });
  const keys = panel.getByRole("region", { name: "Passkeys and security keys" });

  summary.phase = "turn-on-two-step";
  await connect();
  await signedIn();
  await page.getByRole("button", { name: "Sign-in security" }).click();
  await panel.getByRole("button", { name: "Turn on two-step sign-in" }).click();
  const setup = panel.getByRole("region", { name: "Set up your authenticator app" });
  const key = base32((await setup.getByLabel("Authenticator key").textContent()) ?? "");
  assert.equal(key.length, 20);
  // Passkeys are offered only once two-step sign-in is on.
  assert.equal(await keys.count(), 0);
  await setup.getByLabel("I saved my recovery codes", { exact: false }).check();
  await setup.getByLabel("Six-digit code from your app").fill(await nextCode(key));
  await setup.getByRole("button", { name: "Confirm and turn on" }).click();
  await page.getByText("Two-step sign-in is on.", { exact: false }).waitFor();
  await page.getByLabel("Tenant ID").waitFor();

  summary.phase = "add-passkey";
  await connect();
  await secondStep();
  await form.getByLabel("Authentication code").fill(await nextCode(key));
  await form.getByRole("button", { name: "Connect" }).click();
  await signedIn();
  await page.getByRole("button", { name: "Sign-in security" }).click();
  await keys.getByText("No passkeys added yet.").waitFor();
  await keys.getByLabel("Name for a new key").fill("Desk key");
  await keys.getByRole("button", { name: "Add a passkey or security key" }).click();
  await page.getByText('Added "Desk key".', { exact: false }).waitFor();
  const table = keys.getByRole("table", { name: "Your passkeys" });
  await table.getByRole("cell", { name: "Desk key", exact: true }).waitFor();
  await table.getByRole("cell", { name: "localhost", exact: true }).waitFor();
  const made = await keyCredentials();
  assert.equal(made.length, 1, "the security key holds one credential");
  assert.equal(made[0].rpId, "localhost");
  assert.equal(made[0].isResidentCredential, false);
  summary.credentials = made.length;
  summary.rp_id = made[0].rpId;
  await accessible(page, "passkey list");
  await signOut();

  summary.phase = "passkey-sign-in";
  await connect();
  await secondStep();
  const usePasskey = form.getByRole("button", { name: "Use a passkey or security key" });
  await usePasskey.waitFor();
  await accessible(page, "second step with a passkey choice");
  await usePasskey.click();
  await signedIn();
  summary.passkey_sign_ins++;
  const used = await keyCredentials();
  assert.ok(used[0].signCount >= 1, "the key counted its signature");
  summary.sign_count = used[0].signCount;

  summary.phase = "remove-passkey";
  await page.getByRole("button", { name: "Sign-in security" }).click();
  await keys.getByRole("button", { name: "Remove Desk key" }).click();
  await page.getByText('Removed "Desk key".', { exact: false }).waitFor();
  await keys.getByText("No passkeys added yet.").waitFor();
  await signOut();

  summary.phase = "removed-key-refused";
  await connect();
  await secondStep();
  await usePasskey.click();
  await alert.getByText("This account has no passkey for this address", { exact: false }).waitFor();
  summary.refusals.push("passkey_not_found");
  // The chosen credential file is kept; a code still works.
  await form.getByLabel("Authentication code").fill(await nextCode(key));
  await form.getByRole("button", { name: "Connect" }).click();
  await signedIn();

  summary.phase = "manager-removes-lost-key";
  // The person adds a new key, then loses it: an administrator removes just
  // that key from another browser session, and the person's next sign-in
  // with it is refused while a code still works.
  await page.getByRole("button", { name: "Sign-in security" }).click();
  await keys.getByLabel("Name for a new key").fill("Travel key");
  await keys.getByRole("button", { name: "Add a passkey or security key" }).click();
  await page.getByText('Added "Travel key".', { exact: false }).waitFor();
  await signOut();
  await connect(config.admin_credential);
  await signedIn();
  await page.getByRole("button", { name: "Sign-in security" }).click();
  const another = panel.getByRole("region", { name: "Another account's two-step sign-in" });
  await another.getByLabel("Account ID").fill(config.person_account);
  await another.getByRole("button", { name: "Show two-step status" }).click();
  const theirs = another.getByRole("table", { name: "Their passkeys" });
  await theirs.getByRole("cell", { name: "Travel key", exact: true }).waitFor();
  await accessible(page, "a manager's view of another account's passkeys");
  await theirs.getByRole("button", { name: "Remove Travel key from this account" }).click();
  await page.getByText('Removed "Travel key" from that account.', { exact: false }).waitFor();
  assert.equal(await another.getByRole("table", { name: "Their passkeys" }).count(), 0);
  summary.manager_removed = true;
  await signOut();
  await connect();
  await secondStep();
  await usePasskey.click();
  await alert.getByText("This account has no passkey for this address", { exact: false }).waitFor();
  summary.refusals.push("passkey_not_found_after_manager_removal");
  await form.getByLabel("Authentication code").fill(await nextCode(key));
  await form.getByRole("button", { name: "Connect" }).click();
  await signedIn();

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
