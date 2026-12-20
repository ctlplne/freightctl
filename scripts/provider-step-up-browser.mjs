// Native served-browser proof that freightctl can require the identity
// provider's own extra sign-in step, over OpenID Connect (acr, amr) or SAML
// (authentication context). A real Chromium-family browser follows the
// sign-in page's provider button (config.button) through stock Keycloak
// (pinned by digest) to two or three freightctl servers:
//
// - "gold" requires acr "gold" and amr "otp". It asks Keycloak for gold, so
//   Keycloak's step-up flow asks for the password and then for the code from
//   the person's authenticator app (RFC 6238, computed here from the same
//   secret the realm holds); freightctl accepts only a token naming both.
// - When set, "platinum" requires a class Keycloak never issues (OpenID
//   Connect; over SAML Keycloak itself refuses an unknown requested class),
//   and "otp" requires only amr "otp" and so asks for no class. The person completes whatever Keycloak asks,
//   and freightctl still refuses: the reason comes back in words on a clean
//   sign-in page, and no session begins.
// - When config.strip_request is set (SAML, whose AuthnRequest is unsigned),
//   the browser strips the RequestedAuthnContext from gold's request on its
//   way to Keycloak, as a person dodging the code could. Keycloak stops at
//   the password, and freightctl refuses the assertion it signs.
//
// freightctl is served as localhost and Keycloak as 127.0.0.1, so every
// return trip crosses sites. Only those origins are reached, and neither the
// password nor the code appears in an address.
import assert from "node:assert/strict";
import { createHash, createHmac, X509Certificate } from "node:crypto";
import { request as httpsRequest } from "node:https";
import { deflateRawSync, inflateRawSync } from "node:zlib";
import { lstat, readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";

process.umask(0o077);
const require = createRequire(import.meta.url);
const { chromium } = require("../web/node_modules/playwright");
const axe = require("../web/node_modules/axe-core");
const config = JSON.parse(await readFile(process.argv[2], "utf8"));
const button = config.button;
assert.ok(["Sign in with your organization's account", "Sign in with single sign-on (SAML)"].includes(button), "unknown provider button");
const gold = new URL(config.gold_origin), idp = new URL(config.provider_origin);
const platinum = config.platinum_origin ? new URL(config.platinum_origin) : null;
const otpOnly = config.otp_origin ? new URL(config.otp_origin) : null;
for (const [u, raw] of [[gold, config.gold_origin], ...(platinum ? [[platinum, config.platinum_origin]] : []), ...(otpOnly ? [[otpOnly, config.otp_origin]] : []), [idp, config.provider_origin]]) {
  assert.equal(u.origin, raw);
  assert.equal(u.protocol, "https:");
}
for (const u of [gold, platinum, otpOnly]) if (u) assert.equal(u.hostname, "localhost");
assert.equal(idp.hostname, "127.0.0.1");
async function secret(path) {
  const info = await lstat(path);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size > 0 && info.size <= 512);
  return (await readFile(path, "utf8")).trim();
}
const password = await secret(config.ana_password);
const otpSecret = await secret(config.ana_otp_secret);
// Keycloak keys TOTP with the stored secret's own UTF-8 bytes: HMAC-SHA1,
// 30-second steps, six digits. A code is never typed in the last five
// seconds of its step.
async function totp() {
  if (Date.now() % 30000 > 25000) await new Promise((r) => setTimeout(r, 30000 - (Date.now() % 30000) + 200));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const mac = createHmac("sha1", Buffer.from(otpSecret, "utf8")).update(counter).digest();
  const at = mac[mac.length - 1] & 0x0f;
  const value = ((mac[at] & 0x7f) << 24) | (mac[at + 1] << 16) | (mac[at + 2] << 8) | mac[at + 3];
  return String(value % 1000000).padStart(6, "0");
}
const spki = (der) => createHash("sha256").update(new X509Certificate(Buffer.from(der, "base64")).publicKey.export({ type: "spki", format: "der" })).digest("base64");
const pins = [spki(config.certificate_der), spki(config.provider_certificate_der)].join(",");
const summary = { phase: "launch", browser: "", node: process.version, asked_code: false, signed_in: false, refused: false, refused_asked_code: null, refused_without_otp: false, otp_only_asked_code: null, stripped: false, refused_stripped: false, stripped_asked_code: null, secret_in_url: false, accessibility: 0, external_requests: 0 };
const codes = [];

async function accessible(page, label) {
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}
// Each visit gets a fresh context: no Keycloak session carries a step over.
async function person(browser, origin) {
  const context = await browser.newContext({ serviceWorkers: "block" });
  context.setDefaultTimeout(20000);
  await context.route("**/*", (route) => {
    const url = route.request().url();
    if (url.includes(password) || codes.some((c) => url.includes(c))) summary.secret_in_url = true;
    const o = new URL(url).origin;
    if (o !== origin.origin && o !== idp.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  const page = await context.newPage();
  await page.goto(origin.origin + "/");
  return page;
}
// Keycloak's own pages, by their stock field names, only after the browser
// has really left for Keycloak. Returns whether Keycloak asked for a code.
async function keycloak(page, origin) {
  await page.getByRole("region", { name: "Other ways to sign in" }).getByRole("link", { name: button }).click();
  return keycloakForms(page, origin);
}
// startByHand asks freightctl to start a sign-in without following the
// redirect, trusting only freightctl's own certificate, and hands the
// attempt cookie it sets to the browser context, as the browser itself
// would have kept it.
async function startByHand(context, origin) {
  const ca = new X509Certificate(Buffer.from(config.certificate_der, "base64")).toString();
  const res = await new Promise((resolve, reject) => {
    const r = httpsRequest(origin.origin + "/v1/saml/start", { method: "GET", ca }, (answer) => {
      answer.resume();
      resolve(answer);
    });
    r.on("error", reject);
    r.end();
  });
  assert.equal(res.statusCode, 302);
  for (const line of res.headers["set-cookie"] ?? []) {
    const [pair, ...attrs] = line.split(";").map((v) => v.trim());
    const at = pair.indexOf("=");
    const name = pair.slice(0, at), value = pair.slice(at + 1);
    assert.equal(name, "__Host-freightctl-saml");
    assert.ok(attrs.includes("Secure") && attrs.includes("HttpOnly") && attrs.includes("SameSite=None") && attrs.includes("Path=/"));
    await context.addCookies([{ name, value, url: origin.origin + "/", secure: true, httpOnly: true, sameSite: "None" }]);
  }
  return new URL(res.headers.location);
}
async function keycloakForms(page, origin) {
  await page.waitForURL((u) => u.origin === idp.origin);
  await page.locator('input[name="username"]').fill("ana");
  await page.locator('input[name="password"]').fill(password);
  await page.locator('input[name="password"]').press("Enter");
  const next = await Promise.race([
    page.locator('input[name="otp"]').waitFor().then(() => "code"),
    page.waitForURL((u) => u.origin === origin.origin).then(() => "back"),
  ]);
  if (next === "code") {
    const code = await totp();
    codes.push(code);
    await page.locator('input[name="otp"]').fill(code);
    await page.locator('input[name="otp"]').press("Enter");
    await page.waitForURL((u) => u.origin === origin.origin);
  }
  return next === "code";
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
    args: ["--ignore-certificate-errors-spki-list=" + pins, "--disable-background-networking", "--disable-component-update", "--disable-sync", "--renderer-process-limit=1", "--js-flags=--max-old-space-size=128"],
  });
  summary.browser = browser.version();

  summary.phase = "gold";
  const page = await person(browser, gold);
  summary.asked_code = await keycloak(page, gold);
  assert.ok(summary.asked_code, "Keycloak never asked for the code freightctl requires");
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  summary.signed_in = true;
  await accessible(page, "workspace after the step-up sign-in");

  if (config.strip_request) {
    summary.phase = "stripped";
    const sly = await person(browser, gold);
    // freightctl's request leaves it intact; this browser's own context
    // starts the sign-in (keeping freightctl's attempt cookie), strips the
    // RequestedAuthnContext from the redirect and goes on to Keycloak.
    const target = await startByHand(sly.context(), gold);
    assert.equal(target.origin, idp.origin);
    const raw = inflateRawSync(Buffer.from(target.searchParams.get("SAMLRequest"), "base64")).toString("utf8");
    const bare = raw.replace(/<samlp:RequestedAuthnContext[\s\S]*?<\/samlp:RequestedAuthnContext>/, "");
    summary.stripped = bare !== raw;
    assert.ok(summary.stripped, "no requested context to strip");
    target.searchParams.set("SAMLRequest", deflateRawSync(Buffer.from(bare, "utf8")).toString("base64"));
    await sly.goto(target.toString());
    summary.stripped_asked_code = await keycloakForms(sly, gold);
    await sly.getByText("This workspace needs the extra sign-in step at your organization", { exact: false }).waitFor();
    const back = new URL(sly.url());
    assert.equal(back.pathname + back.search + back.hash, "/", "the refusal stays in the address bar");
    await sly.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
    summary.refused_stripped = true;
    await accessible(sly, "sign-in page after the stripped request");
  }

  if (platinum) {
    summary.phase = "platinum";
    const refused = await person(browser, platinum);
    summary.refused_asked_code = await keycloak(refused, platinum);
    await refused.getByText("This workspace needs the extra sign-in step at your organization", { exact: false }).waitFor();
    const back = new URL(refused.url());
    assert.equal(back.pathname + back.search + back.hash, "/", "the refusal stays in the address bar");
    await refused.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
    summary.refused = true;
    await accessible(refused, "sign-in page after the step was not confirmed");
  }

  if (otpOnly) {
    summary.phase = "otp-only";
    const plain = await person(browser, otpOnly);
    summary.otp_only_asked_code = await keycloak(plain, otpOnly);
    await plain.getByText("This workspace needs the extra sign-in step at your organization", { exact: false }).waitFor();
    const again = new URL(plain.url());
    assert.equal(again.pathname + again.search + again.hash, "/", "the refusal stays in the address bar");
    summary.refused_without_otp = true;
    await accessible(plain, "sign-in page after the code was never asked for");
  }

  assert.equal(summary.external_requests, 0);
  assert.equal(summary.secret_in_url, false);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
