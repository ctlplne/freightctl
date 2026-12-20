// Native served-browser proof for an identity-provider button. A real
// Chromium-family browser opens the embedded UI served by the real HTTPS API
// on real PostgreSQL and follows the provider's button through a stock IdP
// (config.provider "oidc": Dex, pinned by digest, backed by stock OpenLDAP;
// "saml": Keycloak, pinned by digest). A person in no delegated group comes
// back to the sign-in page with the reason in words and a clean address bar;
// an operator lands in the workspace on the Strict session cookie, which
// survives a reload and ends on sign-out. Only the freightctl and IdP origins
// are reached; no password appears in an address. freightctl is served as
// localhost and the IdP as 127.0.0.1, so every return trip crosses sites, as
// it does when the IdP is another organization's server.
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
const provider = {
  oidc: { button: "Sign in with your organization's account", href: "/v1/oidc/start" },
  saml: { button: "Sign in with single sign-on (SAML)", href: "/v1/saml/start" },
}[config.provider];
assert.ok(provider, "unknown provider");
assert.ok(["login", "username"].includes(config.provider_user_field));
const idp = new URL(config.provider_origin);
for (const [u, raw] of [[origin, config.origin], [idp, config.provider_origin]]) {
  assert.equal(u.origin, raw);
  assert.equal(u.protocol, "https:");
}
assert.equal(origin.hostname, "localhost");
assert.equal(idp.hostname, "127.0.0.1");
async function secret(path) {
  const info = await lstat(path);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size > 0 && info.size <= 512);
  return (await readFile(path, "utf8")).trim();
}
const ana = await secret(config.ana_password);
const carl = await secret(config.carl_password);
const spki = (der) => createHash("sha256").update(new X509Certificate(Buffer.from(der, "base64")).publicKey.export({ type: "spki", format: "der" })).digest("base64");
const pins = [spki(config.certificate_der), spki(config.provider_certificate_der)].join(",");
const summary = { phase: "launch", browser: "", node: process.version, choices: false, no_role: false, signed_in: false, restored: false, signed_out: false, password_in_url: false, accessibility: 0, external_requests: 0 };
const button = provider.button;

async function accessible(page, label) {
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}
// Each person gets a fresh context: no cookie from one sign-in helps another.
async function person(browser) {
  const context = await browser.newContext({ serviceWorkers: "block" });
  context.setDefaultTimeout(20000);
  await context.route("**/*", (route) => {
    const url = route.request().url();
    if (url.includes(ana) || url.includes(carl)) summary.password_in_url = true;
    const o = new URL(url).origin;
    if (o !== origin.origin && o !== idp.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  return context.newPage();
}
// The provider's own page is not freightctl's: it is driven by its stock
// field names and only after the browser has really left for the provider.
// Enter submits its form, as a person would.
async function providerSignIn(page, user, password) {
  await page.getByRole("region", { name: "Other ways to sign in" }).getByRole("link", { name: button }).click();
  await page.waitForURL((u) => u.origin === idp.origin);
  await page.locator(`input[name="${config.provider_user_field}"]`).fill(user);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('input[name="password"]').press("Enter");
  await page.waitForURL((u) => u.origin === origin.origin);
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

  summary.phase = "choices";
  const refused = await person(browser);
  await refused.goto(origin.origin + "/");
  const choices = refused.getByRole("region", { name: "Other ways to sign in" });
  await choices.getByRole("link", { name: button }).waitFor();
  assert.equal(await choices.getByRole("link", { name: button }).getAttribute("href"), provider.href);
  assert.equal(await choices.getByRole("link").count(), 1, "a button shows for a provider this server does not have");
  assert.equal(await choices.getByRole("form", { name: "Directory sign-in" }).count(), 0, "a directory form shows without a directory");
  summary.choices = true;
  await accessible(refused, "sign-in page with the provider button");

  summary.phase = "no-role";
  await providerSignIn(refused, "carl", carl);
  await refused.getByText("Your organization's account is not in a group that may use this workspace.", { exact: false }).waitFor();
  const back = new URL(refused.url());
  assert.equal(back.pathname + back.search + back.hash, "/", "the refusal stays in the address bar");
  await refused.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  summary.no_role = true;
  await accessible(refused, "sign-in page after a provider refusal");

  summary.phase = "signed-in";
  const page = await person(browser);
  await page.goto(origin.origin + "/");
  await providerSignIn(page, "ana", ana);
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  summary.signed_in = true;

  // The session is the protected cookie, not page memory: a reload keeps it.
  summary.phase = "restored";
  await page.reload();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  summary.restored = true;

  summary.phase = "signed-out";
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await page.reload();
  await page.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  summary.signed_out = true;

  assert.equal(summary.external_requests, 0);
  assert.equal(summary.password_in_url, false);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
