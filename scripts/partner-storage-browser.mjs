// Native served-browser proof for storage limits per partner. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS API
// on real PostgreSQL: a tenant administrator sees what the tenant and each
// partner store, gives one a limit although the first answer gets lost, is
// told when somebody else changed it meanwhile, finds the partner in Attention
// once most of its limit is used, takes the limit away again, and makes one
// rule for every partner without a limit of its own.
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
const info = await lstat(config.credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, listed: false, lost_answer: false, conflict: false, warned: false, removed: false, ruled: false, accessibility: 0, external_requests: 0 };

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
  const context = await browser.newContext({ serviceWorkers: "block" });
  context.setDefaultTimeout(20000);
  await context.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin.origin) {
      summary.external_requests++;
      return route.abort();
    }
    return route.continue();
  });
  const page = await context.newPage();
  await page.goto(origin.origin + "/");
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(config.credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await page.getByRole("button", { name: "Partners", exact: true }).click();
  const region = page.getByRole("region", { name: "Storage per partner" });
  const payroll = region.locator("tbody tr", { hasText: "Payroll" });
  const cells = () => payroll.locator("td").allTextContents();
  const audit = async (what) => {
    await page.evaluate(axe.source);
    const found = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
    assert.deepEqual(found, [], what);
    summary.accessibility++;
  };

  summary.phase = "listed";
  await region.getByText("Your organization stores 195.3 KiB (200,000 bytes) in 1 file. The server sets it no limit of its own.", { exact: true }).waitFor();
  assert.deepEqual((await cells()).slice(0, 3), ["Payroll", "195.3 KiB (200,000 bytes) in 1 file", "No limit of its own"]);
  assert.equal(await region.locator("tbody tr").count(), 2);
  await audit("storage list accessibility");
  summary.listed = true;

  // The server takes the limit, but its answer never arrives. Saving again
  // asks for the same decision under the same key, so there is one, not two.
  summary.phase = "lost answer";
  await page.evaluate(() => {
    const real = window.fetch;
    window.sentLimits = [];
    window.fetch = async (url, init) => {
      const answer = await real(url, init);
      if (!/\/storage-(limit|rule)$/.test(String(url))) return answer;
      window.sentLimits.push([new Headers(init.headers).get("Idempotency-Key"), init.body, answer.status]);
      if (window.sentLimits.length === 1) throw new TypeError("connection reset");
      return answer;
    };
  });
  const sent = () => page.evaluate(() => window.sentLimits);
  const change = payroll.getByRole("button", { name: "Change limit of Payroll" });
  await change.click();
  const limit = region.getByRole("form", { name: "Storage limit of Payroll" });
  const size = limit.getByLabel("Most it may store");
  assert.equal(await size.evaluate((e) => e === document.activeElement), true);
  await size.fill("0");
  await limit.getByRole("button", { name: "Save limit" }).click();
  await region.getByRole("alert").getByText("Enter numbers of 1 or more, or leave a field empty for no such limit.").waitFor();
  assert.deepEqual(await sent(), []);
  await size.fill("300000");
  await limit.getByLabel("Unit").selectOption("bytes");
  await limit.getByLabel("Most files").fill("5");
  await audit("storage limit form accessibility");
  await limit.getByRole("button", { name: "Save limit" }).click();
  await region.getByRole("alert").getByText("The limit was not confirmed. Save again to ask for the same change once more.").waitFor();
  await limit.getByRole("button", { name: "Save limit" }).click();
  await region.getByRole("status").getByText("Payroll: At most 293.0 KiB (300,000 bytes) and 5 files. This holds from the next file on; files already stored are kept.", { exact: true }).waitFor();
  const [first, second, ...more] = await sent();
  assert.deepEqual(first, second);
  assert.deepEqual(more, []);
  assert.ok(first[0].startsWith("browser-storage-") && first[2] === 200);
  await payroll.getByText("At most 293.0 KiB (300,000 bytes) and 5 files", { exact: true }).waitFor();
  summary.lost_answer = true;

  // Somebody else changes the limit while this form is open.
  summary.phase = "conflict";
  await change.click();
  assert.equal(await size.inputValue(), "300000");
  assert.equal(await limit.getByLabel("Most files").inputValue(), "5");
  const other = await page.evaluate(async ({ url, target }) => {
    const session = await (await fetch("/v1/browser/session", { credentials: "same-origin" })).json();
    return (
      await fetch(`${url}/${target}/storage-limit`, {
        method: "PUT", credentials: "same-origin", body: JSON.stringify({ expected_revision: 1, max_bytes: 1048576 }),
        headers: { "Content-Type": "application/json", "Idempotency-Key": "somebody-else", "X-CSRF-Token": session.csrf_token },
      })
    ).status;
  }, { url: `/v1/tenants/${config.tenant}/partners/${config.partner}/partner-directory`, target: config.target });
  assert.equal(other, 200);
  await size.fill("7");
  await limit.getByRole("button", { name: "Save limit" }).click();
  await region.getByRole("alert").getByText("Somebody else changed this limit meanwhile.", { exact: false }).waitFor();
  await payroll.getByText("At most 1.0 MiB (1,048,576 bytes)", { exact: true }).waitFor();
  summary.conflict = true;

  // Attention warns once most of the limit is used, and not before.
  summary.phase = "warned";
  const attention = page.getByRole("region", { name: "Storage nearly full" });
  await page.getByRole("button", { name: "Attention", exact: true }).click();
  await attention.getByText("Nothing needs attention here.", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Partners", exact: true }).click();
  await change.click();
  assert.equal(await size.inputValue(), "1");
  assert.equal(await limit.getByLabel("Unit").inputValue(), "MiB");
  await size.fill("240000");
  await limit.getByLabel("Unit").selectOption("bytes");
  await limit.getByRole("button", { name: "Save limit" }).click();
  await payroll.getByText("At most 234.4 KiB (240,000 bytes)", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Attention", exact: true }).click();
  const warning = attention.locator("tbody tr");
  await warning.getByText("near_limit: 83 percent of the bytes the partner may store", { exact: true }).waitFor();
  assert.deepEqual((await warning.locator("td").allTextContents()).slice(0, 2), [config.target, "Payroll"]);
  assert.equal(await warning.count(), 1);
  await audit("storage warning accessibility");
  if (config.screenshot) await attention.screenshot({ path: config.screenshot.replace(/\.png$/, "-warning.png") });
  await page.getByRole("button", { name: "Partners", exact: true }).click();
  summary.warned = true;

  // Empty fields take the limit away.
  summary.phase = "removed";
  await change.click();
  assert.equal(await size.inputValue(), "240000");
  await size.fill("");
  await limit.getByRole("button", { name: "Save limit" }).click();
  await region.getByRole("status").getByText("Payroll: No limit of its own.", { exact: false }).waitFor();
  await payroll.getByText("No limit of its own", { exact: true }).waitFor();
  summary.removed = true;

  // One rule for all of them: the partner without a limit of its own is under
  // it, and near its end; a number of its own replaces the rule's.
  summary.phase = "ruled";
  await region.getByText("Every partner without a limit of its own: No limit.", { exact: false }).waitFor();
  const everybody = region.getByRole("button", { name: "Change the rule for every partner", exact: true });
  const rule = region.getByRole("form", { name: "Storage rule for every partner" });
  await everybody.click();
  const ruled = rule.getByLabel("Most it may store");
  assert.equal(await ruled.evaluate((e) => e === document.activeElement), true);
  assert.equal(await ruled.inputValue(), "");
  await ruled.fill("210000");
  await rule.getByLabel("Unit").selectOption("bytes");
  await rule.getByLabel("Most files").fill("9");
  await audit("storage rule form accessibility");
  // The list is read again after a change, and here that answer is slow. What
  // was just saved must show at once, and the form must start from it: from
  // the old list, a second change would blame somebody else for the first.
  const slowList = async () => {
    let answer;
    const slow = new Promise((resolve) => (answer = resolve));
    await page.route((url) => url.pathname.endsWith("/partner-directory/storage"), async (route) => {
      await slow;
      await route.fallback();
    });
    return answer;
  };
  let answer = await slowList();
  await rule.getByRole("button", { name: "Save limit" }).click();
  await region.getByRole("status").getByText("Every partner without a limit of its own: At most 205.1 KiB (210,000 bytes) and 9 files. This holds from the next file on; files already stored are kept.", { exact: true }).waitFor();
  assert.equal(await region.getByText("At most 205.1 KiB (210,000 bytes) and 9 files, by the rule for every partner", { exact: true }).count(), 2);
  await everybody.click();
  assert.equal(await ruled.inputValue(), "210000");
  await rule.getByRole("button", { name: "Cancel" }).click();
  answer();
  await page.getByRole("button", { name: "Attention", exact: true }).click();
  await warning.getByText("near_limit: 95 percent of the bytes the partner may store", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Partners", exact: true }).click();
  await change.click();
  assert.equal(await size.inputValue(), "");
  await size.fill("1");
  await limit.getByLabel("Unit").selectOption("MiB");
  answer = await slowList();
  await limit.getByRole("button", { name: "Save limit" }).click();
  await payroll.getByText("At most 1.0 MiB (1,048,576 bytes), and by the rule for every partner at most 9 files", { exact: true }).waitFor();
  await change.click();
  assert.equal(await size.inputValue(), "1");
  await limit.getByRole("button", { name: "Cancel" }).click();
  answer();
  await everybody.click();
  assert.equal(await ruled.inputValue(), "210000");
  assert.equal(await rule.getByLabel("Most files").inputValue(), "9");
  await rule.getByRole("button", { name: "Cancel" }).click();
  summary.ruled = true;
  if (config.screenshot) await page.screenshot({ path: config.screenshot, fullPage: true });
  summary.phase = "complete";
} finally {
  await writeFile(config.result, JSON.stringify(summary), { mode: 0o600 });
  await browser?.close();
}
