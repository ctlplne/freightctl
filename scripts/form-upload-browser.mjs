// Native served-browser proof that a large file sent through a form link
// survives a broken line and a closed page. A real Chromium-family browser
// drives the embedded UI served by the real HTTPS API on real PostgreSQL.
// The line is cut in the middle of the file: the page says so, keeps what
// arrived and goes on by itself when the line is back. Then the page is
// closed in the middle; the person opens the link again, chooses the same
// file, and it goes on from where it stopped.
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
const info = await lstat(config.link_file);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && config.link_file.startsWith(config.private + "/"));
const link = await readFile(config.link_file, "utf8");
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, recovered: false, remembered: false, private_storage: false, accessibility: 0, external_requests: 0 };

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
    args: ["--ignore-certificate-errors-spki-list=" + pin, "--disable-background-networking", "--disable-component-update", "--disable-sync", "--renderer-process-limit=1"],
  });
  summary.browser = browser.version();
  const context = await browser.newContext({ serviceWorkers: "block" });
  context.setDefaultTimeout(60000);
  context.on("request", (r) => {
    if (new URL(r.url()).origin !== origin.origin) summary.external_requests++;
  });
  const isPiece = (r) => r.request().method() === "PATCH" && r.status() === 200;
  async function begin(page) {
    await page.goto(link);
    const fill = page.getByRole("form", { name: "Fill in Large files" });
    await fill.getByLabel(/^Files \(/).setInputFiles([config.file]);
    await fill.getByRole("button", { name: "Send" }).click();
  }

  summary.phase = "line-breaks";
  const first = await context.newPage();
  const second = first.waitForResponse((r) => isPiece(r) && r.request().headers()["upload-offset"] !== "0");
  await begin(first);
  await second;
  await context.setOffline(true);
  const interrupted = first.getByText("The connection is interrupted. What arrived is safe, and it goes on by itself once you are online again.", { exact: false });
  await interrupted.waitFor();
  await first.evaluate(axe.source);
  const wrong = await first.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(wrong, [], "accessibility while waiting for the line");
  summary.accessibility++;
  const next = first.waitForResponse(isPiece);
  await context.setOffline(false);
  await next;
  await interrupted.waitFor({ state: "detached" });
  summary.recovered = true;

  summary.phase = "page-closed";
  await context.setOffline(true);
  await first.close();
  const again = await context.newPage();
  await context.setOffline(false);
  await again.goto(origin.origin + "/");
  const kept = await again.evaluate(() => JSON.stringify({ ...localStorage }));
  assert.match(kept, /freightctl-form-sends/);
  for (const told of ["large.csv", "Large files", link.split("/").at(-1)]) assert.ok(!kept.includes(told), "the browser keeps something readable");
  summary.private_storage = true;

  summary.phase = "page-reopened";
  const asked = again.waitForResponse((r) => r.request().method() === "GET" && r.url().endsWith("/file") && r.status() === 200);
  await again.goto("about:blank");
  await begin(again);
  const from = (await (await asked).json()).committed_offset;
  assert.ok(from > 0, "the file began at zero again");
  summary.remembered = true;
  await again.getByRole("region", { name: "Your submission receipt" }).getByText("Its review has started.", { exact: false }).waitFor({ timeout: 90000 });
  assert.equal(await again.evaluate(() => localStorage.length), 0, "a finished file is forgotten");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
