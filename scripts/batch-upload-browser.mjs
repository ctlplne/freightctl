// Native served-browser proof for batch upload. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL: the account opens a folder, drops two files and one that is
// too large onto the drop zone, uploads the batch, then chooses three more
// files at once (one of them already exists on the server) and uploads
// those. Every accepted file must be the exact bytes on the server; the
// existing file must stay untouched and its row must say why it failed.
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
for (const v of [config.tenant, config.partner]) assert.match(v, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
const info = await lstat(config.credential);
assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, dropped: 0, chosen: 0, refused_in_page: 0, failed_on_server: 0, search_results: 0, cut_at: 0, uploaded_earlier: 0, resumed: false, expired_shown: false, accessibility: 0, external_requests: 0, phase_ms: {} };
const started = Date.now();
function phase(name) {
  summary.phase_ms[summary.phase] = Date.now() - started;
  summary.phase = name;
}
const prefix = `${origin.origin}/v1/tenants/${config.tenant}/partners/${config.partner}`;
async function json(path) {
  return page.evaluate(async (url) => {
    const r = await fetch(url, { credentials: "same-origin" });
    if (!r.ok) throw new Error("read " + r.status);
    return r.json();
  }, prefix + path);
}
// Waits for promise, failing after ms; the timer is cleared either way so
// it cannot keep Node alive after the walk ends.
async function within(promise, ms, what) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => (timer = setTimeout(() => reject(new Error("timed out waiting for " + what)), ms)))]);
  } finally {
    clearTimeout(timer);
  }
}

async function accessible(page, label) {
  await page.evaluate(axe.source);
  const r = await page.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } })).violations.map((v) => v.id));
  assert.deepEqual(r, [], label + " accessibility");
  summary.accessibility++;
}

let browser, page;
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
  page = await context.newPage();
  await page.goto(origin.origin + "/");
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(config.credential);
  await form.getByRole("button", { name: "Connect" }).click();
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await page.getByRole("button", { name: "inbound folder" }).click();
  const batch = page.getByRole("region", { name: "Upload several files" });
  await batch.getByRole("heading", { name: "Upload several files into /inbound" }).waitFor();

  phase("drop");
  const dropped = [];
  for (const f of [...config.drop, config.too_large]) dropped.push({ name: f.name, b64: (await readFile(f.path)).toString("base64") });
  const transfer = await page.evaluateHandle((files) => {
    const dt = new DataTransfer();
    for (const f of files) dt.items.add(new File([Uint8Array.from(atob(f.b64), (c) => c.charCodeAt(0))], f.name));
    return dt;
  }, dropped);
  await page.dispatchEvent('[data-testid="drop-zone"]', "dragover", { dataTransfer: transfer });
  await page.dispatchEvent('[data-testid="drop-zone"]', "drop", { dataTransfer: transfer });
  const rows = batch.getByRole("table", { name: "Files in this batch" });
  await batch.getByText(`${config.drop.length} of ${config.drop.length + 1} files ready to upload into /inbound.`).waitFor();
  await rows.getByText("is too large", { exact: false }).waitFor();
  summary.refused_in_page++;
  await accessible(page, "dropped batch before upload");
  await batch.getByRole("button", { name: `Upload ${config.drop.length} files` }).click();
  await batch.getByRole("status").getByText(`Finished: ${config.drop.length} of ${config.drop.length} uploaded.`).waitFor({ timeout: 60000 });
  summary.dropped = await rows.getByText("Uploaded", { exact: true }).count();
  assert.equal(summary.dropped, config.drop.length);
  const listing = page.getByRole("table").filter({ has: page.locator("caption", { hasText: "Published files in /inbound" }) });
  for (const f of config.drop) await listing.getByRole("link", { name: "Download " + f.name, exact: true }).waitFor();
  await accessible(page, "dropped batch uploaded");

  phase("choose");
  await batch.getByRole("button", { name: "Clear" }).click();
  await batch.getByLabel("Choose files").setInputFiles([...config.choose.map((f) => f.path), config.existing.path]);
  const total = config.choose.length + 1;
  await batch.getByText(`${total} of ${total} files ready to upload into /inbound.`).waitFor();
  await batch.getByRole("button", { name: `Upload ${total} files` }).click();
  await batch.getByRole("status").getByText(`Finished: ${config.choose.length} of ${total} uploaded, 1 failed.`).waitFor({ timeout: 60000 });
  summary.chosen = await rows.getByText("Uploaded", { exact: true }).count();
  summary.failed_on_server = await rows.getByText("Failed", { exact: true }).count();
  assert.equal(summary.chosen, config.choose.length);
  assert.equal(summary.failed_on_server, 1);
  await rows.getByText("Something with this name already exists in this folder.", { exact: false }).waitFor();
  for (const f of config.choose) await listing.getByRole("link", { name: "Download " + f.name, exact: true }).waitFor();
  await accessible(page, "chosen batch with one failure");

  phase("search");
  const finder = page.getByRole("search", { name: "Find files by name" });
  await finder.getByLabel("Find by name below /inbound").fill("CHOOSE");
  await finder.getByRole("button", { name: "Search" }).click();
  const found = page.getByRole("table", { name: "Search results for CHOOSE" });
  for (const f of config.choose) await found.getByRole("link", { name: "Download " + f.name, exact: true }).waitFor();
  summary.search_results = await found.locator("tbody tr").count();
  assert.equal(summary.search_results, config.choose.length);
  await page.getByText(`${config.choose.length} results for “CHOOSE” in /inbound.`).waitFor();
  await accessible(page, "search results");

  phase("interrupted");
  // The page goes away in the middle of the large file's second chunk, like
  // a crash or a closed laptop: the chunk is held in flight and the page
  // reloads. The page keeps nothing; the server keeps the saved uploads.
  await batch.getByRole("button", { name: "Clear" }).click();
  let patches = 0, release, reached;
  const gate = new Promise((resolve) => (release = resolve));
  const held = new Promise((resolve) => (reached = resolve));
  await page.route("**/uploads/*", async (route) => {
    if (route.request().method() === "PATCH" && ++patches === 3) {
      reached();
      await gate;
      try {
        await route.abort("connectionreset");
      } catch {}
    } else await route.continue();
  });
  const resumePaths = config.resume.map((f) => f.path);
  await batch.getByLabel("Choose files").setInputFiles(resumePaths);
  await batch.getByRole("button", { name: `Upload ${config.resume.length} files` }).click();
  await within(held, 60000, "the large file's second chunk");
  await page.reload();
  release();
  await page.unroute("**/uploads/*");
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
  const mine = async () => (await json("/uploads")).uploads.filter((u) => /^\/inbound\/resume-/.test(u.path));
  const before = await mine();
  const [a, b, c] = config.resume.map((f) => before.filter((u) => u.path === "/inbound/" + f.name));
  assert.ok(a.length === 1 && a[0].state === "completed", "the first file finished before the cut");
  assert.ok(b.length === 1 && b[0].state === "open" && b[0].committed_offset > 0 && b[0].committed_offset < b[0].expected_size, "the cut left a confirmed prefix of the large file");
  assert.equal(c.length, 0, "the last file had not started");
  summary.cut_at = b[0].committed_offset;

  phase("resumed");
  await page.getByRole("button", { name: "inbound folder" }).click();
  await batch.getByRole("heading", { name: "Upload several files into /inbound" }).waitFor();
  await batch.getByLabel("Choose files").setInputFiles(resumePaths);
  await batch.getByRole("button", { name: `Upload ${config.resume.length} files` }).click();
  await batch.getByRole("status").getByText(`Finished: ${config.resume.length} of ${config.resume.length} uploaded.`).waitFor({ timeout: 60000 });
  summary.uploaded_earlier = await rows.getByText("Uploaded before the interruption.", { exact: true }).count();
  assert.equal(summary.uploaded_earlier, 1);
  await rows.getByText(`Continuing its saved upload from byte ${summary.cut_at}.`, { exact: true }).waitFor();
  const after = await mine();
  assert.equal(after.length, 3, "choosing the files again started new uploads");
  assert.ok(after.some((u) => u.id === a[0].id && u.state === "completed"));
  assert.ok(after.some((u) => u.id === b[0].id && u.state === "completed"), "the large file did not finish its own saved upload");
  for (const f of config.resume) await listing.getByRole("link", { name: "Download " + f.name, exact: true }).waitFor();
  summary.resumed = true;
  await accessible(page, "batch continued after an interruption");

  phase("expired");
  // The saved uploads say when an unfinished one ends, and that one nobody
  // came back for has ended and why.
  await page.getByRole("button", { name: "Uploads", exact: true }).click();
  const saved = page.getByRole("table").filter({ hasText: "Saved uploads for this account" });
  const waiting = saved.getByRole("row").filter({ hasText: "/inbound/waiting.csv" });
  await waiting.getByText(/^expires \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/).waitFor();
  const ended = saved.getByRole("row").filter({ hasText: "/inbound/abandoned.csv" });
  await ended.getByText("expired", { exact: true }).waitFor();
  await ended.getByRole("button", { name: "Inspect upload" }).click();
  const details = page.getByRole("region", { name: "Saved upload details" });
  await details.getByText("Expired: nobody finished it in time, so its pieces were removed. Send the file again from the start.", { exact: true }).waitFor();
  assert.equal(await details.getByText("Expires", { exact: true }).count(), 0, "an ended upload still offers an end");
  assert.ok(config.waiting !== config.abandoned && (await json("/uploads")).uploads.some((u) => u.id === config.abandoned && u.expired === true && u.state === "aborted"));
  await accessible(page, "an expired upload");
  summary.expired_shown = true;

  assert.equal(summary.external_requests, 0);
  phase("complete");
} catch (e) {
  // Say where the batch stood; the table holds file names and states only.
  const batch = await page?.getByRole("region", { name: "Upload several files" }).textContent().catch(() => "");
  console.error("batch region at failure:", batch);
  throw e;
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
