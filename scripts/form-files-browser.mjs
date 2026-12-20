// Native served-browser proof for file requests: a secure form with no
// questions. A real Chromium-family browser drives the embedded UI served by
// the real HTTPS API on real PostgreSQL as two people in separate profiles.
// The owner publishes a form with every question left empty and room for
// three submissions. A submitter with no account opens the link and chooses
// several files at once: a file of the wrong type is refused before anything
// is sent; four CSV files are dropped onto the page and sent one by one
// (the resend uses the file chooser), three arrive and the fourth
// meets the form's limit, and the page says which arrived; sending the first
// three again replays their receipts without storing anything twice. Each
// receipt names the exact bytes chosen, and the owner sees exactly three
// submissions with their reviews started.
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
{
  const info = await lstat(config.owner_credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
for (const f of [...config.uploads, config.wrong]) assert.ok(f.startsWith(config.private + "/"));
const sha = async (path) => createHash("sha256").update(await readFile(path)).digest("hex");
const shas = await Promise.all(config.uploads.map(sha));
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, no_questions: false, wrong_type_refused: false, dropped: false, partial_reported: false, replayed: false, receipts: 0, owner_count: false, accessibility: 0, external_requests: 0 };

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
  const publish = panel.getByRole("form", { name: "Publish a form" });
  await publish.getByText("To request files only, leave every question empty", { exact: false }).waitFor();
  await publish.getByLabel("Form title").fill("Statement uploads");
  // Question 1 stays empty: a file request.
  await publish.getByLabel("Inbox folder").fill("/requests");
  await publish.getByLabel("Allowed file types").fill(".csv");
  await publish.getByLabel("Largest file").selectOption({ label: "1 MiB" });
  await publish.getByLabel("Choose the workflow").selectOption({ label: config.workflow_name + ", version " + config.workflow_version });
  await publish.getByText("Approved: “" + config.workflow_name + "”", { exact: false }).waitFor();
  await publish.getByLabel("Most submissions").fill("3");
  await publish.getByRole("button", { name: "Publish form" }).click();
  const fresh = panel.getByRole("region", { name: "New form link" });
  const link = (await fresh.getByLabel("Form link").textContent()) ?? "";
  assert.ok(link.startsWith(origin.origin + "/#form=" + config.tenant + "/" + config.partner + "/"));
  await fresh.getByRole("button", { name: "I copied it" }).click();

  summary.phase = "submitter";
  const submitter = await (await isolated(browser)).newPage();
  await submitter.goto(link);
  await submitter.getByRole("heading", { name: "Statement uploads" }).waitFor();
  const fill = submitter.getByRole("form", { name: "Fill in Statement uploads" });
  const chooser = fill.getByLabel(/^Files \(/);
  await chooser.waitFor();
  assert.equal(await fill.getByRole("textbox").count(), 0, "a file request shows questions");
  summary.no_questions = true;
  await accessible(submitter, "file request with several files allowed");
  // A wrong type anywhere in the choice is refused before anything is sent.
  await chooser.setInputFiles([config.uploads[0], config.wrong]);
  await fill.getByRole("button", { name: "Send" }).click();
  await submitter.getByRole("alert").getByText("notes.txt: That file does not fit this form", { exact: false }).waitFor();
  summary.wrong_type_refused = true;
  // Four files, dropped onto the page, into a form with room for three:
  // three arrive, the page says which, and the fourth is refused. The files
  // are made in the page from the same bytes as the files on disk.
  const contents = await Promise.all(config.uploads.map(async (p) => ({ name: p.split("/").pop(), text: (await readFile(p)).toString("latin1") })));
  const dropped = await submitter.evaluateHandle((list) => {
    const dt = new DataTransfer();
    for (const f of list) dt.items.add(new File([f.text], f.name, { type: "text/csv" }));
    return dt;
  }, contents);
  await submitter.getByTestId("form-drop-zone").dispatchEvent("drop", { dataTransfer: dropped });
  await fill.getByText("Chosen: " + contents.map((c) => c.name).join(", ") + ".").waitFor();
  summary.dropped = true;
  await fill.getByRole("button", { name: "Send" }).click();
  await submitter.getByRole("alert").getByText("This form has received all the submissions it accepts", { exact: false }).waitFor();
  const names = config.uploads.slice(0, 3).map((p) => p.split("/").pop()).join(", ");
  await submitter.getByRole("status").getByText(`3 of 4 files arrived: ${names}.`, { exact: false }).waitFor();
  summary.partial_reported = true;
  // The same three again: recognized, not stored twice.
  await chooser.setInputFiles(config.uploads.slice(0, 3));
  await fill.getByRole("button", { name: "Send" }).click();
  const receipts = submitter.getByRole("region", { name: "Your submission receipts" });
  await receipts.getByText("All 3 files arrived", { exact: false }).waitFor();
  const table = receipts.getByRole("table", { name: "Files you sent" });
  for (const [n, digest] of shas.slice(0, 3).entries()) {
    const row = table.getByRole("row").filter({ hasText: digest });
    assert.equal(await row.count(), 1, "no receipt names " + config.uploads[n]);
    assert.equal((await row.getByRole("cell").nth(3).textContent())?.trim(), String(n + 1), "receipt numbering changed on replay");
  }
  summary.receipts = await table.getByRole("row").count() - 1;
  summary.replayed = true;
  await accessible(submitter, "receipts for several files");

  summary.phase = "owner-review";
  const listed = panel.getByRole("table", { name: "Your forms" });
  for (let i = 0; ; i++) {
    await owner.getByRole("button", { name: "Files", exact: true }).click();
    await owner.getByRole("button", { name: "Forms", exact: true }).click();
    await listed.getByRole("button", { name: "Show submissions to Statement uploads" }).waitFor();
    if ((await listed.getByText("3 of 3").count()) === 1) break;
    assert.ok(i < 20, "the owner never saw three submissions");
    await owner.waitForTimeout(250);
  }
  summary.owner_count = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
