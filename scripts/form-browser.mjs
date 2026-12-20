// Native served-browser proof for secure forms. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL as two people in separate profiles: a form owner who publishes
// a form bound to an approved workflow, and a submitter with no account who
// opens the link, has a wrong answer refused, then answers and sends one file.
// The owner sees the submission start its workflow, downloads the
// formula-safe CSV natively and closes the form; the link then stops working.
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
for (const v of [config.tenant, config.partner, config.workflow_id]) assert.match(v, uuid);
{
  const info = await lstat(config.owner_credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
assert.ok(config.upload.startsWith(config.private + "/") && config.export.startsWith(config.private + "/"));
const upload = await readFile(config.upload);
const uploadSHA = createHash("sha256").update(upload).digest("hex");
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, form_id_prefix: "", file_sha256: "", refusals: [], secret_left_address_bar: false, started: false, csv_neutralized: false, accessibility: 0, external_requests: 0 };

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

  summary.phase = "owner-publish";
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
  await panel.getByText("No forms yet.").waitFor();
  const publish = panel.getByRole("form", { name: "Publish a form" });
  await publish.getByLabel("Form title").fill("Supplier invoices");
  await publish.getByLabel("Instructions for the person filling it in").fill("Send one invoice as CSV.\nWe check it before paying.");
  await publish.getByLabel("Question 1", { exact: true }).fill("Company");
  await publish.getByRole("button", { name: "Add a question" }).click();
  await publish.getByLabel("Question 2", { exact: true }).fill("Invoice total");
  await publish.getByLabel("Answer type for question 2").selectOption({ label: "Number" });
  await publish.getByLabel("Question 2 is required").check();
  await publish.getByRole("button", { name: "Add a question" }).click();
  await publish.getByLabel("Question 3", { exact: true }).fill("I may share this file");
  await publish.getByLabel("Answer type for question 3").selectOption({ label: "Tick box" });
  await publish.getByLabel("Question 3 is required", { exact: false }).check();
  // The inbox is chosen from Files and the workflow from the approved
  // ones: nothing is typed or copied.
  await publish.getByRole("button", { name: "Choose the inbox from Files" }).click();
  const picker = publish.getByRole("group", { name: "Choose a folder" });
  await picker.getByRole("button", { name: "Open forms" }).click();
  await picker.getByRole("button", { name: "Use /forms" }).click();
  assert.equal(await publish.getByLabel("Inbox folder").inputValue(), "/forms");
  await publish.getByLabel("Allowed file types").fill(".csv");
  await publish.getByLabel("Largest file").selectOption({ label: "1 MiB" });
  // The form offers only sizes this server stores (8 MiB in this fixture).
  assert.deepEqual(await publish.getByLabel("Largest file").locator("option").allTextContents(), ["1 MiB", "8.0 MiB (this server's largest)"]);
  assert.ok(await publish.getByRole("button", { name: "Publish form" }).isDisabled(), "publishing waits for a checked workflow");
  await publish.getByLabel("Choose the workflow").selectOption({ label: config.workflow_name + ", version " + config.workflow_version });
  await publish.getByText("Approved: “" + config.workflow_name + "”", { exact: false }).waitFor();
  assert.equal(await publish.getByLabel("Workflow ID").inputValue(), config.workflow_id);
  await publish.getByLabel("Most submissions").fill("5");
  // A passcode on top of the link, shown once and sent separately.
  await publish.getByLabel("Ask submitters for a passcode too").check();
  await publish.getByRole("button", { name: "Publish form" }).click();
  const fresh = panel.getByRole("region", { name: "New form link" });
  const link = (await fresh.getByLabel("Form link").textContent()) ?? "";
  const passcode = (await fresh.getByLabel("Form passcode").textContent()) ?? "";
  assert.match(passcode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/, "the passcode is shown once beside the link");
  assert.ok(!link.includes(passcode), "the passcode never travels in the link");
  assert.ok(link.startsWith(origin.origin + "/#form=" + config.tenant + "/" + config.partner + "/"));
  summary.form_id_prefix = link.split("/")[5].slice(0, 8);
  await panel.getByRole("table", { name: "Your forms" }).getByText("Open", { exact: true }).waitFor();
  await accessible(owner, "owner with a published form");
  await fresh.getByRole("button", { name: "I copied it" }).click();

  summary.phase = "submitter";
  const submitter = await (await isolated(browser)).newPage();
  await submitter.goto(link);
  await submitter.getByRole("heading", { name: "Supplier invoices" }).waitFor();
  await submitter.waitForURL(origin.origin + "/");
  summary.secret_left_address_bar = !submitter.url().includes("#form=");
  assert.ok(summary.secret_left_address_bar);
  await submitter.getByText("We check it before paying.", { exact: false }).waitFor();
  const fill = submitter.getByRole("form", { name: "Fill in Supplier invoices" });
  await fill.getByLabel("Company", { exact: false }).fill('=HYPERLINK("https://example.invalid")');
  await fill.getByLabel("Invoice total", { exact: false }).fill("12,50");
  await fill.getByLabel("I may share this file", { exact: false }).check();
  await fill.getByLabel(/^File \(/).setInputFiles(config.upload);
  await fill.getByRole("button", { name: "Send" }).click();
  await submitter.getByRole("alert").getByText("Some answers need attention.").waitFor();
  assert.equal(await fill.getByLabel("Invoice total", { exact: false }).getAttribute("aria-invalid"), "true");
  summary.refusals.push("answer_needs_attention");
  await accessible(submitter, "form with an answer needing attention");
  await fill.getByLabel("Invoice total", { exact: false }).fill("-12.50");
  // A wrong passcode is refused with what to do next; the right one, typed
  // in lower case, is accepted.
  const wrong = passcode.startsWith("0") ? "11111-11111" : "00000-00000";
  await fill.getByLabel("Passcode", { exact: false }).fill(wrong);
  await fill.getByRole("button", { name: "Send" }).click();
  await submitter.getByRole("alert").getByText("That passcode was not accepted.", { exact: false }).waitFor();
  summary.refusals.push("form_passcode_rejected");
  await fill.getByLabel("Passcode", { exact: false }).fill(passcode.toLowerCase());
  await fill.getByRole("button", { name: "Send" }).click();
  const receipt = submitter.getByRole("region", { name: "Your submission receipt" });
  await receipt.getByText("Its review has started.").waitFor();
  summary.file_sha256 = (await receipt.getByLabel("File fingerprint").textContent()) ?? "";
  assert.equal(summary.file_sha256, uploadSHA, "the receipt names the exact bytes chosen");
  await accessible(submitter, "submission receipt");

  summary.phase = "owner-review";
  const listed = panel.getByRole("table", { name: "Your forms" });
  for (let i = 0; ; i++) {
    await owner.getByRole("button", { name: "Files", exact: true }).click();
    await owner.getByRole("button", { name: "Forms", exact: true }).click();
    await listed.getByRole("button", { name: "Show submissions to Supplier invoices" }).waitFor();
    if ((await listed.getByText("1 of 5").count()) === 1) break;
    assert.ok(i < 20, "the owner never saw the submission");
    await owner.waitForTimeout(250);
  }
  await listed.getByRole("button", { name: "Show submissions to Supplier invoices" }).click();
  const rows = panel.getByRole("table", { name: "Form submissions" });
  await rows.getByText("Workflow started").waitFor();
  await rows.getByText(uploadSHA).waitFor();
  summary.started = true;
  const [csv] = await Promise.all([owner.waitForEvent("download"), panel.getByRole("link", { name: "Download all as CSV" }).click()]);
  await csv.saveAs(config.export);
  const exported = (await readFile(config.export, "utf8")).split("\n");
  summary.csv_neutralized = exported[1].includes(`"'=HYPERLINK(""https://example.invalid"")"`) && exported[1].includes(",-12.50,") && exported[2].startsWith("# end,1");
  assert.ok(summary.csv_neutralized, "the CSV export neutralizes the formula and is complete");
  await accessible(owner, "owner reviewing submissions");
  await listed.getByRole("button", { name: "Close Supplier invoices" }).click();
  await owner.getByText("Closed “Supplier invoices”.", { exact: false }).waitFor();

  summary.phase = "submitter-after-close";
  const late = await (await isolated(browser)).newPage();
  await late.goto(link);
  await late.getByRole("alert").getByText("This form is closed or has expired.", { exact: false }).waitFor();
  summary.refusals.push("form_closed");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
