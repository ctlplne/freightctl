// Native served-browser proof for guest packages. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on real
// PostgreSQL, as three different people in three separate profiles: the
// sender and the named approver (each signed in with their own credential
// file) and the recipient (no account, opening the link). Each file arrives
// as a native download and Node's own SHA-256 checks it against the revision
// in the approved list. Then an account manager sets the partner's rule to
// two approvers, and a second package opens only after both named approvers
// approve it: the recipient is turned away after the first approval.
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
for (const v of [config.tenant, config.partner, config.approver_id, config.second_approver_id]) assert.match(v, uuid);
assert.equal(config.files.length, 2);
for (const f of config.files) {
  assert.match(f.id, uuid);
  assert.match(f.sha256, /^[0-9a-f]{64}$/);
}
for (const credential of [config.sender_credential, config.approver_credential, config.manager_credential, config.second_approver_credential]) {
  const info = await lstat(credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, downloads: 0, refusals: [], secret_left_address_bar: false, accessibility: 0, external_requests: 0, approved: false, two_approvers: false };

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

// signIn connects with a credential file; the sender stays on Files, where
// a package starts from a file's own row, and everyone else opens Guest
// packages.
async function signIn(browser, credential, openPackages = true) {
  const page = await (await isolated(browser)).newPage();
  await page.goto(origin.origin + "/");
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(credential);
  await form.getByRole("button", { name: "Connect" }).click();
  if (openPackages) await page.getByRole("button", { name: "Guest packages", exact: true }).click();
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

  summary.phase = "sender";
  const sender = await signIn(browser, config.sender_credential, false);
  // The first file comes from its own row in Files: nobody types an ID.
  await sender.getByRole("button", { name: "Guest package " + config.files[0].name, exact: true }).click();
  const panel = sender.getByRole("region", { name: "Guest packages" });
  await panel.getByText("No guest packages yet.").waitFor();
  const propose = panel.getByRole("form", { name: "Propose a guest package" });
  assert.equal(await propose.getByLabel("File 1 ID").inputValue(), config.files[0].id);
  assert.equal(await propose.getByLabel("File 1 saves as").inputValue(), config.files[0].name);
  await propose.getByLabel("Recipient").fill("Acme receiving desk");
  // The approver is picked by name from the colleagues who can approve;
  // nobody types an account ID. The sender is never offered as approver.
  const choose = propose.getByLabel("Choose an approver");
  await choose.waitFor();
  const offered = await choose.locator("option").allTextContents();
  assert.ok(offered.includes(`browser approver (${config.approver_id.slice(0, 8)})`), "the approver is offered by name: " + JSON.stringify(offered));
  assert.ok(!offered.some((o) => o.startsWith("browser sender")), "the sender is not offered");
  await choose.selectOption({ label: `browser approver (${config.approver_id.slice(0, 8)})` });
  assert.equal(await propose.getByLabel("Approver account ID").inputValue(), config.approver_id);
  // The second is chosen by browsing Files from the form.
  await propose.getByRole("button", { name: "Add a file" }).click();
  await propose.getByRole("button", { name: "Choose file 2 from Files" }).click();
  const picker = propose.getByRole("group", { name: "Choose file 2" });
  await picker.getByRole("button", { name: "Choose " + config.files[1].name, exact: true }).waitFor();
  await accessible(sender, "sender choosing a package file from Files");
  await picker.getByRole("button", { name: "Choose " + config.files[1].name, exact: true }).click();
  await picker.waitFor({ state: "detached" });
  assert.equal(await propose.getByLabel("File 2 ID").inputValue(), config.files[1].id);
  assert.equal(await propose.getByLabel("File 2 saves as").inputValue(), config.files[1].name);
  await propose.getByLabel("Expires after").selectOption({ label: "1 day" });
  await propose.getByLabel("Downloads allowed per file").fill("2");
  await propose.getByRole("button", { name: "Propose package" }).click();
  const fresh = panel.getByRole("region", { name: "New guest package" });
  const link = (await fresh.getByLabel("Package link").textContent()) ?? "";
  const passcode = (await fresh.getByLabel("Package passcode").textContent()) ?? "";
  assert.ok(link.startsWith(origin.origin + "/#package=" + config.tenant + "/" + config.partner + "/"));
  assert.match(passcode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  await panel.getByRole("table", { name: "Your guest packages" }).getByText("Waiting for approval").waitFor();
  await accessible(sender, "sender panel with a proposed package");

  summary.phase = "recipient-before-approval";
  const recipientContext = await isolated(browser);
  const recipient = await recipientContext.newPage();
  await recipient.goto(link);
  await recipient.getByRole("heading", { name: "Download a package" }).waitFor();
  await recipient.waitForURL(origin.origin + "/");
  summary.secret_left_address_bar = !recipient.url().includes("#package=");
  assert.ok(summary.secret_left_address_bar);
  const ask = recipient.getByRole("form", { name: "Open package with passcode" });
  await ask.getByLabel("Passcode").fill(passcode);
  await ask.getByRole("button", { name: "Open package" }).click();
  await recipient.getByRole("alert").getByText("This package is waiting for the sender's approver.", { exact: false }).waitFor();
  summary.refusals.push("package_awaiting_approval");
  await accessible(recipient, "recipient page before approval");

  summary.phase = "approver";
  const approver = await signIn(browser, config.approver_credential);
  const review = approver.getByRole("region", { name: "Guest packages" });
  await review.getByRole("button", { name: "Review package for Acme receiving desk" }).click();
  const details = review.getByRole("region", { name: "Guest package details" });
  const files = details.getByRole("table", { name: "Files in this package" });
  for (const f of config.files) await files.getByText(f.sha256).waitFor();
  await accessible(approver, "approver reviewing the exact list");
  await details.getByRole("button", { name: "Approve this exact list" }).click();
  await approver.getByText("Approved the package for Acme receiving desk", { exact: false }).waitFor();
  await review.getByRole("table", { name: "Your guest packages" }).getByText("Available").waitFor();
  summary.approved = true;

  summary.phase = "recipient";
  await ask.getByLabel("Passcode").fill("ZZZZZ-ZZZZZ");
  await ask.getByRole("button", { name: "Open package" }).click();
  await recipient.getByRole("alert").getByText("That passcode was not accepted", { exact: false }).waitFor();
  summary.refusals.push("share_passcode_rejected");
  await ask.getByLabel("Passcode").fill(passcode.toLowerCase().replace("-", " "));
  await ask.getByRole("button", { name: "Open package" }).click();
  const list = recipient.getByRole("table", { name: "Files you can download" });
  await list.getByText(config.files[1].name).waitFor();
  assert.equal(await list.getByRole("row").count(), 1 + config.files.length, "the recipient sees exactly this package's files");
  for (const f of config.files) {
    const [download] = await Promise.all([recipient.waitForEvent("download"), list.getByRole("button", { name: "Download " + f.name }).click()]);
    assert.equal(download.suggestedFilename(), f.name);
    const saved = await readFile(await download.path());
    assert.equal(saved.length, f.size);
    assert.equal(createHash("sha256").update(saved).digest("hex"), f.sha256);
    summary.downloads++;
    await recipient.getByRole("status", { name: "Download started" }).getByText("Downloads left for this file: 1.").waitFor();
  }
  await accessible(recipient, "recipient after downloads");

  summary.phase = "sender-review";
  const open = panel.getByRole("button", { name: "Details for package for Acme receiving desk" });
  const attempts = panel.getByRole("list", { name: "Package download attempts" });
  for (let i = 0; ; i++) {
    await open.click();
    if ((await attempts.getByText("Completed", { exact: false }).count()) === 2) break;
    assert.ok(i < 20, "completed retrievals not shown");
    await sender.waitForTimeout(250);
  }
  await panel.getByRole("button", { name: "Recall package for Acme receiving desk" }).click();
  await sender.getByText("Recalled the package for Acme receiving desk", { exact: false }).waitFor();
  await panel.getByRole("table", { name: "Your guest packages" }).getByText("Recalled").waitFor();
  await accessible(sender, "sender panel after recall");

  summary.phase = "after-recall";
  await list.getByRole("button", { name: "Download " + config.files[0].name }).click();
  await recipient.getByRole("alert").getByText("The sender recalled this link.").waitFor();
  summary.refusals.push("share_recalled");
  assert.equal((await recipientContext.cookies(origin.origin)).filter((c) => c.name === "__Host-freightctl-session").length, 0, "the recipient never signed in");

  summary.phase = "rule";
  // An account manager makes every new package need two approvers.
  const manager = await signIn(browser, config.manager_credential);
  const rules = manager.getByRole("region", { name: "Guest packages" }).getByRole("form", { name: "Package approval rule" });
  await rules.getByText("Rule revision 0.", { exact: false }).waitFor();
  await rules.getByLabel("Two different approvers").check();
  await accessible(manager, "manager choosing the package approval rule");
  await rules.getByRole("button", { name: "Save approval rule" }).click();
  await manager.getByText("Every new package now needs two different approvers.", { exact: false }).waitFor();
  await rules.getByText("Rule revision 1.", { exact: false }).waitFor();

  summary.phase = "two-approver-proposal";
  const sender2 = await signIn(browser, config.sender_credential);
  const panel2 = sender2.getByRole("region", { name: "Guest packages" });
  await panel2.getByText("This partner's rule needs two different approvers for every package", { exact: false }).waitFor();
  const propose2 = panel2.getByRole("form", { name: "Propose a guest package" });
  await propose2.getByLabel("Recipient").fill("Beta receiving desk");
  await propose2.getByLabel("Choose an approver").selectOption({ label: `browser approver (${config.approver_id.slice(0, 8)})` });
  const second = propose2.getByLabel("Choose a second approver");
  await second.waitFor();
  const offered2 = await second.locator("option").allTextContents();
  assert.ok(!offered2.some((o) => o.startsWith("browser approver (")), "the first approver is not offered again: " + JSON.stringify(offered2));
  await second.selectOption({ label: `browser second approver (${config.second_approver_id.slice(0, 8)})` });
  assert.equal(await propose2.getByLabel("Second approver account ID").inputValue(), config.second_approver_id);
  await propose2.getByLabel("File 1 ID").fill(config.files[1].id);
  await propose2.getByLabel("File 1 saves as").fill(config.files[1].name);
  await propose2.getByRole("button", { name: "Propose package" }).click();
  const fresh2 = panel2.getByRole("region", { name: "New guest package" });
  const link2 = (await fresh2.getByLabel("Package link").textContent()) ?? "";
  const passcode2 = (await fresh2.getByLabel("Package passcode").textContent()) ?? "";
  assert.ok(link2.startsWith(origin.origin + "/#package=") && link2 !== link);

  summary.phase = "first-approval";
  const first = await signIn(browser, config.approver_credential);
  const review1 = first.getByRole("region", { name: "Guest packages" });
  await review1.getByRole("button", { name: "Review package for Beta receiving desk" }).click();
  await review1.getByRole("region", { name: "Guest package details" }).getByRole("button", { name: "Approve this exact list" }).click();
  await first.getByText("You approved the package for Beta receiving desk. It opens when the other approver approves it too.", { exact: false }).waitFor();
  await review1.getByRole("table", { name: "Your guest packages" }).getByText("Waiting for approval (you approved; waiting for the other approver)").waitFor();
  await review1.getByRole("region", { name: "Guest package details" }).getByText("You approved this exact list.", { exact: false }).waitFor();
  assert.equal(await review1.getByRole("button", { name: "Approve this exact list" }).count(), 0, "the first approver cannot approve twice");

  summary.phase = "recipient-after-one-approval";
  const recipient2 = await (await isolated(browser)).newPage();
  await recipient2.goto(link2);
  const ask2 = recipient2.getByRole("form", { name: "Open package with passcode" });
  await ask2.getByLabel("Passcode").fill(passcode2);
  await ask2.getByRole("button", { name: "Open package" }).click();
  await recipient2.getByRole("alert").getByText("This package is waiting for the sender's approver.", { exact: false }).waitFor();
  summary.refusals.push("package_awaiting_approval");

  summary.phase = "second-approval";
  const other = await signIn(browser, config.second_approver_credential);
  const review2 = other.getByRole("region", { name: "Guest packages" });
  await review2.getByRole("table", { name: "Your guest packages" }).getByText("Waiting for approval (one of two approved; waiting for the other approver)").waitFor();
  await review2.getByRole("button", { name: "Review package for Beta receiving desk" }).click();
  const details2 = review2.getByRole("region", { name: "Guest package details" });
  await details2.getByText("Approvers: two, and the link opens only after both approve", { exact: false }).waitFor();
  await accessible(other, "second approver reviewing a two-approver package");
  await details2.getByRole("button", { name: "Approve this exact list" }).click();
  await other.getByText("Approved the package for Beta receiving desk. Its link now works", { exact: false }).waitFor();
  await review2.getByRole("table", { name: "Your guest packages" }).getByText("Available").waitFor();

  summary.phase = "recipient-after-both";
  await ask2.getByLabel("Passcode").fill(passcode2);
  await ask2.getByRole("button", { name: "Open package" }).click();
  const list2 = recipient2.getByRole("table", { name: "Files you can download" });
  const [download2] = await Promise.all([recipient2.waitForEvent("download"), list2.getByRole("button", { name: "Download " + config.files[1].name }).click()]);
  const saved2 = await readFile(await download2.path());
  assert.equal(createHash("sha256").update(saved2).digest("hex"), config.files[1].sha256);
  summary.downloads++;
  await accessible(recipient2, "recipient of a package both approvers approved");
  summary.two_approvers = true;

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
