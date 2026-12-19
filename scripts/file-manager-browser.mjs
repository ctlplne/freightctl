// Native served-browser proof for managing files and folders. A real
// Chromium-family browser drives the embedded UI served by the real HTTPS
// API on real PostgreSQL: an account with manage_paths makes a shared
// folder, renames a file, moves two files at once into another folder,
// is told by item that a non-empty folder cannot be deleted while a file in
// the same selection is deleted, and every action is announced. That account
// is not offered giving things away; an administrator, signed in in a second
// sandboxed context, gives a folder to another account.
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
for (const credential of [config.credential, config.admin_credential]) {
  const info = await lstat(credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const summary = { phase: "launch", browser: "", node: process.version, folder_made: false, renamed: false, moved: 0, dragged: false, refused_by_item: 0, deleted: 0, tree_deleted: false, access_set: false, revisions: 0, owner_given: false, accessibility: 0, external_requests: 0 };

async function accessible(page, label) {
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
  // Each account signs in in its own sandboxed context, which may reach
  // only the served origin.
  async function signIn(credential) {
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
    await form.getByLabel("Account credential file").setInputFiles(credential);
    await form.getByRole("button", { name: "Connect" }).click();
    await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
    await page.getByRole("button", { name: "work folder" }).click();
    return { context, page, listing: page.getByRole("table").filter({ has: page.locator("caption", { hasText: "Published files in /work" }) }) };
  }
  const { page, listing } = await signIn(config.credential);
  await listing.getByLabel("Select a.csv", { exact: true }).waitFor();

  summary.phase = "new-folder";
  const make = page.getByRole("form", { name: "New folder" });
  await make.getByLabel("New folder name").fill("re/ports");
  await make.getByRole("button", { name: "Create folder" }).click();
  await make.getByRole("alert").getByText("slash", { exact: false }).waitFor();
  await make.getByLabel("New folder name").fill("reports");
  await make.getByLabel("Other accounts of this partner may add files here").check();
  await make.getByRole("button", { name: "Create folder" }).click();
  await page.getByText("Made the folder /work/reports.").waitFor();
  await listing.getByRole("button", { name: "reports folder" }).waitFor();
  summary.folder_made = true;

  summary.phase = "revisions";
  // a.csv was uploaded twice: both revisions are listed, newest first, and
  // the earlier one downloads with its own bytes under this session.
  await listing.getByLabel("Select a.csv", { exact: true }).check();
  const chosen = page.getByRole("region", { name: "Selected items" });
  await chosen.getByRole("button", { name: "Revisions…" }).click();
  const revisions = chosen.getByRole("table", { name: "Revisions of a.csv" });
  await revisions.getByRole("cell", { name: "Current", exact: true }).waitFor();
  const rows = revisions.locator("tbody tr");
  assert.equal(await rows.count(), 2);
  assert.equal(await rows.nth(1).getByRole("cell", { name: "Earlier", exact: true }).count(), 1);
  const earlier = rows.nth(1).getByRole("link", { name: /^Download the revision of a\.csv published / });
  const [status, text] = await page.evaluate(async (href) => {
    const r = await fetch(href, { credentials: "same-origin" });
    return [r.status, await r.text()];
  }, await earlier.getAttribute("href"));
  assert.equal(status, 200);
  assert.equal(text, "name,value\na.csv,1\n");
  await accessible(page, "with a file's revisions open");
  summary.revisions = await rows.count();
  await listing.getByLabel("Select a.csv", { exact: true }).uncheck();

  summary.phase = "rename";
  await listing.getByLabel("Select a.csv", { exact: true }).check();
  const actions = page.getByRole("region", { name: "Selected items" });
  await actions.getByText("1 item selected in /work.").waitFor();
  await actions.getByRole("button", { name: "Rename…" }).click();
  const rename = actions.getByRole("form", { name: "Rename a.csv" });
  await rename.getByLabel("New name").fill("a-renamed.csv");
  await rename.getByRole("button", { name: "Rename", exact: true }).click();
  await page.getByText("Rename: 1 of 1 done.").waitFor();
  await listing.getByLabel("Select a-renamed.csv", { exact: true }).waitFor();
  assert.equal(await listing.getByLabel("Select a.csv", { exact: true }).count(), 0);
  summary.renamed = true;
  await accessible(page, "after a rename");

  summary.phase = "move";
  await listing.getByLabel("Select b.csv", { exact: true }).check();
  await listing.getByLabel("Select c.csv", { exact: true }).check();
  await actions.getByText("2 items selected in /work.").waitFor();
  await actions.getByRole("button", { name: "Move…" }).click();
  const move = actions.getByRole("form", { name: "Move 2 items" });
  // The destination is chosen by browsing: up from /work, into archive.
  await move.getByRole("button", { name: "Browse folders…" }).click();
  const picker = move.getByRole("group", { name: "Choose a folder" });
  await picker.getByText("Looking in", { exact: false }).waitFor();
  await picker.getByRole("button", { name: "Up to /" }).click();
  await picker.getByRole("list", { name: "Folders in /" }).getByRole("button", { name: "Open archive" }).click();
  await picker.getByRole("button", { name: "Use /archive" }).waitFor();
  await accessible(page, "with the folder picker open");
  await picker.getByRole("button", { name: "Use /archive" }).click();
  assert.equal(await move.getByLabel("Move to folder").inputValue(), "/archive");
  assert.equal(await move.getByRole("group", { name: "Choose a folder" }).count(), 0);
  await move.getByRole("button", { name: "Move 2 items" }).click();
  await page.getByText("Move: 2 of 2 done.").waitFor();
  await listing.getByLabel("Select b.csv", { exact: true }).waitFor({ state: "detached" });
  assert.equal(await listing.getByLabel("Select c.csv", { exact: true }).count(), 0);
  summary.moved = 2;

  // Dragging a file onto a folder row moves it there, through the same
  // guarded rename.
  summary.phase = "drag";
  await listing.locator("span.filename", { hasText: /^e\.csv$/ }).dragTo(listing.getByRole("button", { name: "reports folder" }));
  await page.getByText("Moved 1 of 1 to /work/reports.").waitFor();
  await listing.getByLabel("Select e.csv", { exact: true }).waitFor({ state: "detached" });
  summary.dragged = true;

  summary.phase = "delete";
  await listing.getByLabel("Select sub", { exact: true }).check();
  await listing.getByLabel("Select a-renamed.csv", { exact: true }).check();
  await actions.getByRole("button", { name: "Delete…" }).click();
  const confirm = actions.getByRole("group", { name: "Delete 2 items" });
  await confirm.getByText("its stored file is kept until the partner's retention policy allows deleting it", { exact: false }).waitFor();
  await confirm.getByRole("button", { name: "Delete 2 items" }).click();
  await page.getByText("Delete: 1 of 2 done, 1 not changed.").waitFor();
  const results = actions.getByRole("table", { name: "Results" });
  await results.getByText("Not changed: The folder is not empty. Move or delete what is inside it first", { exact: false }).waitFor();
  summary.refused_by_item = 1;
  await listing.getByLabel("Select a-renamed.csv", { exact: true }).waitFor({ state: "detached" });
  summary.deleted = 1;
  // The refused folder stays selected with its current revision.
  await actions.getByText("1 item selected in /work.").waitFor();
  assert.ok(await listing.getByLabel("Select sub", { exact: true }).isChecked());
  await accessible(page, "after a delete with one refusal");

  summary.phase = "delete-tree";
  // The refused folder is still selected; now delete it with what is inside,
  // which needs the word typed out.
  await actions.getByRole("button", { name: "Delete…" }).click();
  const tree = actions.getByRole("group", { name: "Delete 1 item" });
  await tree.getByLabel("Also delete everything inside the selected folders").check();
  const confirmTree = tree.getByRole("button", { name: "Delete 1 item and everything inside" });
  assert.ok(await confirmTree.isDisabled(), "a folder's contents could be deleted without typing delete");
  await tree.getByLabel("Type delete to confirm").fill("delete");
  await confirmTree.click();
  await page.getByText("Delete: 1 of 1 done.").waitFor();
  await listing.getByLabel("Select sub", { exact: true }).waitFor({ state: "detached" });
  summary.tree_deleted = true;

  summary.phase = "access";
  await listing.getByLabel("Select reports", { exact: true }).check();
  await actions.getByRole("button", { name: "Access…" }).click();
  const access = actions.getByRole("form", { name: "Set access for 1 item" });
  assert.ok(await access.getByLabel("Every account of this partner may add and read files").isChecked(), "the folder's current access is not shown");
  await access.getByLabel("Only its creator may add files; others may read").check();
  await access.getByRole("button", { name: "Set access for 1 item" }).click();
  await page.getByText("Access: 1 of 1 done.").waitFor();
  summary.access_set = true;
  await accessible(page, "after setting access");

  summary.phase = "owner";
  // This account manages paths but is not an administrator, so it is not
  // offered giving the folder away.
  await listing.getByLabel("Select reports", { exact: true }).check();
  await actions.getByText("1 item selected in /work.").waitFor();
  assert.equal(await actions.getByRole("button", { name: "Give to account…" }).count(), 0);
  await listing.getByLabel("Select reports", { exact: true }).uncheck();
  const administrator = await signIn(config.admin_credential);
  await administrator.listing.getByLabel("Select reports", { exact: true }).check();
  const adminActions = administrator.page.getByRole("region", { name: "Selected items" });
  await adminActions.getByRole("button", { name: "Give to account…" }).click();
  const give = adminActions.getByRole("form", { name: "Give reports to another account" });
  await give.getByLabel("New owner").selectOption({ label: config.owner_label });
  await accessible(administrator.page, "giving a folder to another account");
  await give.getByRole("button", { name: "Give reports to " + config.owner_label }).click();
  await administrator.page.getByText("Give: 1 of 1 done.").waitFor();
  // The folder's own record names its new owner.
  const [statCode, stat] = await administrator.page.evaluate(async (href) => {
    const r = await fetch(href, { credentials: "same-origin" });
    return [r.status, await r.json()];
  }, `/v1/tenants/${config.tenant}/partners/${config.partner}/namespace/stat?path=${encodeURIComponent("/work/reports")}`);
  assert.equal(statCode, 200);
  assert.equal(stat.owner_actor_id, config.owner_id);
  summary.owner_given = true;
  await administrator.context.close();

  summary.phase = "archive";
  await page.getByRole("button", { name: "Workspace root" }).click();
  await page.getByRole("button", { name: "archive folder" }).click();
  const archive = page.getByRole("table").filter({ has: page.locator("caption", { hasText: "Published files in /archive" }) });
  for (const n of ["b.csv", "c.csv"]) await archive.getByLabel("Select " + n, { exact: true }).waitFor();

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} finally {
  await browser?.close();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
