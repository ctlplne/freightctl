// J04 in one native served-browser walk: an invited human uploads a large
// file through the browser, resumes it after a connection cut, a killed
// browser process or a killed HTTPS process receiving a partial chunk.
// A staff member then shares the exact file under expiry
// and access rules; an outside recipient retrieves it, and the staff
// member recalls the link and revokes the guest. A real Chromium-family
// browser drives the embedded UI served by the real HTTPS API on PostgreSQL,
// as four people in four
// separate profiles: an account manager who delegates a folder, a staff
// member who invites a guest and later shares and recalls, the guest, and an
// outside recipient with no account at all.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { closeSync, openSync } from "node:fs";
import { lstat, readFile, writeFile } from "node:fs/promises";
import { request as httpsRequest } from "node:https";
import { createRequire } from "node:module";
import { createConnection } from "node:net";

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
for (const v of [config.tenant, config.partner, config.staff_id]) assert.match(v, uuid);
assert.match(config.large.sha256, /^[0-9a-f]{64}$/);
for (const credential of [config.manager_credential, config.staff_credential]) {
  const info = await lstat(credential);
  assert.ok(info.isFile() && !info.isSymbolicLink() && (info.mode & 0o077) === 0 && info.size === 64);
}
assert.ok(config.guest_credential.startsWith(config.private + "/"));
assert.ok(config.large.path.startsWith(config.private + "/") && config.oversized.path.startsWith(config.private + "/"));
assert.ok(Number.isSafeInteger(config.max_file_bytes) && config.oversized.size > config.max_file_bytes && config.large.size <= config.max_file_bytes);
const pin = createHash("sha256")
  .update(new X509Certificate(Buffer.from(config.certificate_der, "base64")).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const prefix = `/v1/tenants/${config.tenant}/partners/${config.partner}`;
const summary = {
  phase: "launch",
  browser: "",
  node: process.version,
  guest_id_prefix: "",
  upload_id: "",
  interrupted_at: 0,
  upload_size: 0,
  file_id: "",
  share_id: "",
  downloads: 0,
  refusals: [],
  confined: false,
  revoked_signed_out: false,
  browser_crashed: false,
  server_crashed: false,
  server_pids: [],
  partial_chunk_bytes_sent: 0,
  accessibility: 0,
  external_requests: 0,
};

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
async function submit(page, credential) {
  const form = page.locator("form");
  await form.getByLabel("Tenant ID").fill(config.tenant);
  await form.getByLabel("Partner ID").fill(config.partner);
  await form.getByLabel("Account credential file").setInputFiles(credential);
  await form.getByRole("button", { name: "Connect" }).click();
}
async function connect(page, credential) {
  await submit(page, credential);
  await page.getByRole("heading", { name: "Files", exact: true }).waitFor();
}
async function signIn(browser, credential) {
  const page = await (await isolated(browser)).newPage();
  await page.goto(origin.origin + "/");
  await connect(page, credential);
  return page;
}
// A wait with no built-in timeout fails with its name instead of hanging.
function within(promise, ms, label) {
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(label + " did not happen within " + ms + " ms")), ms);
  });
  return Promise.race([promise, late]).finally(() => clearTimeout(timer));
}
const pages = {};
async function json(page, path) {
  return page.evaluate(async (url) => {
    const r = await fetch(url, { credentials: "same-origin" });
    if (!r.ok) throw new Error("read " + r.status);
    return r.json();
  }, prefix + path);
}

let browser;
let browserServer;
let serverProcess;
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    serverProcess?.kill("SIGKILL");
    process.exit(128 + (signal === "SIGINT" ? 2 : 15));
  });
}
function portOpen() {
  return new Promise((resolve) => {
    const socket = createConnection({ host: "127.0.0.1", port: Number(origin.port) });
    socket.setTimeout(500);
    socket.once("connect", () => { socket.destroy(); resolve(true); });
    socket.once("error", () => resolve(false));
    socket.once("timeout", () => { socket.destroy(); resolve(false); });
  });
}
async function startServer() {
  const spec = config.server;
  const fd = openSync(config.private + "/server-" + summary.server_pids.length + ".log", "wx", 0o600);
  serverProcess = spawn(spec.binary, ["serve", "--dsn-file", spec.runtime, "--storage", spec.storage,
    "--listen", origin.host, "--cert", spec.cert, "--key", spec.key,
    "--max-file-bytes", String(config.max_file_bytes), "--max-stored-bytes", String(128 << 20),
    "--namespace-max-entries", "1000", "--browser-session-seconds", "600", "--log-format", "off"],
    { stdio: ["ignore", fd, fd] });
  closeSync(fd);
  assert.ok(serverProcess.pid > 0, "freightctl serve did not start");
  summary.server_pids.push(serverProcess.pid);
  for (let i = 0; i < 300; i++) {
    if (serverProcess.exitCode !== null || serverProcess.signalCode !== null) throw new Error("freightctl serve exited before it listened");
    if (await portOpen()) return;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error("freightctl serve did not listen on its loopback address");
}
async function killServer() {
  if (!serverProcess) return;
  const child = serverProcess;
  if (child.exitCode === null && child.signalCode === null) {
    const exited = new Promise((resolve) => child.once("exit", resolve));
    assert.ok(child.kill("SIGKILL"), "cannot kill freightctl serve");
    await within(exited, 5000, "freightctl serve exit");
  }
  serverProcess = undefined;
}
async function sendPartialChunk(route) {
  const browserRequest = route.request();
  const headers = await browserRequest.allHeaders();
  const body = browserRequest.postDataBuffer();
  assert.ok(body && body.length === Number(headers["x-file-size"]), "the pending PATCH has its full browser body");
  assert.equal(Number(headers["upload-offset"]), 1 << 20);
  const partial = body.subarray(0, 256 << 10);
  let responseStatus;
  const request = httpsRequest(browserRequest.url(), {
    method: "PATCH", headers, ca: await readFile(config.server.cert), timeout: 5000,
  }, (response) => { responseStatus = response.statusCode; response.resume(); });
  await new Promise((resolve, reject) => {
    request.once("error", reject);
    request.write(partial, (error) => error ? reject(error) : resolve());
  });
  // A reply before the process dies would mean the server did not wait for
  // the complete body. Keep this request open at one quarter of the chunk.
  await new Promise((resolve) => setTimeout(resolve, 250));
  assert.equal(responseStatus, undefined, "the partial PATCH answered before the crash");
  summary.partial_chunk_bytes_sent = partial.length;
  return request;
}
try {
  if (config.crash_server) await startServer();
  const channel = process.env.FREIGHTCTL_BROWSER_CHANNEL;
  assert.ok(channel === undefined || channel === "chrome");
  const launchOptions = {
    ...(channel ? { channel } : {}),
    ...(process.env.FREIGHTCTL_BROWSER_EXECUTABLE ? { executablePath: process.env.FREIGHTCTL_BROWSER_EXECUTABLE } : {}),
    headless: true,
    chromiumSandbox: true,
    timeout: 15000,
    args: ["--ignore-certificate-errors-spki-list=" + pin, "--disable-background-networking", "--disable-component-update", "--disable-sync", "--renderer-process-limit=1", "--js-flags=--max-old-space-size=256"],
  };
  if (config.crash_browser) {
    browserServer = await chromium.launchServer({ ...launchOptions, host: "127.0.0.1" });
    browser = await chromium.connect(browserServer.wsEndpoint());
  } else browser = await chromium.launch(launchOptions);
  summary.browser = browser.version();

  // 1. The account manager lets the staff member invite guests into one
  // folder, with write.
  summary.phase = "manager-delegates";
  const manager = await signIn(browser, config.manager_credential);
  pages.manager = manager;
  await manager.getByRole("button", { name: "Guests", exact: true }).click();
  const delegations = manager.getByRole("region", { name: "Guest delegations" });
  const delegate = delegations.getByRole("form", { name: "Delegate guest folders" });
  // The inviter is chosen by name from the partner's accounts, not typed.
  await delegate.getByLabel("Choose the inviter").selectOption(config.staff_id);
  assert.equal(await delegate.getByLabel("Inviter account ID").inputValue(), config.staff_id);
  await delegate.getByLabel("Folders, one per line", { exact: false }).fill("/clients/acme");
  await delegate.getByLabel("Upload files (write)").check();
  await delegate.getByLabel("Longest guest lifetime in days").fill("7");
  await delegate.getByLabel("Most open guests").fill("5");
  await delegate.getByRole("button", { name: "Delegate" }).click();
  await manager.getByText("Saved the delegation.", { exact: false }).waitFor();

  // 2. The staff member invites the guest.
  summary.phase = "staff-invites";
  let staff = await signIn(browser, config.staff_credential);
  pages.staff = staff;
  await staff.getByRole("button", { name: "Guests", exact: true }).click();
  let guests = staff.getByRole("region", { name: "Guest accounts" });
  const invite = guests.getByRole("form", { name: "Invite a guest" });
  await invite.getByLabel("Guest name").fill("Acme courier");
  await invite.getByLabel("Folder", { exact: true }).fill("/clients/acme");
  await invite.getByLabel("Upload files (write)").check();
  await invite.getByLabel("Account expires after").selectOption({ label: "7 days" });
  await invite.getByLabel("Invitation expires after").selectOption({ label: "1 day" });
  await invite.getByRole("button", { name: "Invite guest" }).click();
  const fresh = guests.getByRole("region", { name: "New guest invitation" });
  const inviteLink = (await fresh.getByLabel("Invitation link").textContent()) ?? "";
  const invitePasscode = (await fresh.getByLabel("Invitation passcode").textContent()) ?? "";
  assert.ok(inviteLink.startsWith(origin.origin + "/#invite=" + config.tenant + "/" + config.partner + "/"));
  assert.match(invitePasscode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);

  // 3. The guest redeems the invitation in its own profile and signs in.
  summary.phase = "guest-redeems";
  const guestContext = await isolated(browser);
  let guest = await guestContext.newPage();
  pages.guest = guest;
  await guest.goto(inviteLink);
  await guest.getByRole("heading", { name: "Accept a guest invitation" }).waitFor();
  await guest.waitForURL(origin.origin + "/");
  const accept = guest.getByRole("form", { name: "Accept invitation with passcode" });
  await accept.getByLabel("Passcode").fill(invitePasscode);
  await accept.getByRole("button", { name: "Accept invitation" }).click();
  const welcome = guest.getByRole("region", { name: "Your guest credential" });
  await welcome.getByRole("heading", { name: "Welcome, Acme courier" }).waitFor();
  const [saved] = await Promise.all([guest.waitForEvent("download"), welcome.getByRole("button", { name: "Download credential file" }).click()]);
  assert.match(saved.suggestedFilename(), /^freightctl-guest-[0-9a-f]{8}\.credential$/);
  await saved.saveAs(config.guest_credential);
  summary.guest_id_prefix = saved.suggestedFilename().slice(17, 25);
  await welcome.getByRole("button", { name: "I saved it: go to sign in" }).click();
  await guest.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  await connect(guest, config.guest_credential);
  const listing = guest.getByRole("table", { name: "Published files in /" });
  await listing.getByText(config.visible_name).first().waitFor();
  summary.confined = !((await listing.textContent()) ?? "").includes(config.outside_name);
  assert.ok(summary.confined, "the guest sees only its delegated folder");

  // 4. The guest uploads a large file. The second chunk is interrupted by
  // a connection cut, a browser-process kill or an HTTPS-process kill. The browser keeps
  // nothing but the server's confirmed position; a reload or new process
  // picks the saved ticket and the same source file to continue.
  // An oversized file is refused in the browser before a byte is sent, with
  // both sizes named, and no upload is created.
  summary.phase = "guest-oversized";
  const max = config.max_file_bytes;
  const limit = (max / 1048576).toFixed(1) + " MiB (" + max.toLocaleString("en-US") + " bytes)";
  await guest.getByRole("button", { name: "Upload file", exact: true }).click();
  await guest.getByLabel("File to send", { exact: true }).setInputFiles(config.oversized.path);
  await guest.getByLabel("Destination path", { exact: true }).fill("/too-large.bin");
  await guest.getByRole("button", { name: "Start upload", exact: true }).click();
  await guest.getByRole("alert").filter({ hasText: "but this server accepts files up to " + limit + ". Choose a smaller file, or ask an administrator to raise the limit." }).waitFor();
  assert.equal((await json(guest, "/uploads")).uploads.length, 0, "an oversized file created an upload");
  summary.refusals.push("file_too_large");
  await accessible(guest, "guest after an oversized file");

  summary.phase = "guest-uploads";
  let patches = 0;
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  let reached;
  const held = new Promise((resolve) => (reached = resolve));
  let partialRequest;
  await guest.route("**/uploads/*", async (route) => {
    if (route.request().method() === "PATCH" && ++patches === 2) {
      if (config.crash_server) partialRequest = await sendPartialChunk(route);
      reached();
      await gate;
      try {
        await route.abort("connectionreset");
      } catch {}
    } else await route.continue();
  });
  await guest.getByLabel("File to send", { exact: true }).setInputFiles(config.large.path);
  await guest.getByLabel("Destination path", { exact: true }).fill("/" + config.large.name);
  await guest.getByRole("button", { name: "Start upload", exact: true }).click();
  await within(held, 60000, "the second upload chunk");
  if (config.crash_browser) {
    summary.phase = "guest-browser-crashes";
    const oldPID = browserServer.process().pid;
    assert.ok(oldPID > 0);
    // Kill the actual Chromium process while its second chunk is waiting.
    // Nothing is saved in the page: a fresh process must ask PostgreSQL for
    // the upload ticket and continue from the committed byte count.
    await browserServer.kill();
    release();
    assert.equal(browser.isConnected(), false);
    browserServer = await chromium.launchServer({ ...launchOptions, host: "127.0.0.1" });
    assert.notEqual(browserServer.process().pid, oldPID);
    browser = await chromium.connect(browserServer.wsEndpoint());
    guest = await signIn(browser, config.guest_credential);
    staff = await signIn(browser, config.staff_credential);
    guests = staff.getByRole("region", { name: "Guest accounts" });
    pages.guest = guest;
    pages.staff = staff;
    summary.browser_crashed = true;
  } else if (config.crash_server) {
    summary.phase = "guest-server-crashes";
    await killServer();
    partialRequest.destroy();
    release();
    await startServer();
    assert.notEqual(summary.server_pids[0], summary.server_pids[1]);
    // A new process has fresh browser-session keys. Sign in again; the
    // resumable upload ticket and staged bytes come from durable storage.
    guest = await signIn(browser, config.guest_credential);
    staff = await signIn(browser, config.staff_credential);
    guests = staff.getByRole("region", { name: "Guest accounts" });
    pages.guest = guest;
    pages.staff = staff;
    summary.server_crashed = true;
  } else {
    release();
    await guest.getByRole("alert").filter({ hasText: "The connection was interrupted" }).waitFor();
    await guest.unroute("**/uploads/*");
    summary.refusals.push("upload_connection_cut");
  }
  const open = (await json(guest, "/uploads")).uploads;
  assert.equal(open.length, 1);
  const upload = open[0];
  assert.equal(upload.state, "open");
  assert.ok(upload.committed_offset > 0 && upload.committed_offset < upload.expected_size, "the cut left a confirmed prefix");
  summary.upload_id = upload.id;
  summary.interrupted_at = upload.committed_offset;
  summary.upload_size = upload.expected_size;
  await accessible(guest, config.crash_browser || config.crash_server ? "guest after recovery sign-in" : "guest after the connection was cut");
  if (!config.crash_browser && !config.crash_server) await guest.reload();
  await guest.getByRole("heading", { name: "Files", exact: true }).waitFor();
  await guest.getByRole("button", { name: "Uploads", exact: true }).click();
  const row = guest.getByRole("row").filter({ hasText: upload.id });
  await row.getByRole("button", { name: "Resume", exact: true }).click();
  await guest.getByLabel("Original complete file", { exact: true }).setInputFiles(config.large.path);
  await guest.getByRole("button", { name: "Resume upload", exact: true }).click();
  await guest.getByText("Upload accepted", { exact: true }).waitFor({ timeout: 90000 });
  const completed = await json(guest, "/uploads/" + upload.id);
  assert.equal(completed.state, "completed");
  assert.equal(completed.committed_offset, completed.expected_size);
  assert.equal(completed.expected_size, config.large.size);
  await accessible(guest, "guest after the resumed upload");

  // 5. The staff member shares the guest's file with an outside recipient:
  // a link that expires after a day, allows two downloads and needs a
  // passcode sent separately.
  summary.phase = "staff-shares";
  const stat = await json(staff, "/namespace/stat?path=" + encodeURIComponent("/clients/acme/" + config.large.name));
  assert.equal(stat.kind, "file");
  assert.equal(stat.size_bytes, config.large.size);
  assert.ok(stat.owner_actor_id.startsWith(summary.guest_id_prefix), "the guest owns the file it uploaded");
  const fileID = stat.file_id;
  assert.match(fileID, uuid, "the staff member finds the guest's file");
  summary.file_id = fileID;
  // From the file's own row: browse to the guest's folder and choose
  // "Share link"; the form opens with that exact file chosen.
  await staff.getByRole("button", { name: "Files", exact: true }).click();
  await staff.getByRole("button", { name: "clients folder", exact: true }).click();
  await staff.getByRole("button", { name: "acme folder", exact: true }).click();
  const folder = staff.getByRole("table", { name: "Published files in /clients/acme" });
  await folder.getByRole("button", { name: "Share link " + config.large.name, exact: true }).click();
  const panel = staff.getByRole("region", { name: "Share links" });
  const create = panel.getByRole("form", { name: "Create a share link" });
  assert.equal(await create.getByLabel("File ID").inputValue(), fileID, "the row chose the guest's exact file");
  assert.equal(await create.getByLabel("Save as").inputValue(), config.large.name);
  await create.getByLabel("Recipient").fill("Acme receiving desk");
  await create.getByLabel("Expires after").selectOption({ label: "1 day" });
  await create.getByLabel("Downloads allowed").fill("2");
  await create.getByRole("button", { name: "Create link" }).click();
  const issued = panel.getByRole("region", { name: "New share link" });
  const shareLink = (await issued.getByLabel("Share link").textContent()) ?? "";
  const sharePasscode = (await issued.getByLabel("Share passcode").textContent()) ?? "";
  assert.ok(shareLink.startsWith(origin.origin + "/#share=" + config.tenant + "/" + config.partner + "/"));
  summary.share_id = shareLink.split("/")[5] ?? "";
  assert.match(summary.share_id, uuid);
  assert.match(sharePasscode, /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  await accessible(staff, "staff with a new share link");

  // 6. The recipient, with no account, downloads the exact bytes natively.
  summary.phase = "recipient-downloads";
  const recipientContext = await isolated(browser);
  const recipient = await recipientContext.newPage();
  pages.recipient = recipient;
  await recipient.goto(shareLink);
  await recipient.getByRole("heading", { name: "Download a shared file" }).waitFor();
  await recipient.waitForURL(origin.origin + "/");
  const ask = recipient.getByRole("form", { name: "Download with passcode" });
  await ask.getByLabel("Passcode").fill(sharePasscode);
  const [download] = await Promise.all([recipient.waitForEvent("download", { timeout: 60000 }), ask.getByRole("button", { name: "Download" }).click()]);
  assert.equal(download.suggestedFilename(), config.large.name);
  const received = config.private + "/recipient-download.bin";
  await download.saveAs(received);
  const body = await readFile(received);
  assert.equal(body.length, config.large.size);
  assert.equal(createHash("sha256").update(body).digest("hex"), config.large.sha256);
  summary.downloads++;
  await recipient.getByRole("status", { name: "Download started" }).getByText("Downloads left on this link: 1.").waitFor();
  await accessible(recipient, "recipient after the download");

  // 7. The staff member sees the retrieval recorded, then recalls the link;
  // the recipient's next attempt is refused even with the right passcode.
  summary.phase = "staff-recalls";
  const details = panel.getByRole("button", { name: "Details for Acme receiving desk" });
  const attempts = panel.getByRole("list", { name: "Download attempts" });
  for (let i = 0; ; i++) {
    await details.click();
    if (await attempts.getByText("Completed", { exact: false }).count()) break;
    assert.ok(i < 40, "the completed retrieval was not shown");
    await staff.waitForTimeout(250);
  }
  await panel.getByRole("button", { name: "Recall link for Acme receiving desk" }).click();
  await staff.getByText("Recalled the link for Acme receiving desk", { exact: false }).waitFor();
  await ask.getByLabel("Passcode").fill(sharePasscode);
  await ask.getByRole("button", { name: "Download" }).click();
  await recipient.getByRole("alert").getByText("The sender recalled this link.").waitFor();
  summary.refusals.push("share_recalled");

  // 8. The staff member revokes the guest: its signed-in browser loses
  // access and its credential no longer signs in.
  summary.phase = "staff-revokes-guest";
  await staff.getByRole("button", { name: "Guests", exact: true }).click();
  const listed = guests.getByRole("table", { name: "Your guests" });
  await listed.getByRole("button", { name: "Revoke Acme courier" }).click();
  await staff.getByText("Revoked Acme courier.", { exact: false }).waitFor();
  await accessible(staff, "staff after revoking the guest");
  await guest.reload();
  await guest.getByRole("heading", { name: "Connect to your workspace" }).waitFor();
  summary.revoked_signed_out = true;
  await submit(guest, config.guest_credential);
  await guest.getByRole("alert").waitFor();
  assert.equal(await guest.getByRole("heading", { name: "Files", exact: true }).count(), 0, "a revoked guest credential signed in");
  summary.refusals.push("guest_revoked_sign_in");

  assert.equal(summary.external_requests, 0);
  summary.phase = "complete";
} catch (error) {
  // The protected log names what each person's screen said at the failure.
  console.error("failed in phase", summary.phase + ":", error?.message ?? error);
  for (const [who, page] of Object.entries(pages)) {
    try {
      console.error(who, "alerts:", JSON.stringify(await page.getByRole("alert").allTextContents()));
    } catch {}
  }
  process.exitCode = 1;
} finally {
  if (browserServer) await browserServer.close();
  else await browser?.close();
  await killServer();
  await writeFile(config.result, JSON.stringify(summary) + "\n", { mode: 0o600 });
}
