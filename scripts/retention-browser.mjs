// Browser rendering proof for the retention panel with in-memory responses
// through the real Api validator. Real PostgreSQL/HTTPS evidence is
// TestRetentionHTTPSNamesEachRefusalAndDeletesOnce.
import assert from "node:assert/strict";
import { chromium } from "../web/node_modules/playwright/index.mjs";
import { build } from "../web/node_modules/esbuild/lib/main.js";

const bundled = await build({
  absWorkingDir: new URL("../web", import.meta.url).pathname,
  stdin: {
    sourcefile: "retention-harness.tsx",
    resolveDir: new URL("../web", import.meta.url).pathname,
    loader: "tsx",
    contents: `
      import React from "react";
      import { createRoot } from "react-dom/client";
      import { Api } from "./src/api";
      import { Retention } from "./src/retention";
      const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
      const file = id(9), hold = id(10);
      const permissions = new URLSearchParams(location.hash.slice(1)).get("p").split(",");
      const session = { identity: { tenant_id: id(1), partner_id: id(2), actor_id: id(3), authority_revision: 1,
        root_policy_digest: "8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1", permissions },
        session: { id: id(4) }, csrf_token: "csrf" };
      const api = new Api();
      api.session = session;
      let policy = null, holds = [], deletion = undefined;
      window.calls = [];
      const view = () => ({ observed_at: "2026-12-03T10:00:00Z", file_id: file, size_bytes: 20, sha256: "ab".repeat(32),
        accepted_at: "2026-12-01T10:00:00Z", state: deletion ? "deleted" : holds.some((h) => !h.released_at) ? "held" : "deletable",
        policy, deletable_from: "2026-12-01T10:00:00Z", holds, ...(deletion ? { deletion } : {}) });
      api.request = async (path, options, decode) => {
        const body = options.body ? JSON.parse(options.body) : undefined;
        window.calls.push({ method: options.method, path: path.replace(/^.*partners\\/[^/]+/, ""), body, key: options.headers?.["Idempotency-Key"] });
        if (path.endsWith("/retention/policy") && options.method === "GET") return decode(policy);
        if (path.endsWith("/retention/policy")) {
          policy = { revision: (policy?.revision ?? 0) + 1, minimum_seconds: body.minimum_seconds, expire_after_seconds: body.expire_after_seconds,
            ...(body.expire_refused_after_seconds === undefined ? {} : { expire_refused_after_seconds: body.expire_refused_after_seconds }), changed_at: "2026-12-03T10:00:01Z" };
          return decode({ policy, replayed: false });
        }
        if (path.endsWith("/retention")) return decode(window.corrupt ? { ...view(), state: "in_use" } : view());
        if (path.endsWith("/legal-holds")) {
          holds = [{ hold_id: hold, file_id: file, case_reference: body.case_reference, placed_at: "2026-12-03T10:00:02Z" }];
          return decode({ hold: holds[0], replayed: false });
        }
        if (path.endsWith("/release")) {
          holds = [{ ...holds[0], released_at: "2026-12-03T10:00:03Z" }];
          return decode({ hold: holds[0], replayed: false });
        }
        if (path.endsWith("/deletion")) {
          deletion = { file_id: file, reason: "operator", state: "deleted", policy_revision: policy?.revision ?? null, object_count: 3,
            requested_at: "2026-12-03T10:00:04Z", completed_at: "2026-12-03T10:00:05Z" };
          return decode({ deletion, replayed: false });
        }
        if (path.includes("/retention/deletion-ledger?")) {
          const entries = deletion ? [{ file_id: file, size_bytes: 20, sha256: "ab".repeat(32), reason: "operator", state: "deleted", requested_at: deletion.requested_at, completed_at: deletion.completed_at },
            { file_id: id(11), size_bytes: 7, sha256: "cd".repeat(32), reason: "retention_expired", state: "deleted", requested_at: "2026-12-02T10:00:00Z", completed_at: "2026-12-02T10:00:01Z" }] : [];
          return decode({ entries });
        }
        if (path.endsWith("/retention/deletion-ledger/reapply")) {
          return decode({ outcomes: Object.fromEntries(body.entries.map((e) => [e.file_id, e.file_id === file ? "already_deleted" : "legal_hold"])), deleted: 0 });
        }
        throw new Error("unexpected " + path);
      };
      createRoot(document.getElementById("root")).render(
        <Retention api={api} session={session} refresh={0}
          onError={(error) => { window.retentionError = error.code ?? String(error); }}
          onNotice={(message) => { window.notice = message; }} />
      );
    `,
  },
  bundle: true,
  write: false,
  format: "iife",
  platform: "browser",
  target: "es2022",
  define: { "process.env.NODE_ENV": '"production"' },
});
const browser = await chromium.launch({
  headless: true,
  chromiumSandbox: true,
  ...(process.env.FREIGHTCTL_BROWSER_EXECUTABLE ? { executablePath: process.env.FREIGHTCTL_BROWSER_EXECUTABLE } : {}),
  args: ["--disable-background-networking", "--disable-component-update", "--renderer-process-limit=1", "--js-flags=--max-old-space-size=128"],
});
const file = "00000009-1111-4111-8111-111111111111";
async function open(permissions) {
  const page = await browser.newPage();
  await page.goto("about:blank#p=" + permissions.join(","));
  await page.setContent('<!doctype html><html><body><div id="root"></div></body></html>');
  await page.addScriptTag({ content: bundled.outputFiles[0].text });
  return page;
}
try {
  const page = await open(["admin", "accounts_manage", "audit_read", "manage_paths", "inspect"]);
  const panel = page.getByRole("region", { name: "Retention", exact: true });
  const policy = panel.getByRole("region", { name: "Retention policy" });
  await policy.getByText("No policy yet", { exact: false }).waitFor();
  await policy.getByLabel("Keep at least (days)").fill("30");
  await policy.getByLabel("Delete after (days, empty for never)").fill("365");
  await policy.getByRole("button", { name: "Record new policy revision" }).click();
  await policy.getByText("Revision 1: keep every file at least 30 day(s); sweep files older than 365 day(s)", { exact: false }).waitFor();
  const put = await page.evaluate(() => window.calls.find((c) => c.method === "PUT"));
  assert.deepEqual(put.body, { expected_revision: 0, minimum_seconds: 30 * 86400, expire_after_seconds: 365 * 86400 });
  assert.match(put.key, /^browser-retention-policy-[0-9a-f]{64}$/);
  // Files that failed their check get a shorter limit; one beyond the limit
  // for all files is refused before anything is sent.
  const refusedDays = policy.getByLabel("Delete files that failed their check after", { exact: false });
  await refusedDays.fill("366");
  await policy.getByRole("button", { name: "Record new policy revision" }).click();
  await page.waitForFunction(() => window.notice && !window.notice.startsWith("Policy revision"));
  assert.equal(await page.evaluate(() => window.calls.filter((c) => c.method === "PUT").length), 1);
  await refusedDays.fill("30");
  await policy.getByRole("button", { name: "Record new policy revision" }).click();
  await policy.getByText("sweep files older than 365 day(s); sweep files that failed their check after 30 day(s)", { exact: false }).waitFor();
  assert.deepEqual(await page.evaluate(() => window.calls.filter((c) => c.method === "PUT").at(-1).body),
    { expected_revision: 1, minimum_seconds: 30 * 86400, expire_after_seconds: 365 * 86400, expire_refused_after_seconds: 30 * 86400 });

  const one = panel.getByRole("region", { name: "File retention" });
  await one.getByLabel("File ID").fill(file);
  await one.getByRole("button", { name: "Show retention" }).click();
  await one.getByText("deletable", { exact: true }).waitFor();
  await one.getByLabel("Case reference").fill("MATTER-42");
  await one.getByRole("button", { name: "Place legal hold" }).click();
  await one.getByText("held", { exact: true }).waitFor();
  // An active hold removes the delete control entirely.
  assert.equal(await one.getByRole("button", { name: "Delete stored bytes" }).count(), 0);
  await one.getByRole("button", { name: "Release hold" }).click();
  await one.getByText("deletable", { exact: true }).waitFor();
  const remove = one.getByRole("button", { name: "Delete stored bytes" });
  assert.equal(await remove.isDisabled(), true, "deletion must need explicit confirmation");
  await one.getByLabel("I understand this removes every stored copy", { exact: false }).check();
  await remove.click();
  await one.getByText("deleted", { exact: true }).waitFor();
  await one.getByText("3 stored object(s)", { exact: false }).waitFor();
  assert.equal(await one.getByRole("button", { name: "Delete stored bytes" }).count(), 0);
  assert.equal(await one.getByRole("button", { name: "Place legal hold" }).count(), 0);
  const methods = await page.evaluate(() => window.calls.map((c) => c.method + " " + c.path));
  assert.ok(methods.includes(`POST /files/${file}/deletion`) && methods.includes("POST /legal-holds/0000000a-1111-4111-8111-111111111111/release"));
  // The ledger saves the CLI's file format and re-applies it after confirmation.
  const ledgerPanel = panel.getByRole("region", { name: "Deletion ledger" });
  await ledgerPanel.getByRole("button", { name: "Prepare deletion ledger" }).click();
  await ledgerPanel.getByText("(2 deleted file(s))", { exact: false }).waitFor();
  const saved = await ledgerPanel.getByRole("link", { name: "Save deletion ledger" }).evaluate((a) => fetch(a.href).then((r) => r.text()));
  const ledger = JSON.parse(saved);
  assert.deepEqual(Object.keys(ledger), ["schema_version", "profile", "tenant_id", "partner_id", "exported_at", "entries"]);
  assert.equal(ledger.profile, "freightctl-deletion-ledger-v1");
  assert.deepEqual(ledger.entries.map((e) => e.file_id), [file, "0000000b-1111-4111-8111-111111111111"]);
  const chooser = ledgerPanel.getByLabel("Re-apply a saved ledger after a restore");
  await chooser.setInputFiles({ name: "other.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify({ ...ledger, partner_id: "00000063-1111-4111-8111-111111111111" })) });
  await page.waitForFunction(() => window.retentionError === "invalid_deletion_ledger");
  assert.equal(await ledgerPanel.getByRole("button", { name: "Delete these bytes again" }).count(), 0, "another partner's ledger offers no action");
  await page.evaluate(() => { window.retentionError = undefined; });
  await chooser.setInputFiles({ name: "freightctl-deletion-ledger.json", mimeType: "application/json", buffer: Buffer.from(saved) });
  const again = ledgerPanel.getByRole("button", { name: "Delete these bytes again" });
  await again.waitFor();
  assert.equal(await again.isDisabled(), true, "re-apply must need explicit confirmation");
  await ledgerPanel.getByLabel("I understand this deletes again every matching file", { exact: false }).check();
  await again.click();
  const result = ledgerPanel.getByRole("region", { name: "Re-apply result" });
  await result.getByText("already_deleted", { exact: true }).waitFor();
  await result.getByText("0000000b-1111-4111-8111-111111111111", { exact: true }).waitFor();
  const reapply = await page.evaluate(() => window.calls.filter((c) => c.path === "/retention/deletion-ledger/reapply"));
  assert.equal(reapply.length, 1);
  assert.match(reapply[0].key, /^browser-ledger-[0-9a-f]{48}$/);
  assert.deepEqual(reapply[0].body, { entries: ledger.entries.map((e) => ({ file_id: e.file_id, size_bytes: e.size_bytes, sha256: e.sha256 })) });

  // An inconsistent server view is refused, not shown.
  await page.evaluate(() => { window.corrupt = true; });
  await one.getByRole("button", { name: "Show retention" }).click();
  await page.waitForFunction(() => window.retentionError !== undefined);
  assert.equal(await page.evaluate(() => window.retentionError), "invalid_server_response");
  await page.close();

  // An inspector sees state and history but no controls.
  const reader = await open(["inspect", "read"]);
  const readerPanel = reader.getByRole("region", { name: "Retention", exact: true });
  await readerPanel.getByText("No policy yet", { exact: false }).waitFor();
  assert.equal(await readerPanel.getByRole("button", { name: "Record new policy revision" }).count(), 0);
  await readerPanel.getByLabel("File ID").fill(file);
  await readerPanel.getByRole("button", { name: "Show retention" }).click();
  await readerPanel.getByText("deletable", { exact: true }).waitFor();
  assert.equal(await readerPanel.getByRole("button", { name: "Place legal hold" }).count(), 0);
  assert.equal(await readerPanel.getByRole("button", { name: "Delete stored bytes" }).count(), 0);
  assert.equal(await readerPanel.getByRole("button", { name: "Prepare deletion ledger" }).count(), 1, "an inspector may save the ledger");
  assert.equal(await readerPanel.getByLabel("Re-apply a saved ledger after a restore").count(), 0, "but cannot re-apply it");
  console.log("Retention browser view: policy revision, hold blocks deletion, release, confirmed deletion, ledger save and confirmed re-apply, foreign-ledger refusal, read-only inspector and corrupt-view refusal passed");
} finally {
  await browser.close();
}
