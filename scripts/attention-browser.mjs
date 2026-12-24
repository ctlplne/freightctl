// Browser rendering proof with in-memory responses through the real Api
// validator. Real PostgreSQL/HTTPS evidence is the native exchange journey.
import assert from "node:assert/strict";
import { chromium } from "../web/node_modules/playwright/index.mjs";
import { build } from "../web/node_modules/esbuild/lib/main.js";

const bundled = await build({
  absWorkingDir: new URL("../web", import.meta.url).pathname,
  stdin: {
    sourcefile: "attention-harness.tsx",
    resolveDir: new URL("../web", import.meta.url).pathname,
    loader: "tsx",
    contents: `
      import React from "react";
      import { createRoot } from "react-dom/client";
      import { Api } from "./src/api";
      import { Attention } from "./src/attention";
      const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
      const session = { identity: { tenant_id: id(1), partner_id: id(2), actor_id: id(3), authority_revision: 1,
        root_policy_digest: "8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1", permissions: ["read", "list"] },
        session: { id: id(4) } };
      const api = new Api();
      api.session = session;
      window.paths = [];
      api.request = async (path, options, decode) => {
        // The Mailed-to-you section reads its own list; this proof is about
        // the Attention list, so it answers that read with no digests.
        if (path.endsWith("/attention-digests")) return decode({ digests: [] });
        window.paths.push(path);
        const horizon = Number(new URL(path, "https://x").searchParams.get("horizon_seconds"));
        const kinds = ["credential_expiry","report_schedule_overdue","report_windows_missed","delivery_attention","held_files","collection_missing","arrival_missing","partner_certificate_expiry","guest_registration_requests","accounts_stopping","stop_notices_failed","storage_near_limit"];
        const body = { observed_at: "2026-12-03T10:00:00.123456Z", horizon_seconds: horizon,
          sections: kinds.map((kind) => ({ kind, visible: kind !== "held_files", items: [], truncated: false })) };
        body.sections[0].items = [{ resource_id: id(5), label: "<b>Expiring partner</b>", at: "2026-12-03T12:00:00Z", detail: "expires_soon" }];
        body.sections[3].items = [{ resource_id: id(6), at: "2026-12-03T09:00:00Z", detail: "ambiguous after 3 attempt(s)" },
          { resource_id: id(14), at: "2026-12-03T09:20:00Z", detail: "retry after 2 attempt(s): receiver_host_key_changed" }];
        body.sections[3].truncated = true;
        body.sections[5].items = [{ resource_id: id(8), at: "2026-12-03T09:30:00Z", detail: "missed_deadline after 0 attempt(s)" }];
        body.sections[6].items = [{ resource_id: id(9), label: "Daily settlement", at: "2026-12-03T09:45:00Z", detail: "missing after 4 probe(s)" }];
        body.sections[7].items = [{ resource_id: id(10), label: "127.0.0.1:2990", at: "2026-12-06T10:00:00Z", detail: "expires_soon" }];
        body.sections[8].items = [{ resource_id: id(11), label: "Dana Supplier", at: "2026-12-10T10:00:00Z", detail: "waiting_for_decision" }];
        body.sections[9].items = [{ resource_id: id(12), label: "Dormant supplier", at: "2026-12-01T10:00:00Z", detail: "stopped" }];
        body.sections[10].items = [{ resource_id: id(13), label: "Night clerk", at: "2026-12-08T10:00:00Z", detail: "relay_refused" }];
        body.sections[11].items = [{ resource_id: id(15), label: "Bulk sender", at: "2026-12-03T10:00:00.123456Z", detail: "full: all of the files the partner may store" },
          { resource_id: id(1), at: "2026-12-03T10:00:00.123456Z", detail: "near_limit: 85 percent of the bytes the tenant may store" }];
        if (window.corrupt) body.sections[4].items = [{ resource_id: id(7), at: "2026-12-03T09:00:00Z", detail: "held:needs_review" }];
        return decode(body);
      };
      createRoot(document.getElementById("root")).render(
        <Attention api={api} session={session} refresh={0} onError={(error) => { window.attentionError = error.code ?? String(error); }} />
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
try {
  const page = await browser.newPage();
  await page.setContent('<!doctype html><html><body><div id="root"></div></body></html>');
  await page.addScriptTag({ content: bundled.outputFiles[0].text });
  const list = page.getByRole("region", { name: "Operational attention" });
  await list.getByText("Observed at").waitFor();
  const expiring = list.getByRole("region", { name: "Credentials expiring" });
  assert.equal(await expiring.locator("tbody tr").count(), 1);
  // Labels are text, never markup.
  assert.equal(await expiring.locator("b").count(), 0);
  await expiring.getByText("<b>Expiring partner</b>", { exact: true }).waitFor();
  await list.getByRole("region", { name: "Report schedules with no worker" }).getByText("Nothing needs attention here.").waitFor();
  const deliveries = list.getByRole("region", { name: "Deliveries needing a decision" });
  await deliveries.getByText("ambiguous after 3 attempt(s)").waitFor();
  // A waiting delivery says why, by its closed reason code.
  await deliveries.getByText("retry after 2 attempt(s): receiver_host_key_changed", { exact: true }).waitFor();
  await deliveries.getByText("More items exist than shown", { exact: false }).waitFor();
  const missing = list.getByRole("region", { name: "Expected files not collected" });
  await missing.getByText("missed_deadline after 0 attempt(s)").waitFor();
  const scheduled = list.getByRole("region", { name: "Scheduled files late or missing" });
  await scheduled.getByText("missing after 4 probe(s)").waitFor();
  await scheduled.getByText("Daily settlement").waitFor();
  await list.getByRole("region", { name: "Partner certificates expiring" }).getByText("127.0.0.1:2990").waitFor();
  await list.getByRole("region", { name: "Sign-up requests waiting for you" }).getByText("Dana Supplier").waitFor();
  const stopping = list.getByRole("region", { name: "Accounts stopping unless used" });
  await stopping.getByText("Dormant supplier").waitFor();
  await stopping.getByText("stopped", { exact: true }).waitFor();
  const undelivered = list.getByRole("region", { name: "Stop notices that did not arrive" });
  await undelivered.getByText("Night clerk").waitFor();
  await undelivered.getByText("relay_refused", { exact: true }).waitFor();
  const storage = list.getByRole("region", { name: "Storage nearly full" });
  await storage.getByText("Bulk sender").waitFor();
  await storage.getByText("full: all of the files the partner may store", { exact: true }).waitFor();
  await storage.getByText("near_limit: 85 percent of the bytes the tenant may store", { exact: true }).waitFor();
  const held = list.getByRole("region", { name: "Files held by intake checks" });
  await held.getByText("Not shown to you", { exact: false }).waitFor();
  assert.equal(await held.locator("table").count(), 0);
  await list.getByLabel("Look ahead and back").selectOption(String(7 * 86400));
  assert.equal(await list.getByText("Observed at").count(), 0);
  await list.getByRole("button", { name: "Show attention" }).click();
  await list.getByText("Observed at").waitFor();
  assert.deepEqual(await page.evaluate(() => window.paths.map((p) => p.split("?")[1])), ["horizon_seconds=86400", "horizon_seconds=604800"]);
  // A hidden section that carries items is refused, not rendered.
  await page.evaluate(() => { window.corrupt = true; });
  await list.getByRole("button", { name: "Show attention" }).click();
  await page.waitForFunction(() => window.attentionError !== undefined);
  assert.equal(await page.evaluate(() => window.attentionError), "invalid_server_response");
  assert.equal(await list.getByText("Observed at").count(), 0);
  console.log("Attention browser view: items, empty, hidden, truncated, horizon change and corrupt-response refusal passed");
} finally {
  await browser.close();
}
