// Browser form proof with an in-memory response. Real PostgreSQL/API evidence is F617.
import assert from "node:assert/strict";
import { chromium } from "../web/node_modules/playwright/index.mjs";
import { build } from "../web/node_modules/esbuild/lib/main.js";

const bundled = await build({
  absWorkingDir: new URL("../web", import.meta.url).pathname,
  stdin: {
    sourcefile: "activity-report-harness.tsx",
    resolveDir: new URL("../web", import.meta.url).pathname,
    loader: "tsx",
    contents: `
      import React from "react";
      import { createRoot } from "react-dom/client";
      import { ActivityReport } from "./src/activity-report";
      const identity = {
        tenant_id: "11111111-1111-4111-8111-111111111111",
        partner_id: "22222222-2222-4222-8222-222222222222",
        actor_id: "33333333-3333-4333-8333-333333333333",
        authority_revision: 1,
        root_policy_digest: "8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1",
        permissions: ["audit_read"]
      };
      const session = { identity, session: { id: "44444444-4444-4444-8444-444444444444" } };
      const api = {
        session,
        async activityReport(input) {
          window.reportInput = input;
          return {
            profile: "event-activity-counts-v1",
            tenant_id: identity.tenant_id, partner_id: identity.partner_id,
            reader_actor_id: identity.actor_id,
            from: input.from, until: input.until,
            observed_at: "2026-11-06T00:00:01Z",
            observation: "single-statement-snapshot", source: "events", payloads: "omitted",
            counts: input.kinds.map((kind) => ({ kind, count: kind === "FileAccepted" ? 2 : 0 })),
            total: 2
          };
        },
        async activityReportExport(input) {
          window.exportInput = input;
          return {
            envelope: { format: "freightctl-activity-report-snapshot-v1", payload_base64: "fixture" },
            selectors: input
          };
        },
        async saveActivityReportDefinition(input) {
          window.savedInput = input;
          const saved = { ...input, id: "55555555-5555-4555-8555-555555555555", creator_actor_id: identity.actor_id,
            definition_hash: "a".repeat(64), created_event_id: "66666666-6666-4666-8666-666666666666", created_at: "2026-11-06T00:00:00Z" };
          window.savedDefinition = saved;
          return saved;
        },
        async activityReportDefinitions() {
          return { definitions: [window.savedDefinition] };
        },
        async exportActivityReportDefinition(definition) {
          window.exportedDefinition = definition;
          return { envelope: { format: "freightctl-activity-report-snapshot-v1", payload_base64: "saved-fixture" },
            selectors: { from: "2026-11-05T23:00:00Z", until: "2026-11-06T00:00:00Z", kinds: definition.kinds } };
        }
      };
      createRoot(document.getElementById("root")).render(
        <ActivityReport api={api} session={session} refresh={0} onError={(error) => { window.reportError = String(error); }} />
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
  ...(process.env.FREIGHTCTL_BROWSER_EXECUTABLE
    ? { executablePath: process.env.FREIGHTCTL_BROWSER_EXECUTABLE }
    : {}),
  args: [
    "--disable-background-networking",
    "--disable-component-update",
    "--renderer-process-limit=1",
    "--js-flags=--max-old-space-size=128",
  ],
});
try {
  const page = await browser.newPage();
  await page.setContent(
    '<!doctype html><html><body><div id="root"></div></body></html>',
  );
  await page.evaluate(() => Object.defineProperty(crypto, "randomUUID", { value: () => "77777777-7777-4777-8777-777777777777" }));
  await page.addScriptTag({ content: bundled.outputFiles[0].text });
  const report = page.getByRole("region", { name: "Activity report" });
  await report
    .getByRole("heading", { name: "Count recorded actions" })
    .waitFor();
  await report
    .getByLabel("Event types, separated by commas")
    .fill("FileAccepted, DeliveryTransitioned");
  await report.getByLabel("From UTC, inclusive").fill("2026-11-05T00:00:00Z");
  await report.getByLabel("Until UTC, exclusive").fill("2026-11-06T00:00:00Z");
  await report.getByRole("button", { name: "Count recorded actions" }).click();
  await report
    .getByRole("status")
    .filter({ hasText: "2 recorded actions" })
    .waitFor();
  assert.match(
    await report.locator("table").innerText(),
    /DeliveryTransitioned\s+0/,
  );
  assert.match(await report.locator("table").innerText(), /FileAccepted\s+2/);
  assert.deepEqual(await page.evaluate(() => window.reportInput.kinds), [
    "DeliveryTransitioned",
    "FileAccepted",
  ]);
  assert.equal(await page.evaluate(() => window.reportError), undefined);
  await report.getByRole("button", { name: "Prepare signed report" }).click();
  const signed = report.getByRole("link", { name: "Save signed report" }),
    selectors = report.getByRole("link", { name: "Save selectors" });
  await signed.waitFor();
  await selectors.waitFor();
  assert.equal(await signed.getAttribute("download"), "freightctl-activity-report-snapshot.json");
  assert.equal(await selectors.getAttribute("download"), "freightctl-activity-report-selectors.json");
  assert.deepEqual(await page.evaluate(() => window.exportInput.kinds), [
    "DeliveryTransitioned", "FileAccepted",
  ]);
  await report.getByLabel("Saved report name").fill("Morning exchange");
  await report.getByLabel("Window in seconds, up to 31 days").fill("3600");
  await report.getByRole("button", { name: "Save definition" }).click();
  await page.waitForTimeout(100);
  assert.equal(await page.evaluate(() => window.reportError), undefined);
  await report.getByRole("button", { name: "Prepare Morning exchange" }).waitFor();
  assert.deepEqual(await page.evaluate(() => window.savedInput.kinds), [
    "DeliveryTransitioned", "FileAccepted",
  ]);
  assert.equal(await page.evaluate(() => window.savedInput.window_seconds), 3600);
  await report.getByRole("button", { name: "Load saved reports" }).click();
  await report.getByRole("button", { name: "Prepare Morning exchange" }).click();
  await report.getByRole("link", { name: "Save signed report" }).waitFor();
  assert.equal(await page.evaluate(() => window.exportedDefinition.name), "Morning exchange");
  await report
    .getByLabel("Event types, separated by commas")
    .fill("FileAccepted");
  assert.equal(await report.locator("table").count(), 0);
  assert.equal(await signed.count(), 0);
  console.log(
    "Activity report browser form, signed export controls and stale-result clearing passed",
  );
} finally {
  await browser.close();
}
