import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const m = await load("src/partner-automation-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-7777-4777-8777-777777777777";
const pause = { pause_id: id(1), reason: "acme cut-over", paused_by: id(2), paused_at: "2026-12-19T21:00:00.5Z", in_force: true };
const resumed = { ...pause, in_force: false, resumed_by: id(2), resumed_at: "2026-12-19T22:30:00Z" };
const drain = { in_flight: { workflow_runs: 2, deliveries: 1, collections: 0, agent_jobs: 0 }, attention: { workflow_runs: 0, deliveries: 1, collections: 0 }, drained: false };
const empty = { in_flight: { workflow_runs: 0, deliveries: 0, collections: 0, agent_jobs: 0 }, attention: { workflow_runs: 0, deliveries: 0, collections: 0 }, drained: true };

test("where automation stands is decoded exactly (internal/api TestPartnerAutomationPauseAndDrainOverHTTPS)", () => {
  assert.equal(m.asPartnerAutomation({ paused: true, pause, drain, observed_at: "2026-12-19T21:05:00Z", manager_view: true }).drain.in_flight.workflow_runs, 2);
  assert.equal(m.asPartnerAutomation({ paused: false, observed_at: "2026-12-19T21:05:00Z", manager_view: false }).pause, undefined);
  for (const bad of [
    { paused: true, observed_at: "2026-12-19T21:05:00Z", manager_view: false },
    { paused: false, pause, observed_at: "2026-12-19T21:05:00Z", manager_view: false },
    { paused: true, pause, observed_at: "2026-12-19T21:05:00Z", manager_view: true },
    { paused: true, pause, drain, observed_at: "2026-12-19T21:05:00Z", manager_view: false },
    { paused: true, pause, drain: { ...drain, drained: true }, observed_at: "2026-12-19T21:05:00Z", manager_view: true },
    { paused: true, pause: { ...pause, resumed_at: "2026-12-19T22:00:00Z" }, observed_at: "2026-12-19T21:05:00Z", manager_view: false },
    { paused: false, pause: resumed, observed_at: "2026-12-20T02:35:00+05:30", manager_view: false },
    { paused: true, pause: { ...pause, reason: "a\nb" }, observed_at: "2026-12-19T21:05:00Z", manager_view: false },
  ])
    assert.throws(() => m.asPartnerAutomation(JSON.parse(JSON.stringify(bad))), /invalid_server_response/, JSON.stringify(bad).slice(0, 90));
});

test("automation and the drain count are put in plain words", () => {
  assert.equal(m.automationWords({ paused: true, pause, observed_at: "", manager_view: false }), "Automation is paused since 2026-12-19 21:00 UTC: acme cut-over.");
  assert.equal(m.automationWords({ paused: false, pause: resumed, observed_at: "", manager_view: false }),
    "Automation is running; it was last paused from 2026-12-19 21:00 UTC to 2026-12-19 22:30 UTC (acme cut-over).");
  assert.equal(m.automationWords({ paused: false, observed_at: "", manager_view: false }), "Automation is running.");
  assert.equal(m.drainWords(drain), "Still under way: 2 workflow runs, 1 delivery; waiting for a person: 1 delivery.");
  assert.equal(m.drainWords(empty), "Drained: nothing is under way.");
});
