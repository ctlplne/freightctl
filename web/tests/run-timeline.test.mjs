import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const m = await load("src/run-timeline-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-7777-4777-8777-777777777777";
const run = id(1);
const timeline = {
  run_id: run,
  expected: { schedule_id: id(2), occurrence_id: id(3), due_at: "2026-12-19T21:00:00Z", deadline_at: "2026-12-19T21:10:00Z" },
  entries: [
    { at: "2026-12-19T20:59:58.1Z", event: "accepted", subject: "source" },
    { at: "2026-12-19T21:00:01Z", event: "run", subject: "run", state: "queued", reason: "scheduled" },
    { at: "2026-12-19T21:00:02Z", event: "step_bound", subject: "step 1" },
    { at: "2026-12-19T21:00:03Z", event: "delivery", subject: "step 1", state: "staging", attempts: 1 },
    { at: "2026-12-19T21:00:04Z", event: "delivery", subject: "step 1", state: "succeeded", attempts: 1 },
    { at: "2026-12-19T21:00:04Z", event: "run", subject: "run", state: "succeeded", reason: "all_integrity_receipts_observed" },
  ],
  outcome: { state: "succeeded", reason: "all_integrity_receipts_observed" },
};

test("a run's timeline is decoded exactly (internal/workflow TestRunTimelineFromExpectedArrivalToOutcome)", () => {
  assert.equal(m.asRunTimeline(timeline, run).entries.length, 6);
  for (const bad of [
    { ...timeline, run_id: id(9) },
    { ...timeline, extra: 1 },
    { ...timeline, truncated: false },
    { ...timeline, entries: [timeline.entries[1], timeline.entries[0]] },
    { ...timeline, entries: [{ ...timeline.entries[0], event: "teleported" }] },
    { ...timeline, entries: [{ ...timeline.entries[0], subject: "step 0" }] },
    { ...timeline, entries: [{ ...timeline.entries[0], at: "2026-12-20T02:29:58+05:30" }] },
    { ...timeline, entries: [{ ...timeline.entries[3], attempts: 0 }] },
    { ...timeline, expected: { ...timeline.expected, deadline_at: "2026-12-19T20:00:00Z" } },
    { ...timeline, outcome: { state: "succeeded" } },
  ])
    assert.throws(() => m.asRunTimeline(JSON.parse(JSON.stringify(bad)), run), /invalid_server_response/, JSON.stringify(bad).slice(0, 90));
});

test("each moment is put in plain words", () => {
  const [accepted, queued, bound, staging] = timeline.entries;
  assert.equal(m.timelineWords(accepted), "Source file accepted");
  assert.equal(m.timelineWords(queued), "Run queued (scheduled)");
  assert.equal(m.timelineWords(bound), "Step 1 bound to its delivery");
  assert.equal(m.timelineWords(staging), "Step 1 delivery staging (attempt 1)");
  assert.equal(
    m.timelineWords({ at: "", event: "delivery", subject: "step 1", state: "retry", reason: "receiver_host_key_changed", attempts: 2 }),
    "Step 1 delivery retry: receiver host key changed (attempt 2)",
  );
  assert.equal(m.timelineWords({ at: "", event: "check", subject: "source", state: "held" }), "Source file check: held");
  assert.equal(m.timelineAt(accepted), "2026-12-19 20:59:58 UTC");
  assert.equal(m.expectedWords(timeline.expected), "Expected 2026-12-19 21:00:00 UTC, deadline 2026-12-19 21:10:00 UTC");
  assert.equal(m.outcomeWords(timeline.outcome), "Outcome: succeeded (all integrity receipts observed)");
});

test("a scheduled run's source file says whether it came in time", () => {
  const expected = { schedule_id: id(2), occurrence_id: id(3), due_at: "2026-12-19T21:00:00Z", deadline_at: "2026-12-19T23:00:00Z" };
  const accepted = (at) => ({ at, event: "accepted", subject: "source" });
  assert.equal(m.timelineWords(accepted("2026-12-19T20:59:00Z"), expected), "Source file accepted, before it was due");
  assert.equal(m.timelineWords(accepted("2026-12-19T21:00:00Z"), expected), "Source file accepted, before it was due");
  assert.equal(m.timelineWords(accepted("2026-12-19T21:01:00Z"), expected), "Source file accepted, 1 minute after it was due");
  assert.equal(m.timelineWords(accepted("2026-12-19T22:59:00Z"), expected), "Source file accepted, 119 minutes after it was due");
  assert.equal(m.timelineWords(accepted("2026-12-20T03:00:00Z"), expected), "Source file accepted, after its deadline, 6 hours after it was due");
  assert.equal(m.timelineWords(accepted("2026-12-23T21:00:00Z"), expected), "Source file accepted, after its deadline, 4 days after it was due");
  // A run nobody scheduled has no expectation to compare with.
  assert.equal(m.timelineWords(accepted("2026-12-19T21:01:00Z")), "Source file accepted");
});
