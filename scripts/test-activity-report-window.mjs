import assert from "node:assert/strict";
import { test } from "node:test";
import { activityReportWindow } from "./activity-report-window.mjs";

test("report window encloses microsecond events using canonical whole-second UTC controls", () => {
  assert.deepEqual(
    activityReportWindow([
      "2026-11-05T00:00:00.999999Z",
      "2026-11-05T00:00:00.000001Z",
    ]),
    { from: "2026-11-04T23:59:59Z", until: "2026-11-05T00:00:02Z" },
  );
  assert.deepEqual(
    activityReportWindow([
      "2026-11-05T23:59:59.999999Z",
      "2026-11-06T00:00:00.000001Z",
    ]),
    { from: "2026-11-05T23:59:58Z", until: "2026-11-06T00:00:02Z" },
  );
});

test("report window refuses invalid dates and intervals wider than the report contract", () => {
  for (const timestamps of [
    [],
    ["2026-02-30T00:00:00Z"],
    ["2026-11-05T00:00:00+00:00"],
    ["2026-11-05T00:00:00.0000001Z"],
    ["2026-11-05T00:00:00Z", "2026-12-07T00:00:00Z"],
  ])
    assert.throws(() => activityReportWindow(timestamps));
});
