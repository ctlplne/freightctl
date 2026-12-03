import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
import { readFile } from "node:fs/promises";

const bundle = await build({
  entryPoints: ["src/api.ts"],
  absWorkingDir: new URL("..", import.meta.url).pathname,
  bundle: true,
  write: false,
  format: "esm",
  target: "es2022",
});
const { Api } = await import(
  "data:text/javascript;base64," +
    Buffer.from(bundle.outputFiles[0].contents).toString("base64")
);
const fixture = JSON.parse(
  await readFile(
    new URL("./fixtures/audit-history.json", import.meta.url),
    "utf8",
  ),
);
const id = (n) =>
  n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const input = {
  from: "2026-11-05T00:00:00Z",
  until: "2026-11-06T00:00:00Z",
  kinds: ["FileAccepted", "DeliveryTransitioned"],
};
function transport() {
  const api = new Api();
  api.session = {
    identity: structuredClone(fixture.reader),
    session: { id: id(4) },
  };
  const calls = [];
  let during = () => {};
  let result = {
    profile: "event-activity-counts-v1",
    tenant_id: id(1),
    partner_id: id(2),
    reader_actor_id: id(3),
    from: input.from,
    until: input.until,
    observed_at: "2026-11-06T00:00:01Z",
    observation: "single-statement-snapshot",
    source: "events",
    payloads: "omitted",
    counts: [
      { kind: "DeliveryTransitioned", count: 0 },
      { kind: "FileAccepted", count: 2 },
    ],
    total: 2,
  };
  api.request = async (path, options, decode, ...rest) => {
    calls.push({ path, options, rest });
    during();
    return decode(result);
  };
  return {
    api,
    calls,
    during: (fn) => (during = fn),
    result: (value) => (result = value),
    response: () => structuredClone(result),
  };
}

test("activity report pins bounded selectors and reads scoped counts", async () => {
  const t = transport();
  const request = structuredClone(input);
  t.during(() => request.kinds.reverse());
  const report = await t.api.activityReport(request);
  assert.equal(report.total, 2);
  assert.equal(
    t.calls[0].path,
    `/v1/tenants/${id(1)}/partners/${id(2)}/audit/activity/report`,
  );
  assert.equal(t.calls[0].options.method, "POST");
  assert.deepEqual(JSON.parse(t.calls[0].options.body), {
    ...input,
    kinds: ["DeliveryTransitioned", "FileAccepted"],
  });
});

function signedEnvelope(change = () => {}) {
  const snapshot = {
    format: "freightctl-activity-report-snapshot-v1",
    id: id(8),
    report: {
      profile: "event-activity-counts-v1",
      tenant_id: id(1), partner_id: id(2), reader_actor_id: id(3),
      from: input.from, until: input.until, observed_at: "2026-11-06T00:00:01Z",
      observation: "repeatable-read-snapshot", source: "events", payloads: "omitted",
      counts: [{ kind: "DeliveryTransitioned", count: 0 }, { kind: "FileAccepted", count: 2 }], total: 2,
    },
    events: [
      { event_id: id(5), actor_id: id(3), kind: "FileAccepted", resource_id: id(7), recorded_at: "2026-11-05T00:00:01Z" },
      { event_id: id(6), actor_id: id(3), kind: "FileAccepted", resource_id: id(7), recorded_at: "2026-11-05T00:00:02Z" },
    ],
    protection_boundary: "Signed rows do not prove earlier database history.",
  };
  change(snapshot);
  return {
    format: snapshot.format,
    payload_base64: Buffer.from(JSON.stringify(snapshot)).toString("base64"),
    signature_base64: Buffer.alloc(64).toString("base64"),
    public_key_pem: "separately verify this key",
    key_sha256_der: "0".repeat(64),
  };
}

test("signed report pins selectors and checks the fixed row count before save", async () => {
  const t = transport();
  t.result(signedEnvelope());
  const result = await t.api.activityReportExport(input);
  assert.equal(result.envelope.format, "freightctl-activity-report-snapshot-v1");
  assert.deepEqual(result.selectors.kinds, ["DeliveryTransitioned", "FileAccepted"]);
  assert.equal(t.calls[0].path, `/v1/tenants/${id(1)}/partners/${id(2)}/audit/activity/export`);
  assert.equal(t.calls[0].options.method, "POST");
  assert.equal(t.calls[0].rest[1], 24 << 20);
});

test("saved report pins a rolling definition and verifies the selected signed window", async () => {
  const t = transport();
  const definition = {
    id: id(9), creator_actor_id: id(3), created_event_id: id(10), created_at: "2026-11-06T00:00:01Z",
    definition_hash: "a".repeat(64), request_key: "morning-1", name: "Morning exchange",
    kinds: ["DeliveryTransitioned", "FileAccepted"], window_seconds: 86400,
  };
  t.result(definition);
  const saved = await t.api.saveActivityReportDefinition({ request_key: "morning-1", name: "Morning exchange",
    kinds: ["FileAccepted", "DeliveryTransitioned"], window_seconds: 86400 });
  assert.equal(saved.id, definition.id);
  assert.deepEqual(JSON.parse(t.calls[0].options.body).kinds, definition.kinds);
  t.result({ definitions: [definition] });
  const page = await t.api.activityReportDefinitions();
  assert.equal(page.definitions[0].id, definition.id);
  t.result({ selectors: { ...input, kinds: definition.kinds }, envelope: signedEnvelope() });
  const exported = await t.api.exportActivityReportDefinition(saved);
  assert.equal(exported.envelope.format, "freightctl-activity-report-snapshot-v1");
  assert.deepEqual(exported.selectors.kinds, definition.kinds);
  assert.equal(t.calls[2].options.method, "POST");
  assert.match(t.calls[2].path, /\/audit\/activity\/definitions\/.*\/export$/);
  t.result({ selectors: { ...input, kinds: ["Other"] }, envelope: signedEnvelope() });
  await assert.rejects(() => t.api.exportActivityReportDefinition(saved), (error) => error.status === 502);
});

test("signed report refuses changed scope, selectors, rows and session", async () => {
  for (const change of [
    (s) => (s.report.tenant_id = id(9)),
    (s) => (s.report.total = 3),
    (s) => (s.events[0].kind = "DeliveryTransitioned"),
    (s) => (s.events[0].recorded_at = input.until),
    (s) => s.events.reverse(),
    (s) => (s.events[0].payload = "private"),
  ]) {
    const t = transport();
    t.result(signedEnvelope(change));
    await assert.rejects(() => t.api.activityReportExport(input), (error) => error.status === 502);
  }
  const t = transport();
  t.result(signedEnvelope());
  t.during(() => (t.api.session.identity.authority_revision++));
  await assert.rejects(() => t.api.activityReportExport(input));
});

test("activity report rejects missing authority and stale sessions", async () => {
  for (const mutate of [
    (api) => (api.session.identity.permissions = ["read"]),
    (api) => (api.session.identity.root_policy_digest = "d".repeat(64)),
  ]) {
    const t = transport();
    mutate(t.api);
    await assert.rejects(() => t.api.activityReport(input));
    assert.equal(t.calls.length, 0);
  }
  for (const mutate of [
    (api) => (api.session.identity.tenant_id = id(9)),
    (api) => api.session.identity.authority_revision++,
    (api) => (api.session.session.id = id(9)),
  ]) {
    const t = transport();
    t.during(() => mutate(t.api));
    await assert.rejects(() => t.api.activityReport(input));
  }
});

test("activity report rejects widening controls and forged counts", async () => {
  for (const invalid of [
    { ...input, kinds: [] },
    { ...input, kinds: Array(17).fill("FileAccepted") },
    { ...input, kinds: ["bad name"] },
    { ...input, until: input.from },
    { ...input, until: "2026-12-07T00:00:00Z" },
    { ...input, until: "2026-12-06T00:00:00.000001Z" },
    { ...input, actor_id: "invalid" },
    { ...input, from: "2026-11-05T00:00:00+00:00" },
    { ...input, include_payload: true },
  ]) {
    const t = transport();
    await assert.rejects(
      () => t.api.activityReport(invalid),
      (e) => e.status === 400,
    );
    assert.equal(t.calls.length, 0);
  }
  for (const mutate of [
    (v) => (v.tenant_id = id(9)),
    (v) => (v.payloads = "included"),
    (v) => (v.source = "files"),
    (v) => (v.receiver_outcome = "complete"),
    (v) => (v.total = 3),
    (v) => (v.counts[0].count = -1),
    (v) => (v.counts[0].kind = "Unexpected"),
    (v) => (v.counts[0].payload = "secret"),
    (v) => v.counts.reverse(),
    (v) => (v.until = "2026-11-07T00:00:00Z"),
  ]) {
    const t = transport(),
      response = t.response();
    mutate(response);
    t.result(response);
    await assert.rejects(
      () => t.api.activityReport(input),
      (e) => e.status === 502,
    );
  }
});

test("activity report accepts the exact 31-day and microsecond boundary", async () => {
  const t = transport(),
    response = t.response();
  response.until = "2026-12-06T00:00:00Z";
  response.from = "2026-11-05T00:00:00Z";
  t.result(response);
  const report = await t.api.activityReport({
    ...input,
    until: response.until,
  });
  assert.equal(report.until, response.until);
});

test("activity report sends canonical whole-second UTC controls", async () => {
  const t = transport();
  await t.api.activityReport({
    ...input,
    from: "2026-11-05T00:00:00.000Z",
    until: "2026-11-06T00:00:00.000Z",
  });
  const sent = JSON.parse(t.calls[0].options.body);
  assert.equal(sent.from, input.from);
  assert.equal(sent.until, input.until);
});

test("scheduled report pins a fixed UTC plan and checks the retained due window", async () => {
  const t = transport();
  const definition = {
    id: id(9), creator_actor_id: id(3), created_event_id: id(10), created_at: "2026-11-06T00:00:01Z",
    definition_hash: "a".repeat(64), request_key: "morning-1", name: "Morning exchange",
    kinds: ["DeliveryTransitioned", "FileAccepted"], window_seconds: 86400,
  };
  const plan = { request_key: "daily-1", definition_id: id(9), first_due: "2026-11-05T00:00:00Z", every_seconds: 86400, late_grace_seconds: 900 };
  const schedule = {
    ...plan, id: id(11), actor_id: id(3), input_hash: "b".repeat(64), definition_hash: "a".repeat(64),
    state: "active", revision: 3, authority_revision: 1, next_due: "2026-11-07T00:00:00Z", fence: 2,
    created_at: "2026-11-04T23:00:00.123456Z", changed_event_id: id(12),
  };
  t.result({ ...schedule, revision: 1, fence: 0, next_due: plan.first_due });
  const created = await t.api.createActivityReportSchedule(plan);
  assert.equal(created.id, schedule.id);
  assert.equal(t.calls[0].path, `/v1/tenants/${id(1)}/partners/${id(2)}/audit/activity/schedules`);
  assert.deepEqual(JSON.parse(t.calls[0].options.body), plan);
  t.result({ schedules: [schedule] });
  const page = await t.api.activityReportSchedules();
  assert.equal(page.schedules[0].next_due, schedule.next_due);
  t.result({ ...schedule, state: "paused", revision: 4, fence: 3 });
  const paused = await t.api.setActivityReportScheduleState(page.schedules[0], false);
  assert.equal(paused.state, "paused");
  assert.match(t.calls[2].path, /\/schedules\/.*\/pause$/);
  assert.deepEqual(JSON.parse(t.calls[2].options.body), { expected_revision: 3 });
  const due = input.until;
  const retained = { selectors: { ...input, kinds: definition.kinds }, envelope: signedEnvelope(), result_id: id(13), schedule_id: schedule.id, due };
  t.result(retained);
  const result = await t.api.scheduledActivityReportResult(page.schedules[0], definition, due);
  assert.equal(result.result_id, id(13));
  assert.equal(t.calls[3].path, `/v1/tenants/${id(1)}/partners/${id(2)}/audit/activity/schedules/${schedule.id}/result?due=${encodeURIComponent(due)}`);
  assert.equal(t.calls[3].rest[1], 24 << 20);
  for (const change of [
    (v) => (v.due = "2026-11-07T00:00:00Z"),
    (v) => (v.schedule_id = id(14)),
    (v) => (v.selectors.kinds = ["FileAccepted"]),
    (v) => (v.selectors.from = "2026-11-05T00:00:01Z"),
    (v) => (v.extra = true),
  ]) {
    const forged = structuredClone(retained);
    change(forged);
    t.result(forged);
    await assert.rejects(() => t.api.scheduledActivityReportResult(page.schedules[0], definition, due), (e) => e.status === 502);
  }
  for (const change of [
    (v) => (v.actor_id = id(15)),
    (v) => (v.next_due = "2026-11-07T00:00:01Z"),
    (v) => (v.state = "running"),
    (v) => (v.lease_owner = id(16)),
  ]) {
    const forged = structuredClone(schedule);
    change(forged);
    t.result({ schedules: [forged] });
    await assert.rejects(() => t.api.activityReportSchedules(), (e) => e.status === 502);
  }
});

test("scheduled report refuses unsafe plans before any request", async () => {
  const plan = { request_key: "daily-1", definition_id: id(9), first_due: "2026-11-05T00:00:00Z", every_seconds: 86400, late_grace_seconds: 900 };
  for (const invalid of [
    { ...plan, first_due: "2026-11-05T00:00:00.5Z" },
    { ...plan, first_due: "2026-11-05T00:00:00+00:00" },
    { ...plan, every_seconds: 59 },
    { ...plan, late_grace_seconds: 86400 },
    { ...plan, late_grace_seconds: 0 },
    { ...plan, definition_id: "invalid" },
    { ...plan, backfill: true },
  ]) {
    const t = transport();
    await assert.rejects(() => t.api.createActivityReportSchedule(invalid), (e) => e.code === "invalid_activity_report_schedule");
    assert.equal(t.calls.length, 0);
  }
  const t = transport();
  t.api.session.identity.permissions = ["read"];
  await assert.rejects(() => t.api.activityReportSchedules());
  assert.equal(t.calls.length, 0);
});
