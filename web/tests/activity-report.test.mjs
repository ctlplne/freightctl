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
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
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
