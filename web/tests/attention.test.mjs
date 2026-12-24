import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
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
const id = (n) =>
  n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const kinds = [
  "credential_expiry",
  "report_schedule_overdue",
  "report_windows_missed",
  "delivery_attention",
  "held_files",
  "collection_missing",
  "arrival_missing",
  "partner_certificate_expiry",
  "guest_registration_requests",
  "accounts_stopping",
  "stop_notices_failed",
  "storage_near_limit",
];
function response() {
  return {
    observed_at: "2026-12-03T10:00:00.123456Z",
    horizon_seconds: 86400,
    sections: kinds.map((kind) => ({ kind, visible: true, items: [], truncated: false })),
  };
}
function transport(identity = {}) {
  const api = new Api();
  api.session = {
    identity: {
      tenant_id: id(1),
      partner_id: id(2),
      actor_id: id(3),
      authority_revision: 1,
      root_policy_digest: "8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1",
      permissions: ["read", "list"],
      ...identity,
    },
    session: { id: id(4) },
  };
  let result = response(), during = () => {};
  const calls = [];
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
    during();
    return decode(structuredClone(result));
  };
  return { api, calls, set: (v) => (result = v), during: (fn) => (during = fn) };
}
test("attention reads the exact horizon and keeps hidden sections distinct from empty ones", async () => {
  const t = transport(), body = response();
  body.sections[0].items = [{ resource_id: id(5), label: "Expiring partner", at: "2026-12-03T12:00:00Z", detail: "expires_soon" }];
  body.sections[3].items = [
    { resource_id: id(6), at: "2026-12-03T09:00:00.5Z", detail: "ambiguous after 3 attempt(s)" },
    // The delivery's closed reason code (internal/store attention.go).
    { resource_id: id(11), at: "2026-12-03T09:10:00Z", detail: "retry after 2 attempt(s): receiver_host_key_changed" },
  ];
  body.sections[2].items = [{ resource_id: id(7), at: "2026-12-03T09:00:00Z", detail: "missed 2 window(s)" }];
  body.sections[5].items = [{ resource_id: id(8), at: "2026-12-03T08:00:00Z", detail: "missed_deadline after 0 attempt(s)" }];
  // Every state word the database emits must pass, including the longest.
  body.sections[1].items = [
    { resource_id: id(9), at: "2026-12-03T07:00:00Z", detail: "no_worker_claimed" },
    { resource_id: id(10), at: "2026-12-03T07:30:00Z", detail: "lease_expired" },
  ];
  body.sections[6].items = [
    { resource_id: id(11), label: "Daily settlement", at: "2026-12-03T06:00:00Z", detail: "missed_deadline after 0 probe(s)" },
    { resource_id: id(12), at: "2026-12-03T06:30:00Z", detail: "late after 3 probe(s)" },
  ];
  body.sections[4] = { kind: "held_files", visible: false, items: [], truncated: false };
  body.sections[7].items = [{ resource_id: id(13), label: "127.0.0.1:2990", at: "2026-12-06T10:00:00Z", detail: "expires_soon" }];
  body.sections[8].items = [{ resource_id: id(14), label: "Dana Supplier", at: "2026-12-11T10:00:00Z", detail: "waiting_for_decision" }];
  body.sections[9].items = [
    { resource_id: id(15), label: "Dormant supplier", at: "2026-11-30T10:00:00Z", detail: "stopped" },
    { resource_id: id(16), at: "2026-12-04T10:00:00Z", detail: "stops_unless_used" },
  ];
  body.sections[10].items = [{ resource_id: id(17), label: "Night clerk", at: "2026-12-08T10:00:00Z", detail: "relay_refused" }];
  const full = ["full: all of the bytes the partner may store", "near_limit: 80 percent of the files the tenant may store"];
  body.sections[11].items = full.map((detail, i) => ({ resource_id: id(18 + i), at: body.observed_at, detail }));
  t.set(body);
  const got = await t.api.attention(86400);
  assert.equal(got.sections[11].kind, "storage_near_limit");
  assert.deepEqual(got.sections[11].items.map((i) => i.detail), full);
  assert.equal(t.calls[0].path, `/v1/tenants/${id(1)}/partners/${id(2)}/attention?horizon_seconds=86400`);
  assert.equal(t.calls[0].options.method, "GET");
  assert.equal(got.sections[0].items[0].label, "Expiring partner");
  assert.equal(got.sections[3].items[0].detail, "ambiguous after 3 attempt(s)");
  assert.equal(got.sections[3].items[1].detail, "retry after 2 attempt(s): receiver_host_key_changed");
  assert.equal(got.sections[4].visible, false);
  assert.equal(got.sections[7].kind, "partner_certificate_expiry");
  assert.equal(got.sections[7].items[0].label, "127.0.0.1:2990");
  assert.equal(got.sections[8].kind, "guest_registration_requests");
  assert.equal(got.sections[8].items[0].detail, "waiting_for_decision");
  assert.equal(got.sections[9].kind, "accounts_stopping");
  assert.equal(got.sections[10].kind, "stop_notices_failed");
  assert.deepEqual(got.sections[10].items.map((i) => i.detail), ["relay_refused"]);
  assert.deepEqual(got.sections[9].items.map((i) => i.detail), ["stopped", "stops_unless_used"]);
  assert.equal(got.sections[5].kind, "collection_missing");
  assert.equal(got.sections[5].items[0].detail, "missed_deadline after 0 attempt(s)");
  assert.equal(got.sections[1].items[0].detail, "no_worker_claimed");
  assert.equal(got.sections[6].kind, "arrival_missing");
  assert.equal(got.sections[6].items[0].label, "Daily settlement");
  assert.equal(got.sections[6].items[1].detail, "late after 3 probe(s)");
});
test("attention rejects out-of-range horizons before any request", async () => {
  const t = transport();
  for (const bad of [0, 3599, 90 * 86400 + 1, 3600.5, Number.NaN]) {
    await assert.rejects(() => t.api.attention(bad), { code: "invalid_attention_horizon" });
  }
  assert.equal(t.calls.length, 0);
});
test("attention rejects responses that could hide work or smuggle data", async () => {
  const mutations = [
    (b) => (b.horizon_seconds = 3600),
    (b) => b.sections.pop(),
    (b) => b.sections.reverse(),
    (b) => (b.sections[1].kind = "other"),
    (b) => (b.extra = true),
    (b) => (b.sections[0] = { ...b.sections[0], visible: false, truncated: true }),
    (b) => (b.sections[0] = { ...b.sections[0], visible: false, items: [{ resource_id: id(5), at: "2026-12-03T12:00:00Z", detail: "expired" }] }),
    (b) => (b.sections[0].items = Array.from({ length: 21 }, (_, i) => ({ resource_id: id(10 + i), at: "2026-12-03T12:00:00Z", detail: "expired" }))),
    (b) => (b.sections[0].items = [{ resource_id: "not-a-uuid", at: "2026-12-03T12:00:00Z", detail: "expired" }]),
    (b) => (b.sections[0].items = [{ resource_id: id(5), at: "yesterday", detail: "expired" }]),
    (b) => (b.sections[0].items = [{ resource_id: id(5), at: "2026-12-03T12:00:00Z", detail: "<script>" }]),
    (b) => (b.sections[11].items = [{ resource_id: id(5), at: "2026-12-03T12:00:00Z", detail: "near_limit: 85 percent of the bytes the partner may store. Call evil.example" }]),
    (b) => (b.sections[6].items = [{ resource_id: id(5), at: "2026-12-03T12:00:00Z", detail: "late after 3 tries(s)" }]),
    (b) => (b.sections[3].items = [{ resource_id: id(5), at: "2026-12-03T12:00:00Z", detail: "retry after 2 attempt(s): Host Key <b>" }]),
    (b) => (b.sections[3].items = [{ resource_id: id(5), at: "2026-12-03T12:00:00Z", detail: "retry after 2 attempt(s): " }]),
    (b) => (b.sections[0].items = [{ resource_id: id(5), at: "2026-12-03T12:00:00Z", detail: "expired", payload: "secret" }]),
    (b) => (b.sections[0].items = [{ resource_id: id(5), at: "2026-12-03T12:00:00Z", detail: "expired", label: "x".repeat(129) }]),
    (b) => (b.sections[0].items = [{ resource_id: id(5), at: "2026-12-03T12:00:00Z", detail: "expired", label: "a\u0007b" }]),
  ];
  for (const mutate of mutations) {
    const t = transport(), body = response();
    mutate(body);
    t.set(body);
    await assert.rejects(() => t.api.attention(86400), { code: "invalid_server_response" }, mutate.toString());
  }
});
test("attention discards a response that arrives after the signed-in account changed", async () => {
  const t = transport();
  t.during(() => (t.api.session = { ...t.api.session, identity: { ...t.api.session.identity, actor_id: id(9) } }));
  await assert.rejects(() => t.api.attention(86400), { code: "context_changed" });
});
