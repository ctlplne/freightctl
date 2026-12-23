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
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const file = id(9), hold = id(10);
const sha = "a".repeat(64);
function transport(actor = id(3)) {
  const api = new Api();
  api.session = {
    identity: {
      tenant_id: id(1), partner_id: id(2), actor_id: actor, authority_revision: 1,
      root_policy_digest: "8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1",
      permissions: ["admin", "accounts_manage", "audit_read", "manage_paths"],
    },
    session: { id: id(4) },
    csrf_token: "csrf",
  };
  let result = null;
  const calls = [];
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
    return decode(structuredClone(result));
  };
  return { api, calls, set: (v) => (result = v) };
}
const policy = { revision: 2, minimum_seconds: 86400, expire_after_seconds: 864000, changed_at: "2026-12-03T10:00:00Z" };
function view(extra = {}) {
  return {
    observed_at: "2026-12-03T10:00:00.5Z", file_id: file, size_bytes: 20, sha256: sha,
    accepted_at: "2026-12-01T10:00:00Z", state: "deletable", policy, deletable_from: "2026-12-02T10:00:00Z",
    expires_at: "2026-12-11T10:00:00Z", holds: [], ...extra,
  };
}

test("policy reads null as no policy and sends an exact command with a meaning-bound key", async () => {
  const t = transport();
  t.set(null);
  assert.equal(await t.api.retentionPolicy(), null);
  t.set({ policy, replayed: false });
  const r = await t.api.setRetentionPolicy(1, 86400, 864000);
  assert.equal(r.policy.revision, 2);
  const put = t.calls.at(-1);
  assert.equal(put.options.method, "PUT");
  assert.match(put.path, /\/retention\/policy$/);
  assert.deepEqual(JSON.parse(put.options.body), { expected_revision: 1, minimum_seconds: 86400, expire_after_seconds: 864000 });
  const key = put.options.headers["Idempotency-Key"];
  assert.match(key, /^browser-retention-policy-[0-9a-f]{64}$/);
  await t.api.setRetentionPolicy(1, 86400, 864000);
  assert.equal(t.calls.at(-1).options.headers["Idempotency-Key"], key, "same meaning must replay");
  await t.api.setRetentionPolicy(1, 0, 864000);
  assert.notEqual(t.calls.at(-1).options.headers["Idempotency-Key"], key, "new meaning must not reuse a key");
  const other = transport(id(5));
  other.set({ policy, replayed: false });
  await other.api.setRetentionPolicy(1, 86400, 864000);
  assert.notEqual(other.calls.at(-1).options.headers["Idempotency-Key"], key, "keys are per actor");
});

test("files that failed their check can have a shorter limit of their own", async () => {
  const t = transport();
  const both = { ...policy, expire_refused_after_seconds: 172800 };
  t.set({ policy: both, replayed: false });
  const plain = t.calls.length;
  const r = await t.api.setRetentionPolicy(1, 86400, 864000, 172800);
  assert.equal(r.policy.expire_refused_after_seconds, 172800);
  const put = t.calls[plain];
  assert.deepEqual(JSON.parse(put.options.body), { expected_revision: 1, minimum_seconds: 86400, expire_after_seconds: 864000, expire_refused_after_seconds: 172800 });
  await t.api.setRetentionPolicy(1, 86400, 864000);
  assert.notEqual(t.calls.at(-1).options.headers["Idempotency-Key"], put.options.headers["Idempotency-Key"], "another meaning, another key");
  assert.equal("expire_refused_after_seconds" in JSON.parse(t.calls.at(-1).options.body), false);
  t.set(view({ refused: true, policy: both }));
  assert.equal((await t.api.fileRetention(file)).refused, true);
  for (const bad of [view({ refused: false }), view({ refused: "yes" }), view({ policy: { ...policy, expire_refused_after_seconds: 864001 } }), view({ policy: { ...policy, expire_refused_after_seconds: null } })]) {
    t.set(bad);
    await assert.rejects(() => t.api.fileRetention(file), { code: "invalid_server_response" });
  }
});

test("policy commands outside the database bounds never leave the browser", async () => {
  const t = transport();
  for (const args of [[-1, 0, null], [0, -1, null], [0, 315360001, null], [0, 0, 3599], [0, 86400, 3600], [0, 0.5, null], [0, 0, null, 3599], [0, 0, 7200, 7201], [0, 7200, null, 3600]]) {
    await assert.rejects(() => t.api.setRetentionPolicy(...args), { code: "invalid_retention_command" });
  }
  assert.equal(t.calls.length, 0);
});

test("the file view must be internally consistent", async () => {
  const t = transport();
  t.set(view());
  assert.equal((await t.api.fileRetention(file)).state, "deletable");
  for (const bad of [
    view({ file_id: id(11) }),
    view({ state: "deleted" }),
    view({ state: "in_use" }),
    view({ state: "in_use", in_use: "being_watched" }),
    view({ state: "held" }),
    view({ state: "held", holds: [{ hold_id: hold, file_id: file, case_reference: "has spaces", placed_at: "2026-12-02T10:00:00Z" }] }),
    view({ sha256: "A".repeat(64) }),
    view({ surprise: true }),
    view({ state: "deleted", deletion: { file_id: file, reason: "operator", state: "deleted", policy_revision: 2, object_count: 1, requested_at: "2026-12-03T09:00:00Z" } }),
    view({ policy: { ...policy, expire_after_seconds: 60 } }),
  ]) {
    t.set(bad);
    await assert.rejects(() => t.api.fileRetention(file), { code: "invalid_server_response" });
  }
  t.set(view({ state: "deleted", deletion: { file_id: file, reason: "operator", state: "deleted", policy_revision: null, object_count: 3, requested_at: "2026-12-03T09:00:00Z", completed_at: "2026-12-03T09:00:01Z" } }));
  assert.equal((await t.api.fileRetention(file)).deletion.object_count, 3);
  t.set(view({ state: "in_use", in_use: "current_path" }));
  assert.equal((await t.api.fileRetention(file)).in_use, "current_path");
  await assert.rejects(() => t.api.fileRetention("../files"), { code: "invalid_retention_command" });
});

test("hold, release and deletion bind their results to the requested file", async () => {
  const t = transport();
  const h = { hold_id: hold, file_id: file, case_reference: "CASE-2026/17", placed_at: "2026-12-03T10:00:00Z" };
  t.set({ hold: h, replayed: false });
  assert.equal((await t.api.placeLegalHold(file, "CASE-2026/17")).hold.hold_id, hold);
  assert.deepEqual(JSON.parse(t.calls.at(-1).options.body), { case_reference: "CASE-2026/17" });
  await assert.rejects(() => t.api.placeLegalHold(file, "free text"), { code: "invalid_retention_command" });
  t.set({ hold: { ...h, file_id: id(12) }, replayed: false });
  await assert.rejects(() => t.api.placeLegalHold(file, "CASE-2"), { code: "invalid_server_response" });
  t.set({ hold: { ...h, released_at: "2026-12-03T11:00:00Z" }, replayed: false });
  await t.api.releaseLegalHold(file, hold);
  assert.match(t.calls.at(-1).path, new RegExp(`/legal-holds/${hold}/release$`));
  const deletion = { file_id: file, reason: "operator", state: "deleted", policy_revision: 2, object_count: 1, requested_at: "2026-12-03T10:00:00Z", completed_at: "2026-12-03T10:00:01Z" };
  t.set({ deletion, replayed: true });
  const r = await t.api.deleteFileBytes(file);
  assert.equal(r.replayed, true);
  const del = t.calls.at(-1);
  assert.deepEqual(JSON.parse(del.options.body), { reason: "operator" });
  assert.match(del.options.headers["Idempotency-Key"], /^browser-retention-delete-[0-9a-f]{64}$/);
  t.set({ deletion, hold: { ...h }, replayed: false });
  await assert.rejects(() => t.api.deleteFileBytes(file), { code: "invalid_server_response" });
  t.set({ deletion: { ...deletion, file_id: id(13) }, replayed: false });
  await assert.rejects(() => t.api.deleteFileBytes(file), { code: "invalid_server_response" });
});
