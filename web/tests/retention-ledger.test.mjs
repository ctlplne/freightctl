import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const { readDeletionLedger } = await load("src/retention-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const tenant = id(1), partner = id(2);
const sha = (c) => c.repeat(64);
const entry = (n, extra = {}) => ({ file_id: id(n), size_bytes: n, sha256: sha("b"), reason: "operator", state: "deleted", requested_at: "2026-12-03T10:00:00.123456Z", completed_at: "2026-12-03T10:00:01Z", ...extra });
function client(respond) {
  const api = new Api();
  api.session = {
    identity: { tenant_id: tenant, partner_id: partner, actor_id: id(3), authority_revision: 1, root_policy_digest: "8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1", permissions: ["admin", "manage_paths", "inspect"] },
    session: { id: id(4) },
    csrf_token: "csrf",
  };
  const calls = [];
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
    return decode(structuredClone(await respond(path, options, calls.length)));
  };
  return { api, calls };
}

test("ledger pages must stay in order after the cursor and name their last entry as next", async () => {
  const page = { entries: [entry(5), entry(6)], next: id(6) };
  const t = client(() => page);
  assert.equal((await t.api.deletionLedgerPage("", 2)).next, id(6));
  assert.match(t.calls[0].path, /\/retention\/deletion-ledger\?limit=2$/);
  await t.api.deletionLedgerPage(id(4), 2);
  assert.match(t.calls[1].path, new RegExp(`limit=2&after=${id(4)}$`));
  for (const bad of [
    { entries: [entry(6), entry(5)] },
    { entries: [entry(5), entry(5)] },
    { entries: [entry(5), entry(6)], next: id(5) },
    { entries: [entry(5)], next: id(5) },
    { entries: [entry(5, { surprise: 1 })] },
    { entries: [entry(5, { completed_at: undefined })] },
    { entries: [entry(5, { sha256: sha("B") })] },
    { entries: [entry(5, { reason: "privacy" })] },
    { entries: [entry(5)], extra: true },
  ]) {
    const u = client(() => JSON.parse(JSON.stringify(bad)));
    await assert.rejects(() => u.api.deletionLedgerPage("", 2), { code: "invalid_server_response" }, JSON.stringify(bad));
  }
  const behind = client(() => ({ entries: [entry(4)] }));
  await assert.rejects(() => behind.api.deletionLedgerPage(id(4), 2), { code: "invalid_server_response" });
  for (const [after, limit] of [["", 0], ["", 501], ["../x", 1]]) {
    await assert.rejects(() => t.api.deletionLedgerPage(after, limit), { code: "invalid_retention_command" });
  }
  assert.equal(t.calls.length, 2);
});

test("export walks every page into the CLI ledger file format", async () => {
  const t = client((path) => (path.includes("after=") ? { entries: [entry(501)] } : { entries: Array.from({ length: 500 }, (_, i) => entry(i + 1)), next: id(500) }));
  const ledger = await t.api.exportDeletionLedger();
  assert.equal(t.calls.length, 2);
  assert.deepEqual(Object.keys(ledger), ["schema_version", "profile", "tenant_id", "partner_id", "exported_at", "entries"]);
  assert.equal(ledger.profile, "freightctl-deletion-ledger-v1");
  assert.equal(ledger.entries.length, 501);
  assert.equal(readDeletionLedger(JSON.stringify(ledger), tenant, partner).entries.length, 501, "the browser reads back its own file");
  const switching = client(() => ({ entries: Array.from({ length: 500 }, (_, i) => entry(i + 1)), next: id(500) }));
  const original = switching.api.request;
  switching.api.request = async (...args) => {
    const out = await original(...args);
    switching.api.session = { ...switching.api.session, identity: { ...switching.api.session.identity, actor_id: id(7) } };
    return out;
  };
  await assert.rejects(() => switching.api.exportDeletionLedger(), { code: "context_changed" });
  assert.equal(switching.calls.length, 1, "no page is read under another identity");
});

test("a chosen ledger file is checked before anything is sent", () => {
  const good = { schema_version: 1, profile: "freightctl-deletion-ledger-v1", tenant_id: tenant, partner_id: partner, exported_at: "2026-12-03T10:00:02.123456789Z", entries: [entry(1), entry(2, { state: "removing", completed_at: undefined })] };
  assert.equal(readDeletionLedger(JSON.stringify(good), tenant, partner).entries.length, 2, "a CLI ledger with a nanosecond stamp is accepted");
  for (const bad of [
    "not json",
    { ...good, profile: "other" },
    { ...good, schema_version: 2 },
    { ...good, partner_id: id(9) },
    { ...good, entries: [entry(1), entry(1)] },
    { ...good, entries: [entry(1, { size_bytes: -1 })] },
    { ...good, surprise: true },
    { ...good, exported_at: "yesterday" },
  ]) {
    assert.throws(() => readDeletionLedger(typeof bad === "string" ? bad : JSON.stringify(bad), tenant, partner), { code: "invalid_deletion_ledger" });
  }
});

test("re-apply sends trays of 100 exact entries under one ledger-bound prefix and checks every answer", async () => {
  const entries = Array.from({ length: 250 }, (_, i) => entry(i + 1));
  const ledger = { schema_version: 1, profile: "freightctl-deletion-ledger-v1", tenant_id: tenant, partner_id: partner, exported_at: "2026-12-03T10:00:02Z", entries };
  const answer = (options) => {
    const sent = JSON.parse(options.body).entries;
    return { outcomes: Object.fromEntries(sent.map((e, i) => [e.file_id, i === 0 ? "deleted" : "already_deleted"])), deleted: 1 };
  };
  const t = client((path, options) => answer(options));
  const progress = [];
  const r = await t.api.reapplyDeletionLedger(ledger, (n) => progress.push(n));
  assert.equal(t.calls.length, 3);
  assert.deepEqual(progress, [100, 200, 250]);
  assert.equal(r.deleted, 3);
  assert.equal(Object.keys(r.outcomes).length, 250);
  const keys = new Set(t.calls.map((c) => c.options.headers["Idempotency-Key"]));
  assert.equal(keys.size, 1);
  const [key] = keys;
  assert.match(key, /^browser-ledger-[0-9a-f]{48}$/);
  assert.ok(key.length <= 64);
  for (const c of t.calls) {
    assert.match(c.path, /\/retention\/deletion-ledger\/reapply$/);
    for (const e of JSON.parse(c.options.body).entries) assert.deepEqual(Object.keys(e), ["file_id", "size_bytes", "sha256"]);
  }
  const again = client((path, options) => answer(options));
  await again.api.reapplyDeletionLedger(ledger);
  assert.equal(again.calls[0].options.headers["Idempotency-Key"], key, "the same ledger resumes under the same prefix");
  const changed = client((path, options) => answer(options));
  await changed.api.reapplyDeletionLedger({ ...ledger, entries: [entry(1, { sha256: sha("c") })] });
  assert.notEqual(changed.calls[0].options.headers["Idempotency-Key"], key, "different bytes get a different prefix");

  const one = { ...ledger, entries: [entry(1)] };
  for (const bad of [
    { outcomes: {}, deleted: 0 },
    { outcomes: { [id(1)]: "deleted", [id(2)]: "deleted" }, deleted: 2 },
    { outcomes: { [id(1)]: "vanished" }, deleted: 0 },
    { outcomes: { [id(1)]: "deleted" }, deleted: 0 },
    { outcomes: { [id(1)]: "absent" }, deleted: 1 },
    { outcomes: { [id(1)]: "deleted" }, deleted: 1, extra: true },
  ]) {
    const u = client(() => bad);
    await assert.rejects(() => u.api.reapplyDeletionLedger(one), { code: "invalid_server_response" }, JSON.stringify(bad));
  }
  const u = client(() => ({ outcomes: { [id(1)]: "in_use_current_path" }, deleted: 0 }));
  assert.equal((await u.api.reapplyDeletionLedger(one)).outcomes[id(1)], "in_use_current_path");
  const none = client(() => assert.fail("nothing may be sent"));
  for (const bad of [{ ...one, partner_id: id(9) }, { ...one, entries: [] }]) {
    await assert.rejects(() => none.api.reapplyDeletionLedger(bad), { code: "invalid_deletion_ledger" });
  }
});
