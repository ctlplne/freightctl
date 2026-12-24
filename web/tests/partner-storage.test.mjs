import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const m = await load("src/partner-storage-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-7777-4777-8777-777777777777";
const limit = { revision: 2, max_bytes: 5 * 2 ** 30, set_by: id(9), set_at: "2026-12-24T10:00:00.5Z" };
const page = {
  tenant: { stored_bytes: 700000, stored_objects: 7 }, tenant_max_bytes: 2000000,
  partners: [{ partner_id: id(1), label: "Payroll", use: { stored_bytes: 300000, stored_objects: 3 }, limit }, { partner_id: id(2), label: "", use: { stored_bytes: 0, stored_objects: 0 } }], next: id(2),
};

test("storage per partner is decoded exactly (cmd/freightctl TestOnePartnerHasAStorageLimit)", () => {
  assert.deepEqual(m.asPartnerStoragePage(structuredClone(page)), page);
  assert.equal(m.asPartnerStoragePage({ tenant: {}, partners: [{ partner_id: id(1), label: "", use: {} }] }).partners.length, 1);
  assert.equal(m.asPartnerStorageLimit({ ...limit, replayed: true }).replayed, true);
  const ruled = { ...page, every_partner: { ...limit, max_objects: 40 } };
  assert.deepEqual(m.asPartnerStoragePage(structuredClone(ruled)), ruled);
  assert.throws(() => m.asPartnerStoragePage({ ...page, every_partner: { ...limit, revision: 0 } }), /invalid_server_response/);
  const [first, second] = page.partners;
  for (const wrong of [
    { ...page, tenant: { stored_bytes: 5 } }, { ...page, tenant: { stored_bytes: -1, stored_objects: 1 } }, { ...page, tenant_max_bytes: 0 },
    { ...page, partners: [second, first] }, { ...page, partners: [first, first] }, { ...page, next: id(1) }, { ...page, partners: null }, { ...page, more: 1 },
    { ...page, partners: [{ ...first, limit: { ...limit, revision: 0 } }], next: id(1) }, { ...page, partners: [{ ...first, limit: { ...limit, max_bytes: 2 ** 53 } }], next: id(1) },
    { ...page, partners: [{ ...first, limit: { ...limit, set_by: "somebody" } }], next: id(1) }, { ...page, partners: [{ ...first, use: { stored_bytes: "5", stored_objects: 1 } }], next: id(1) },
  ])
    assert.throws(() => m.asPartnerStoragePage(wrong), /invalid_server_response/, JSON.stringify(wrong).slice(0, 120));
});

test("use and limits are put in plain words", () => {
  assert.equal(m.useWords({ stored_bytes: 1536, stored_objects: 1 }), "1.5 KiB (1,536 bytes) in 1 file");
  assert.equal(m.useWords({}), "Not counted yet");
  assert.equal(m.limitWords(limit), "At most 5.0 GiB (5,368,709,120 bytes)");
  assert.equal(m.limitWords({ ...limit, max_objects: 1 }), "At most 5.0 GiB (5,368,709,120 bytes) and 1 file");
  assert.equal(m.limitWords({ revision: 3 }), "No limit of its own");
  assert.equal(m.limitWords(undefined), "No limit of its own");
  assert.equal(m.tenantWords({ tenant: { stored_bytes: 100, stored_objects: 2 }, partners: [], tenant_max_objects: 10 }),
    "Your organization stores 100 bytes in 2 files. At most 10 files, as the server’s operator decided.");
  assert.equal(m.tenantWords({ tenant: {}, partners: [] }), "The server has not counted yet what your organization stores. The server sets it no limit of its own.");
});

test("a partner's own number replaces the rule's, and the row says which is which", () => {
  const rule = { ...limit, max_bytes: 1024, max_objects: 9 };
  assert.equal(m.partnerLimitWords(undefined, undefined), "No limit of its own");
  assert.equal(m.partnerLimitWords(limit, undefined), "At most 5.0 GiB (5,368,709,120 bytes)");
  assert.equal(m.partnerLimitWords(undefined, rule), "At most 1.0 KiB (1,024 bytes) and 9 files, by the rule for every partner");
  assert.equal(m.partnerLimitWords({ ...limit, max_bytes: undefined }, rule), "At most 1.0 KiB (1,024 bytes) and 9 files, by the rule for every partner");
  assert.equal(m.partnerLimitWords(limit, rule), "At most 5.0 GiB (5,368,709,120 bytes), and by the rule for every partner at most 9 files");
  assert.equal(m.partnerLimitWords({ ...limit, max_objects: 1 }, rule), "At most 5.0 GiB (5,368,709,120 bytes) and 1 file");
  assert.equal(m.ruleWords(undefined), "No limit");
  assert.equal(m.ruleWords(rule), "At most 1.0 KiB (1,024 bytes) and 9 files");
});

test("a limit is typed in the unit that keeps it exact, and an empty field takes it away", () => {
  for (const n of [1, 1023, 1024, 300000, 2 ** 20, 3 * 2 ** 29, 5 * 2 ** 30, 2 ** 40, 2 ** 53 - 1]) {
    const { amount, unit } = m.sizeInput(n);
    assert.deepEqual(m.limitCommand(4, amount, unit, ""), { expected_revision: 4, max_bytes: n });
  }
  assert.deepEqual(m.sizeInput(5 * 2 ** 30), { amount: "5", unit: "GiB" });
  assert.deepEqual(m.sizeInput(undefined), { amount: "", unit: "GiB" });
  assert.deepEqual(m.limitCommand(0, " 1.5 ", "GiB", " 200 "), { expected_revision: 0, max_bytes: 1610612736, max_objects: 200 });
  assert.deepEqual(m.limitCommand(2, "", "GiB", ""), { expected_revision: 2 });
  for (const [amount, unit, objects] of [["0", "GiB", ""], ["-1", "GiB", ""], ["many", "GiB", ""], ["1e3", "GiB", ""], ["0.2", "bytes", ""], ["9000", "TiB", ""], ["1", "GB", ""], ["", "GiB", "0"], ["", "GiB", "1.5"], ["1,5", "GiB", ""]])
    assert.equal(m.limitCommand(0, amount, unit, objects), null, `${amount} ${unit} ${objects}`);
});
