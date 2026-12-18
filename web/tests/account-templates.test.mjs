import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { homeFolderName, validTemplateInput, asAccountTemplate, asAccountTemplateList } = await load("src/account-template-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-5555-4555-8555-555555555555";

test("the browser names a home folder exactly as the server will (internal/store TestHomeFolderNameTable)", () => {
  const table = {
    "Dana Supplier (EU)": "dana-supplier-eu",
    "  Acme -- Logistics  ": "acme-logistics",
    "Ünïcödé Straße": "unicode-stra-e",
    "Q4 2026 / Invoices": "q4-2026-invoices",
    "!!!": "",
    freightctl: "",
  };
  for (const [label, want] of Object.entries(table)) assert.equal(homeFolderName(label), want, label);
  assert.equal(homeFolderName("ab-".repeat(40)), "ab-".repeat(22).slice(0, 64).replace(/-$/, ""));
});

test("template input and server shapes are checked exactly", () => {
  const ok = { label: "Partner uploader", namespace_root: "/partners", home_folders: true, permissions: ["list", "read", "write"], lifetime_days: 30 };
  assert.equal(validTemplateInput(ok), true);
  for (const bad of [{ ...ok, label: "" }, { ...ok, namespace_root: "partners" }, { ...ok, permissions: [] }, { ...ok, permissions: ["read", "read"] }, { ...ok, lifetime_days: 0 }, { ...ok, lifetime_days: 3651 }])
    assert.equal(validTemplateInput(bad), false, JSON.stringify(bad));
  const shape = { id: id(1), ...ok, state: "active", revision: 1, changed_by: id(2), changed_at: "2026-12-18T12:00:00Z" };
  assert.equal(asAccountTemplate(shape).label, "Partner uploader");
  assert.equal(asAccountTemplate({ ...shape, lifetime_days: null }).lifetime_days, null);
  for (const bad of [{ ...shape, extra: 1 }, { ...shape, permissions: ["write", "list"] }, { ...shape, state: "paused" }, { ...shape, home_folders: "yes" }])
    assert.throws(() => asAccountTemplate(bad), /invalid_server_response/);
  assert.equal(asAccountTemplateList({ templates: [shape], limit: 200 }).length, 1);
  assert.throws(() => asAccountTemplateList({ templates: [shape], limit: 100 }), /invalid_server_response/);
});

test("a template may name an account group, decoded and validated exactly", () => {
  const groupID = id(7);
  const shape = { id: id(1), label: "Partner uploader", namespace_root: "/partners", home_folders: true, permissions: ["list", "read", "write"], lifetime_days: 30, state: "active", revision: 1, changed_by: id(2), changed_at: "2026-12-18T12:00:00Z" };
  assert.equal(asAccountTemplate({ ...shape, group_id: groupID }).group_id, groupID);
  assert.equal(asAccountTemplate(shape).group_id, undefined);
  assert.throws(() => asAccountTemplate({ ...shape, group_id: "finance" }), /invalid_server_response/);
  const input = { label: "Partner uploader", namespace_root: "/partners", home_folders: true, permissions: ["list"], lifetime_days: null };
  assert.equal(validTemplateInput({ ...input, group_id: groupID }), true);
  assert.equal(validTemplateInput({ ...input, group_id: "finance" }), false);
});
