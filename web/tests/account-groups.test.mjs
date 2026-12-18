import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const g = await load("src/account-group-types.ts");
const fm = await load("src/file-manager-plan.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-5555-4555-8555-555555555555";

test("account groups are decoded exactly, with sorted distinct members", () => {
  const shape = { id: id(1), label: "Finance", members: [id(2), id(3)], state: "active", revision: 1, changed_by: id(9), changed_at: "2026-12-18T12:00:00Z" };
  assert.equal(g.asAccountGroup(shape).members.length, 2);
  for (const bad of [{ ...shape, members: [id(3), id(2)] }, { ...shape, members: [id(2), id(2)] }, { ...shape, members: ["alice"] }, { ...shape, state: "paused" }, { ...shape, extra: true }])
    assert.throws(() => g.asAccountGroup(bad), /invalid_server_response/);
  assert.equal(g.asAccountGroupList({ groups: [shape], limit: 200 }).length, 1);
  assert.equal(g.validGroupInput({ label: "Finance", members: [id(3), id(2)] }), true);
  for (const bad of [{ label: "", members: [] }, { label: " x", members: [] }, { label: "Finance", members: [id(2), id(2)] }, { label: "Finance", members: ["bob"] }])
    assert.equal(g.validGroupInput(bad), false, JSON.stringify(bad));
});

test("folder access can name a group, clear it, or leave it as it is", () => {
  const dir = { id: "e1", path: "/finance", kind: "dir", size_bytes: 0, revision: 3, mode: 0o770 };
  assert.deepEqual(fm.accessCommand(dir, 0o770, id(5)).command, { operation: "setstat", path: "/finance", mode: 0o770, expected_revision: 3, group_id: id(5) });
  assert.match(fm.accessCommand(dir, 0o770, "").problem, /already/, "no group and no change");
  assert.match(fm.accessCommand(dir, 0o770).problem, /already/, "group left as it is");
  assert.deepEqual(fm.accessCommand({ ...dir, group_id: id(5) }, 0o770, "").command, { operation: "setstat", path: "/finance", mode: 0o770, expected_revision: 3, group_id: "" });
  assert.deepEqual(fm.accessCommand({ ...dir, group_id: id(5) }, 0o750).command, { operation: "setstat", path: "/finance", mode: 0o750, expected_revision: 3 });
  assert.match(fm.groupAccessWords(0o770, "Finance"), /^Members of Finance may add and read files/);
  assert.equal(fm.groupAccessWords(0o700, "Finance"), "Only its creator may see inside");
});
