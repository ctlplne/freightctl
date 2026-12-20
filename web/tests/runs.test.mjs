import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
const result = await build({
  entryPoints: ["src/runs-types.ts"],
  absWorkingDir: new URL("..", import.meta.url).pathname,
  bundle: true,
  write: false,
  format: "esm",
  target: "es2022",
});
const { asRunPage, runStateWords } = await import(
  "data:text/javascript;base64," +
    Buffer.from(result.outputFiles[0].contents).toString("base64")
);

const run = (n, extra = {}) => ({
    id: `0000000${n}-1111-4111-8111-111111111111`,
    workflow: { id: "000000aa-1111-4111-8111-111111111111", version: 2, hash: "a".repeat(64) },
    file_id: "000000bb-1111-4111-8111-111111111111",
    state: "queued",
    reason: "awaiting_worker",
    revision: 1,
    changed_at: "2026-12-20T03:13:10.413738Z",
    ...extra,
  }),
  page = (runs, extra = {}) => ({ runs, blocked_by_access_change: false, ...extra });

test("the run list decodes the caller's own runs in ID order as recorded", () => {
  const p = asRunPage(page([run(1), run(2)], { next: run(2).id }), "", 2);
  assert.deepEqual(p.runs.map((r) => r.id), [run(1).id, run(2).id]);
  assert.equal(p.next, run(2).id);
  assert.deepEqual(p.runs[0].workflow, run(1).workflow);
  assert.equal(asRunPage(page([run(3)]), run(2).id, 2).runs.length, 1);
  assert.equal(asRunPage(page([], { blocked_by_access_change: true }), "", 2).blocked_by_access_change, true);
  assert.equal(runStateWords(run(1)), "waiting (awaiting worker)");
  assert.equal(runStateWords(run(1, { state: "attention", reason: "output_held" })), "needs attention (output held)");
});

test("the run list refuses anything it was not asked for or cannot place", () => {
  for (const [name, v, after] of [
    ["out of order", page([run(2), run(1)]), ""],
    ["twice", page([run(1), run(1)]), ""],
    ["before after", page([run(1)]), run(2).id],
    ["more than the limit", page([run(1), run(2), run(3)]), ""],
    ["an unknown state", page([run(1, { state: "done" })]), ""],
    ["a reason that is not plain words", page([run(1, { reason: "<b>x</b>" })]), ""],
    ["an unreadable time", page([run(1, { changed_at: "soon" })]), ""],
    ["a bad workflow hash", page([run(1, { workflow: { ...run(1).workflow, hash: "x" } })]), ""],
    ["a version of zero", page([run(1, { workflow: { ...run(1).workflow, version: 0 } })]), ""],
    ["an extra field", page([run(1, { definition: {} })]), ""],
    ["an extra page field", page([run(1)], { more: true }), ""],
    ["a next on a short page", page([run(1)], { next: run(1).id }), ""],
    ["a next that is not the last row", page([run(1), run(2)], { next: run(1).id }), ""],
    ["no access flag", { runs: [run(1)] }, ""],
  ]) assert.throws(() => asRunPage(v, after, 2), undefined, name);
  // Filtered by state: every row must be in that state, and an unknown
  // filter is refused before any row is read.
  assert.equal(asRunPage(page([run(1, { state: "attention", reason: "output_held" })]), "", 2, "attention").runs.length, 1);
  assert.equal(asRunPage(page([]), "", 2, "kept_local").runs.length, 0);
  assert.throws(() => asRunPage(page([run(1)]), "", 2, "attention"), undefined, "a queued run in an attention page");
  assert.throws(() => asRunPage(page([]), "", 2, "done"), undefined, "an unknown filter");
});
