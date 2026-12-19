import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
const bundle = await build({
  entryPoints: ["src/file-revisions-types.ts"],
  absWorkingDir: new URL("..", import.meta.url).pathname,
  bundle: true,
  write: false,
  format: "esm",
  target: "es2022",
});
const p = await import(
  "data:text/javascript;base64," +
    Buffer.from(bundle.outputFiles[0].contents).toString("base64")
);

const id = (n) => `0000000${n}-1111-4111-8111-111111111111`;
const revision = (n, extra = {}) => ({
  entry_revision: n,
  revision_id: id(n),
  size_bytes: 10 + n,
  sha256: String(n).repeat(64).slice(0, 64),
  published_at: `2026-12-19T10:0${n}:00.123456Z`,
  published_by: id(9),
  current: false,
  bytes_deleted: false,
  ...extra,
});
const answer = (revisions, extra = {}) => ({
  profile: "namespace-revisions-v1",
  entry: { path: "/work/a.csv", kind: "file" },
  revisions,
  truncated: false,
  ...extra,
});

test("a file's revisions are read only as the newest-first history of that file", () => {
  const h = p.asFileRevisionHistory(answer([revision(3, { current: true }), revision(2), revision(1, { bytes_deleted: true })]), "/work/a.csv");
  assert.equal(h.revisions.length, 3);
  assert.deepEqual(h.revisions.map(p.revisionState), ["Current", "Earlier", "Earlier; bytes deleted under retention"]);
  assert.equal(p.revisionTime(h.revisions[0]), "2026-12-19 10:03:00 UTC");
  // A history whose newest publication is no longer current is still read.
  assert.equal(p.asFileRevisionHistory(answer([revision(2), revision(1)]), "/work/a.csv").revisions[0].current, false);
  for (const bad of [
    answer([revision(3, { current: true })], { profile: "namespace-revisions-v2" }),
    answer([revision(3, { current: true })], { entry: { path: "/work/other.csv", kind: "file" } }),
    answer([revision(3, { current: true })], { entry: { path: "/work/a.csv", kind: "dir" } }),
    answer([]),
    answer([revision(2), revision(3, { current: true })]),
    answer([revision(3, { current: true }), revision(2, { current: true })]),
    answer([revision(3, { current: true }), revision(3)]),
    answer([revision(3, { sha256: "x".repeat(64) })]),
    answer([revision(3, { published_at: "2026-12-19 10:03:00" })]),
    answer([revision(3, { revision_id: "not-an-id" })]),
    answer([revision(3, { size_bytes: -1 })]),
    answer(Array.from({ length: 101 }, (_, i) => revision(101 - i))),
  ])
    assert.throws(() => p.asFileRevisionHistory(bad, "/work/a.csv"));
});
