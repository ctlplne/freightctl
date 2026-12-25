import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
const bundle = await build({ entryPoints: ["src/link-grace-types.ts"], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
const g = await import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
const id = (n) => n.toString(16).padStart(8, "0") + "-5555-4555-8555-555555555555";

test("the link rule is decoded exactly and put in words (internal/api TestLinkGraceOverHTTPS)", () => {
  const never = { grace_days: null, revision: 0, changed_by: null, changed_event_id: null, observed_at: "2026-12-25T12:00:00Z" };
  const on = { ...never, grace_days: 7, revision: 1, changed_by: id(7), changed_event_id: id(8) };
  const off = { ...on, grace_days: null, revision: 2 };
  assert.match(g.linkGraceWords(g.asLinkGrace(never)), /^Off: /);
  assert.match(g.linkGraceWords(g.asLinkGrace(off)), /^Off: /);
  assert.match(g.linkGraceWords(g.asLinkGrace(on)), /until 7 days after their latest sign-in/);
  assert.match(g.linkGraceWords(g.asLinkGrace({ ...on, grace_days: 1 })), /until 1 day after/);
  for (const bad of [
    { ...on, grace_days: 0 },
    { ...on, grace_days: 91 },
    { ...on, grace_days: 1.5 },
    { ...on, grace_days: "7" },
    { ...never, grace_days: 7 },
    { ...never, changed_by: id(7) },
    { ...on, changed_by: null },
    { ...on, changed_event_id: "x" },
    { ...on, revision: -1 },
    { ...on, observed_at: "now" },
    { ...on, extra: true },
  ])
    assert.throws(() => g.asLinkGrace(bad), /invalid_server_response/, JSON.stringify(bad));
  assert.equal(g.asLinkGraceResult({ rule: on, replayed: true }).replayed, true);
  for (const bad of [{ rule: on }, { rule: on, replayed: "yes" }, { rule: on, replayed: false, extra: 1 }]) assert.throws(() => g.asLinkGraceResult(bad), /invalid_server_response/);
});
