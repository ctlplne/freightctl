import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { build } from "esbuild";

async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022", jsx: "automatic" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const a = await load("src/arrivals-types.ts"), c = await load("src/collections-types.ts"), page = await load("src/collections.tsx");
const go = (name) => readFileSync(new URL("../../internal/" + name, import.meta.url), "utf8");

test("the browser knows every reason for which a look at a source can fail", () => {
  const all = go("store/scheduled_collections.go").match(/^var FailedLooks = \[\]string\{(.*)\}$/m)[1].split(", ").map((r) => JSON.parse(r));
  assert.deepEqual(a.failedLooks, all);
  for (const reason of all) assert.ok(page.reasons[reason], reason);
  assert.equal(a.lookFailed({ state: "waiting", reason: all[0] }), true);
  assert.equal(a.lookFailed({ state: "missing", reason: all[0] }), true);
  assert.equal(a.lookFailed({ state: "waiting", reason: "expected_ready_manifest_not_observed" }), false);
  assert.equal(a.lookFailed({ state: "ready", reason: all[0] }), false);
});

test("a collection may be tried as often as the server tries it", () => {
  assert.equal(c.mostAttempts, Number(go("delivery/again.go").match(/^const MaxAttempts = (\d+)$/m)[1]));
  assert.equal(c.longestCutoff, 604800);
});
