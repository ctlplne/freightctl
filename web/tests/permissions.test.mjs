import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { build } from "esbuild";

const bundle = await build({ entryPoints: ["src/types.ts"], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
const t = await import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
const all = readFileSync(new URL("../../internal/store/store.go", import.meta.url), "utf8").match(/^var DefaultPermissions = \[\]string\{(.*)\}$/m)[1].split(", ").map((p) => JSON.parse(p));

test("the browser takes an account with every right that there is", () => {
  assert.equal(all.length, t.mostPermissions);
  assert.equal(new Set(all).size, all.length);
  const partner = { id: "4b0a8c55-0000-4000-8000-000000000001", label: "Acme", namespace_root: "/", registered_at: null };
  assert.deepEqual(t.asPartner({ ...partner, permissions: all }).permissions, all);
  assert.throws(() => t.asPartner({ ...partner, permissions: [...all, "another"] }));
});

test("every manager can make an account for the worker, also one without that right", () => {
  const session = (permissions) => ({ identity: { permissions } });
  assert.deepEqual(t.grantablePermissions(session(["admin", "accounts_manage"])), ["admin", "accounts_manage", "operate"]);
  assert.deepEqual(t.grantablePermissions(session(all)), all);
});
