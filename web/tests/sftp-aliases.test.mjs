import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const m = await load("src/sftp-alias-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-5555-4555-8555-555555555555";

test("login names follow the server's rule and pages are decoded exactly", () => {
  for (const ok of ["acme", "acme.eu", "a_b-c@d", "_x", "A".repeat(64)]) assert.equal(m.validLoginName(ok), true, ok);
  for (const bad of ["", "-acme", ".acme", "bad name", "a/b", "A".repeat(65), id(1), id(1) + ".acme"]) assert.equal(m.validLoginName(bad), false, bad);
  const page = { aliases: [{ account_id: id(2), alias: "acme", set_at: "2026-12-18T12:00:00Z" }], next: "acme" };
  assert.equal(m.asLoginNamePage(page).aliases[0].alias, "acme");
  assert.equal(m.asLoginNamePage({ aliases: [] }).next, undefined);
  for (const bad of [{ ...page, extra: 1 }, { aliases: [{ ...page.aliases[0], alias: "bad name" }] }, { aliases: [], next: "-x" }])
    assert.throws(() => m.asLoginNamePage(bad), /invalid_server_response/);
});
