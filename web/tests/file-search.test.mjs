import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-4444-4444-8444-444444444444";

test("a file search sends a bounded, normalized query and decodes the listing shape", async () => {
  const api = new Api();
  api.session = { identity: { tenant_id: id(1), partner_id: id(2), actor_id: id(3), authority_revision: 1, root_policy_digest: "x", permissions: ["list", "read"] }, session: { id: id(9) }, csrf_token: "csrf" };
  const calls = [];
  api.request = async (path, options, decode) => {
    calls.push(path);
    return decode({ entries: [{ id: id(5), path: "/inbound/choose-c.csv", parent: "/inbound", kind: "file", file_id: id(6), owner_actor_id: id(3), mode: 420, modified_at: "2026-12-18T12:00:00Z", revision: 1, deleted: false, changed_event_id: id(7), size_bytes: 3 }], next: "/inbound/choose-c.csv" });
  };
  const page = await api.searchEntries("/inbound", "  Café  ");
  assert.equal(page.entries[0].path, "/inbound/choose-c.csv");
  const url = new URL("https://x" + calls[0]);
  assert.equal(url.pathname, `/v1/tenants/${id(1)}/partners/${id(2)}/namespace/search`);
  assert.equal(url.searchParams.get("q"), "Café", "trimmed and NFC, like the server");
  assert.equal(url.searchParams.get("path"), "/inbound");
  assert.equal(url.searchParams.get("limit"), "50");
  for (const bad of ["a", " b ", "x".repeat(101), "tab\there"]) assert.throws(() => api.searchEntries("/", bad), /invalid_search_query/);
});
