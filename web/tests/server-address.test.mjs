import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { build } from "esbuild";
const bundle = await build({ entryPoints: ["src/server-address.ts"], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
const a = await import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
const list = JSON.parse(readFileSync(new URL("fixtures/server-addresses.json", import.meta.url), "utf8"));

// The same list judges the Go code (internal/egress) and PostgreSQL's guard
// (internal/store).
test("the console reads a server's address exactly as the server and its database do", () => {
  assert.ok(list.valid.length >= 15 && list.refused.length >= 30);
  for (const address of list.valid) {
    assert.ok(a.validServerAddress(address), address + " is refused");
    assert.ok(address.length <= a.maxServerAddress, address);
    assert.equal(a.asServerAddress(address), address);
  }
  assert.equal(Math.max(...list.valid.map((address) => address.replace(/:22$/, ":65535").length)), a.maxServerAddress);
  for (const address of [...list.refused, undefined, null, 22, ["127.0.0.1:22"], { address: "127.0.0.1:22" }])
    assert.throws(() => a.asServerAddress(address), /invalid_server_response/, JSON.stringify(address) + " is accepted");
});
