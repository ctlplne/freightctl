import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { crc32 as nodeCRC } from "node:zlib";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const plan = await load("src/account-import-plan.ts");
const zip = await load("src/zip.ts");
const fixture = JSON.parse(await readFile(new URL("../../internal/store/testdata/account-import.json", import.meta.url), "utf8"));
const template = (c) => ({ id: "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b", label: "t", namespace_root: c.root, home_folders: c.home_folders, permissions: ["list"], lifetime_days: null, state: "active", revision: 1, changed_by: "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6c", changed_at: "2026-12-18T00:00:00Z" });

test("the browser reads every shared list case exactly like the CLI (internal/store TestPlanAccountImportMatchesTheSharedFixture)", () => {
  assert.ok(fixture.cases.length >= 10);
  for (const c of fixture.cases) {
    const got = plan.planImport(c.text, template(c), 1000);
    assert.deepEqual(got, { rows: c.rows, problems: c.problems }, c.name);
  }
  const limited = plan.planImport("a\nb\nc\n", template({ root: "/", home_folders: false }), 2);
  assert.equal(limited.problems.length, 1);
  assert.match(limited.problems[0], /has 3 names; the browser imports at most 2/);
  assert.match(plan.planImport("a\n".repeat(plan.maxImportBytes), template({ root: "/", home_folders: false })).problems[0], /64 KiB/);
});

test("account IDs and request keys derive exactly as the CLI derives them", async () => {
  for (const d of fixture.derivations) {
    assert.equal(await plan.importAccountID(d.tenant, d.partner, d.template, d.label), d.account_id, d.label);
    assert.equal(await plan.importRequestKey(d.template, d.label), d.key, d.label);
    assert.match(d.key, /^[A-Za-z0-9._:-]{1,128}$/);
  }
});

test("the credential download is a valid stored ZIP with private file modes", () => {
  const files = [
    { name: "freightctl-a.token", bytes: new TextEncoder().encode("ab".repeat(32)) },
    { name: "accounts.csv", bytes: new TextEncoder().encode("row,label\r\n1,\"Dana, EU\"\r\n") },
  ];
  const out = zip.storedZip(files, new Date(2026, 11, 18, 12, 30, 10));
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const end = out.length - 22;
  assert.equal(view.getUint32(end, true), 0x06054b50);
  assert.equal(view.getUint16(end + 10, true), 2);
  let at = view.getUint32(end + 16, true);
  for (const f of files) {
    assert.equal(view.getUint32(at, true), 0x02014b50);
    assert.equal(view.getUint16(at + 4, true) >> 8, 3, "made by Unix");
    assert.equal(view.getUint16(at + 10, true), 0, "stored");
    const crc = view.getUint32(at + 16, true), size = view.getUint32(at + 24, true), nameLength = view.getUint16(at + 28, true);
    assert.equal(view.getUint32(at + 38, true) >>> 16, 0o100600, "regular file, owner read and write");
    const local = view.getUint32(at + 42, true);
    assert.equal(new TextDecoder().decode(out.subarray(at + 46, at + 46 + nameLength)), f.name);
    assert.equal(view.getUint32(local, true), 0x04034b50);
    const data = out.subarray(local + 30 + nameLength, local + 30 + nameLength + size);
    assert.deepEqual(Buffer.from(data), Buffer.from(f.bytes));
    assert.equal(crc, nodeCRC(Buffer.from(f.bytes)));
    assert.equal(zip.crc32(f.bytes), crc);
    at += 46 + nameLength;
  }
  for (const bad of [[], [files[0], files[0]], [{ name: "../escape", bytes: new Uint8Array(1) }], [{ name: "dir/file", bytes: new Uint8Array(1) }]])
    assert.throws(() => zip.storedZip(bad, new Date()), /invalid_zip_entries/);
});
