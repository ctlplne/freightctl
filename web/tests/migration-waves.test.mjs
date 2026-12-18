import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const m = await load("src/migration-wave-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-7777-4777-8777-777777777777";
const copied = {
  wave_id: id(1), source_address: "127.0.0.1:2022", source_user: "acme", source_host_fingerprint: "SHA256:" + "Q".repeat(43), source_root: "/",
  target: "/migrated/acme", manifest_sha256: "1".repeat(64), copied: 2, refused: 0, bytes: 100, state: "copied", recorded_at: "2026-12-19T21:00:00.123456Z",
};
const cut = { ...copied, wave_id: id(2), state: "cut_over", comparison_sha256: "c".repeat(64), cut_over_at: "2026-12-19T21:05:00Z" };
const back = { ...cut, wave_id: id(3), state: "rolled_back", returned: 1, rollback_sha256: "e".repeat(64), rolled_back_at: "2026-12-19T21:10:00Z" };

test("migration waves are decoded exactly: each state carries its own steps (internal/api TestMigrationWavesOverHTTPS)", () => {
  const page = m.asMigrationWavePage({ waves: [back, cut, copied], next: id(1) });
  assert.equal(page.waves.length, 3);
  assert.equal(page.next, id(1));
  assert.equal(m.asMigrationWavePage({ waves: [] }).next, undefined);
  for (const bad of [
    { waves: [{ ...copied, extra: 1 }] },
    { waves: [{ ...copied, state: "paused" }] },
    { waves: [{ ...copied, cut_over_at: "2026-12-19T21:05:00Z" }] },
    { waves: [{ ...cut, comparison_sha256: undefined }] },
    { waves: [{ ...back, returned: undefined }] },
    { waves: [{ ...copied, source_host_fingerprint: "MD5:aa" }] },
    { waves: [{ ...copied, target: "/a\nb" }] },
    { waves: [copied], next: "not-a-wave" },
    { waves: [copied], more: true },
  ])
    assert.throws(() => m.asMigrationWavePage(JSON.parse(JSON.stringify(bad))), /invalid_server_response/, JSON.stringify(bad).slice(0, 80));
});

test("a wave's state and size are put in plain words", () => {
  assert.equal(m.waveStateWords(copied), "copied on 2026-12-19 21:00 UTC; not in effect until it is cut over");
  assert.equal(m.waveStateWords(cut), "in effect since 2026-12-19 21:05 UTC: the old server and the copy compared identical");
  assert.equal(m.waveStateWords(back), "rolled back on 2026-12-19 21:10 UTC: 1 file carried back to the old server");
  assert.equal(m.waveCountWords(copied), "2 files, 100 bytes");
  assert.equal(m.waveCountWords({ ...copied, copied: 1, bytes: 2048, refused: 3 }), "1 file, 2.0 KiB; 3 refused");
  assert.equal(m.waveCountWords({ ...copied, bytes: 5 * 1024 * 1024 }), "2 files, 5.0 MiB");
});
