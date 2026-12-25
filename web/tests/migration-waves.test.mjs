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
  // The old server may have a name, and that may be long.
  const named = "a".repeat(63) + "." + "b".repeat(63) + "." + "c".repeat(63) + "." + "d".repeat(57) + ".io:65535";
  assert.equal(m.asMigrationWavePage({ waves: [{ ...copied, source_address: named }] }).waves[0].source_address, named);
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

const check = {
  comparison_id: id(11), wave_id: id(1), purpose: "check", report_sha256: "a".repeat(64), identical: 3, source_changed: 1, target_changed: 0,
  new_at_source: 2, gone_from_source: 0, not_copied: 0, checked_at: "2026-12-19T21:02:00.5Z", recorded_at: "2026-12-19T21:02:01Z",
};
const clean = { ...check, comparison_id: id(12), purpose: "cut_over", identical: 6, source_changed: 0, new_at_source: 0, checked_at: "2026-12-19T21:04:00Z" };
const changed = { ordinal: 1, path: "reports/a.csv", status: "source_changed", source_sha256: "b".repeat(64), copied_sha256: "c".repeat(64) };
const fresh = { ordinal: 2, path: "new\nline.csv", status: "new_at_source" };

test("comparisons and their differences are decoded exactly (internal/api TestMigrationComparisonsOverHTTPS)", () => {
  const page = m.asMigrationComparisonPage({ comparisons: [clean, check], next: id(11) });
  assert.equal(page.comparisons.length, 2);
  assert.equal(page.next, id(11));
  const detail = m.asMigrationComparisonDetail({ comparison: check, differences: [changed, fresh], next: 2 });
  assert.equal(detail.differences.length, 2);
  assert.equal(detail.next, 2);
  assert.equal(m.asMigrationComparisonDetail({ comparison: clean, differences: [] }).next, undefined);
  for (const bad of [
    { comparisons: [{ ...check, extra: 1 }] },
    { comparisons: [{ ...check, purpose: "guess" }] },
    { comparisons: [{ ...check, identical: -1 }] },
    { comparisons: [{ ...check, not_copied: undefined }] },
    { comparisons: [check], next: "x" },
  ])
    assert.throws(() => m.asMigrationComparisonPage(JSON.parse(JSON.stringify(bad))), /invalid_server_response/, JSON.stringify(bad).slice(0, 80));
  for (const bad of [
    { comparison: check, differences: [{ ...changed, source_sha256: undefined }] },
    { comparison: check, differences: [{ ...fresh, copied_sha256: "c".repeat(64) }] },
    { comparison: check, differences: [{ ...changed, status: "moved" }] },
    { comparison: check, differences: [{ ...changed, path: "" }] },
    { comparison: check, differences: [fresh, changed] },
    { comparison: check, differences: [changed], next: 0 },
    { comparison: { ...check, wave_id: "w" }, differences: [] },
  ])
    assert.throws(() => m.asMigrationComparisonDetail(JSON.parse(JSON.stringify(bad))), /invalid_server_response/, JSON.stringify(bad).slice(0, 80));
});

test("a comparison and each difference are put in plain words, and odd names stay visible", () => {
  assert.equal(m.comparisonWords(check), "Checked on 2026-12-19 21:02 UTC: 3 identical, 3 different (1 changed at the old server, 2 new at the old server)");
  assert.equal(m.comparisonWords(clean), "Compared to cut over on 2026-12-19 21:04 UTC: all 6 files identical");
  assert.equal(m.comparisonWords({ ...clean, identical: 1 }), "Compared to cut over on 2026-12-19 21:04 UTC: all 1 file identical");
  assert.equal(m.comparisonTitle(check), "Checked on 2026-12-19 21:02 UTC");
  assert.deepEqual(m.differenceWords("new_at_source"), { meaning: "new at the old server", next: "copy it in a new wave" });
  assert.deepEqual(m.differenceWords("source_changed"), { meaning: "changed at the old server", next: "decide which copy is right before cutting over" });
  assert.equal(m.visiblePath("new\nline\u007f.csv"), "new\\u000aline\\u007f.csv");
  assert.equal(m.visiblePath("café/ok.csv"), "café/ok.csv");
});

test("times labelled UTC are converted from whatever offset the server answered with", () => {
  assert.equal(m.utcMinute("2026-12-20T02:34:00.123456+05:30"), "2026-12-19 21:04 UTC");
  assert.equal(m.utcMinute("2026-12-19T21:04:59Z"), "2026-12-19 21:04 UTC");
  assert.equal(m.waveStateWords({ ...copied, recorded_at: "2026-12-20T02:30:00+05:30" }), "copied on 2026-12-19 21:00 UTC; not in effect until it is cut over");
  assert.equal(m.comparisonTitle({ ...check, checked_at: "2026-12-19T16:02:00-05:00" }), "Checked on 2026-12-19 21:02 UTC");
});

const inForce = {
  window_id: id(21), starts_at: "2026-12-19T20:00:00Z", ends_at: "2026-12-19T22:00:00Z", reason: "month-end close", state: "in_force",
  declared_by: id(31), declared_at: "2026-12-19T19:59:00.5Z",
};
const cancelledWindow = { ...inForce, window_id: id(22), state: "cancelled", cancelled_by: id(31), cancelled_at: "2026-12-19T21:00:00Z" };

test("freeze windows are decoded exactly: only a cancelled one names who ended it (internal/api TestMigrationFreezeWindowsOverHTTPS)", () => {
  const page = m.asMigrationFreezePage({ windows: [inForce, cancelledWindow], next: id(22) });
  assert.equal(page.windows.length, 2);
  assert.equal(m.asMigrationFreezeWindow({ ...inForce, replayed: true }).replayed, true);
  for (const bad of [
    { ...inForce, extra: 1 },
    { ...inForce, state: "paused" },
    { ...inForce, ends_at: "2026-12-19T19:00:00Z" },
    { ...inForce, cancelled_at: "2026-12-19T21:00:00Z", cancelled_by: id(31) },
    { ...cancelledWindow, cancelled_at: undefined },
    { ...inForce, reason: "a\nb" },
    { ...inForce, replayed: false },
  ])
    assert.throws(() => m.asMigrationFreezeWindow(JSON.parse(JSON.stringify(bad))), /invalid_server_response/, JSON.stringify(bad).slice(0, 80));
});

test("a freeze window is put in plain words, and form times are read as UTC", () => {
  assert.equal(m.freezeWords(inForce), "In force until 2026-12-19 22:00 UTC: no wave is cut over until then");
  assert.equal(m.freezeWords({ ...inForce, state: "upcoming" }), "Starts 2026-12-19 20:00 UTC, ends 2026-12-19 22:00 UTC");
  assert.equal(m.freezeWords({ ...inForce, state: "ended" }), "Ended 2026-12-19 22:00 UTC");
  assert.equal(m.freezeWords(cancelledWindow), "Cancelled 2026-12-19 21:00 UTC; it would have run until 2026-12-19 22:00 UTC");
  assert.equal(m.utcFromLocalInput("2026-12-28T00:00"), "2026-12-28T00:00:00Z");
  assert.equal(m.utcFromLocalInput("2026-12-28"), "");
  assert.equal(m.utcFromLocalInput("2026-13-28T00:00"), "");
});
