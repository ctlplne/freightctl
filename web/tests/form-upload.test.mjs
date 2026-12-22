import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
const bundle = await build({ stdin: { contents: 'export * from "./src/form-upload"; export { ApiError } from "./src/types"; export { asFormFileProgress } from "./src/form-types";', resolveDir: new URL("..", import.meta.url).pathname, loader: "ts" }, bundle: true, write: false, format: "esm", target: "es2022" });
const { sendInPieces, sendingKey, forgetSending, patienceMilliseconds, ApiError, asFormFileProgress } = await import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
const KiB = 1024, MiB = KiB * KiB;
const content = (n) => Uint8Array.from({ length: n }, (_, i) => (i * 31 + (i >> 8)) & 255);

// A pretend server with a clock of its own. trouble(call) may throw, or
// return how many milliseconds a piece takes.
function line(file, trouble = () => 100) {
  const server = { held: new Uint8Array(0), state: "received", sizes: [], calls: 0, waited: [], clock: 0 };
  const view = () => ({ state: server.state, committed_offset: server.state === "received" ? server.held.length : file.length, min_piece_bytes: 64 * KiB, max_piece_bytes: 8 * MiB, expires_at: "2026-12-24T00:00:00Z" });
  const port = {
    progress: async () => (trouble({ kind: "progress", server, n: server.calls++ }), view()),
    piece: async (offset, data) => {
      const n = server.calls++;
      assert.ok(data.length <= 8 * MiB && (data.length >= 64 * KiB || offset + data.length === file.length), "a piece of " + data.length);
      const store = () => {
        if (offset === server.held.length) server.held = Uint8Array.from([...server.held, ...data]);
        server.sizes.push(data.length);
      };
      server.clock += trouble({ kind: "piece", server, n, offset, store }) ?? 100;
      if (offset > server.held.length) throw new ApiError("revision_conflict", 409);
      store();
      return view();
    },
    complete: async () => {
      trouble({ kind: "complete", server, n: server.calls++ });
      assert.deepEqual(server.held, file, "the server holds other bytes");
      server.state = "started";
      return { state: "started" };
    },
    now: () => server.clock,
    wait: async (ms) => {
      server.waited.push(ms);
      server.clock += ms;
    },
  };
  return { server, port };
}
const lost = () => {
  throw new TypeError("Failed to fetch");
};

test("a quick line gets larger pieces and a slow one smaller", async () => {
  const file = content(3 * MiB + 5);
  const quick = line(file, () => 50);
  assert.equal((await sendInPieces(quick.port, new Blob([file]), () => {})).state, "started");
  assert.deepEqual(quick.server.sizes, [MiB, 2 * MiB, 5]);
  assert.deepEqual(quick.server.waited, []);
  const slow = line(content(2 * MiB), () => 60000);
  await sendInPieces(slow.port, new Blob([content(2 * MiB)]), () => {});
  assert.deepEqual(slow.server.sizes.slice(0, 5), [MiB, MiB / 2, MiB / 4, MiB / 8, MiB / 16]);
  assert.ok(slow.server.sizes.slice(0, -1).every((n) => n >= 64 * KiB));
});

test("a broken line costs one piece, and the page says that it waits", async () => {
  const file = content(3 * MiB);
  const said = [];
  const { server, port } = line(file, ({ kind, n }) => (kind === "piece" && [2, 4].includes(n) ? lost() : 100));
  await sendInPieces(port, new Blob([file]), (bytes, waiting) => said.push([bytes, waiting]));
  assert.deepEqual(server.waited, [1000, 2000]);
  assert.ok(said.some(([bytes, waiting]) => waiting && bytes === MiB), "waiting is shown with what arrived");
  assert.deepEqual(said.at(-1), [file.length, false]);
  assert.ok(said.every(([bytes], i) => i === 0 || bytes >= said[i - 1][0]), "progress never goes back");
});

test("an answer that got lost is not sent twice", async () => {
  const file = content(2 * MiB);
  const { server, port } = line(file, ({ kind, n, store }) => {
    if (kind === "piece" && n === 1) {
      store();
      lost();
    }
    return 100;
  });
  await sendInPieces(port, new Blob([file]), () => {});
  assert.equal(server.sizes.reduce((a, b) => a + b, 0), file.length);
});

test("a later visit goes on from where the first one stopped", async () => {
  const file = content(3 * MiB);
  const { server, port } = line(file);
  server.held = file.slice(0, 2 * MiB + 7);
  await sendInPieces(port, new Blob([file]), () => {});
  assert.deepEqual(server.sizes, [MiB - 7]);
  // Everything had arrived; only the end was missing, or not even that.
  for (const state of ["received", "accepted"]) {
    const done = line(file);
    done.server.held = file;
    done.server.state = state;
    await sendInPieces(done.port, new Blob([file]), () => {});
    assert.deepEqual(done.server.sizes, []);
  }
});

test("a busy or restarting server is asked again, and a refusal is final", async () => {
  const file = content(2 * MiB);
  let busy = 3;
  const { port, server } = line(file, () => {
    if (busy-- > 0) throw new ApiError("capacity_busy", 503);
    return 100;
  });
  await sendInPieces(port, new Blob([file]), () => {});
  assert.deepEqual(server.waited, [1000, 2000, 4000]);
  for (const [code, status] of [["form_closed", 410], ["form_submission_state", 409], ["storage_quota_reached", 507], ["integrity_mismatch", 422], ["invalid_server_response", 502]]) {
    const refused = line(file, ({ kind }) => {
      if (kind === "piece") throw new ApiError(code, status);
      return 1;
    });
    await assert.rejects(sendInPieces(refused.port, new Blob([file]), () => {}), (e) => e.code === code);
    assert.deepEqual(refused.server.waited, [], code);
  }
});

test("a line that stays away ends the attempt after a while, not at once", async () => {
  const file = content(2 * MiB);
  const { port, server } = line(file, ({ n }) => (n > 1 ? lost() : 100));
  await assert.rejects(sendInPieces(port, new Blob([file]), () => {}), (e) => e.code === "form_line_lost");
  assert.ok(server.clock > patienceMilliseconds && server.clock < patienceMilliseconds + 60000, String(server.clock));
  assert.equal(server.held.length, MiB, "what arrived stays");
  // Nor does it go on for ever when only questions get through.
  const deaf = line(file, ({ kind }) => (kind === "piece" ? lost() : 1));
  await assert.rejects(sendInPieces(deaf.port, new Blob([file]), () => {}), (e) => e.code === "form_line_lost");
});

test("leaving the page stops at once", async () => {
  const file = content(2 * MiB);
  const { port, server } = line(file, ({ kind }) => {
    if (kind === "piece") throw new DOMException("left", "AbortError");
    return 1;
  });
  await assert.rejects(sendInPieces(port, new Blob([file]), () => {}), (e) => e.name === "AbortError");
  assert.deepEqual(server.waited, []);
});

function drawer(initial = {}) {
  const kept = new Map(Object.entries(initial));
  return { kept, getItem: (k) => kept.get(k) ?? null, setItem: (k, v) => void kept.set(k, v), removeItem: (k) => void kept.delete(k) };
}

test("the browser remembers a key for a day and nothing that says what was sent", () => {
  const storage = drawer(), meaning = JSON.stringify(["tenant", { company: "Acme Secret Ltd" }, { file_name: "salaries.csv" }]);
  const key = sendingKey(meaning, storage, 1000);
  assert.equal(sendingKey(meaning, storage, 2000), key);
  assert.notEqual(sendingKey(meaning + "x", storage, 2000), key);
  const text = [...storage.kept.values()].join();
  for (const word of ["Acme", "salaries", "tenant", "company"]) assert.ok(!text.includes(word), word);
  assert.notEqual(sendingKey(meaning, storage, 1000 + 24 * 3600 * 1000), key, "a day later it is a new submission");
  forgetSending(meaning, storage, 1000 + 24 * 3600 * 1000);
  forgetSending(meaning + "x", storage, 2000);
  assert.equal(storage.kept.size, 0);
  // Broken or missing storage never stops the page.
  for (const raw of ["nonsense", "[]", "null", '{"x":1}', JSON.stringify({ ["a".repeat(64)]: { key: "<script>", at: 5 } })])
    assert.match(sendingKey(meaning, drawer({ "freightctl-form-sends": raw }), 1000), /^[0-9a-f-]{36}$/);
  assert.match(sendingKey(meaning, null, 1000), /^[0-9a-f-]{36}$/);
  const refusing = { getItem: () => { throw new Error("off"); }, setItem: () => { throw new Error("off"); }, removeItem: () => { throw new Error("off"); } };
  assert.match(sendingKey(meaning, refusing, 1000), /^[0-9a-f-]{36}$/);
});

test("progress must be about this submission and add up", () => {
  const receipt = { id: "11111111-1111-4111-8111-111111111111", ordinal: 1, file_size: 100, file_sha256: "a".repeat(64) };
  const good = { id: receipt.id, state: "received", file_size: 100, file_sha256: receipt.file_sha256, committed_offset: 40, min_piece_bytes: 65536, max_piece_bytes: 8388608, expires_at: "2026-12-24T00:00:00Z" };
  assert.equal(asFormFileProgress(good, receipt).committed_offset, 40);
  for (const change of [{ id: "22222222-1111-4111-8111-111111111111" }, { file_size: 101 }, { file_sha256: "b".repeat(64) }, { committed_offset: 101 }, { committed_offset: -1 }, { state: "accepted" }, { state: "gone" }, { min_piece_bytes: 0 }, { max_piece_bytes: 1 }, { max_piece_bytes: 1e9 }, { extra: 1 }])
    assert.throws(() => asFormFileProgress({ ...good, ...change }, receipt), undefined, JSON.stringify(change));
});
