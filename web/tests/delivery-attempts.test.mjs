import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { build } from "esbuild";
const bundle = await build({ entryPoints: ["src/delivery-attempts.ts"], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
const a = await import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));

test("the console counts attempts as the server and its database do", () => {
  const go = readFileSync(new URL("../../internal/delivery/again.go", import.meta.url), "utf8"),
    sql = readFileSync(new URL("../../internal/store/208_patient_deliveries.sql", import.meta.url), "utf8");
  assert.equal(Number(/const MaxAttempts = (\d+)/.exec(go)[1]), a.maxDeliveryAttempts);
  assert.equal(Number(/CHECK\(attempts BETWEEN 0 AND (\d+)\)/.exec(sql)[1]), a.maxDeliveryAttempts);
  for (const n of sql.matchAll(/OLD\.attempts<(\d+)|'attempt_limit' IS DISTINCT FROM '(\d+)'|attempts BETWEEN 1 AND (\d+)/g)) assert.equal(Number(n[1] ?? n[2] ?? n[3]), a.maxDeliveryAttempts, n[0]);
});

test("a waiting delivery says why and until when, and only then can be tried again", () => {
  const waits = { state: "retry", reason: "receiver_connection_failed", next_at: "2026-12-25T13:20:41.5+05:30" };
  assert.deepEqual(a.asDeliveryProgress({ reason: waits.reason, next_at: waits.next_at }, "retry"), { reason: waits.reason, next_at: waits.next_at });
  assert.equal(a.deliveryProgressWords(waits), "waits until 2026-12-25 07:50 UTC: the partner\u2019s server could not be reached");
  assert.equal(a.deliveryReasonWords("s3_receiver_unavailable"), a.deliveryReasonWords("receiver_connection_failed"));
  assert.equal(a.deliveryReasonWords("jetstream_message_refused"), "jetstream message refused");
  // Words for a code that no worker uses any more would explain nothing.
  const workers = ["worker", "ftps", "dav", "service", "sftp", "reach"].map((f) => readFileSync(new URL(`../../internal/delivery/${f}.go`, import.meta.url), "utf8")).join("\n");
  for (const code of ["receiver_stage_open_failed", "receiver_stage_write_failed", "receiver_stage_read_failed", "receiver_stage_integrity_failed", "receiver_file_sync_failed", "dav_stage_occupied"]) {
    assert.ok(workers.includes(`"${code}"`), code);
    assert.notEqual(a.deliveryReasonWords(code), code.replaceAll("_", " "));
  }
  assert.equal(a.deliveryProgressWords({ state: "blocked", reason: "attempt_budget_exhausted" }), "every attempt was used and none got as far as publishing the file");
  assert.equal(a.deliveryProgressWords({ state: "succeeded", reason: "remote_file_integrity_observed" }), "");
  for (const [d, can] of [
    [waits, true],
    [{ state: "blocked", reason: "attempt_budget_exhausted" }, true],
    [{ state: "blocked", reason: "reserved_destination_exists_or_unreadable" }, false],
    [{ state: "ambiguous", reason: "publication_outcome_uncertain" }, false],
    [{ state: "queued", reason: "retry_requested" }, false],
  ])
    assert.equal(a.canTryAgain(d), can, JSON.stringify(d));
  for (const [o, state] of [
    [{}, "queued"],
    [{ reason: null }, "queued"],
    [{ reason: "Host said: no" }, "blocked"],
    [{ reason: "x".repeat(65) }, "blocked"],
    [{ reason: "", next_at: waits.next_at }, "queued"],
    [{ reason: waits.reason }, "retry"],
    [{ reason: waits.reason, next_at: 5 }, "retry"],
    [{ reason: waits.reason, next_at: "later" }, "retry"],
  ])
    assert.throws(() => a.asDeliveryProgress(o, state), /invalid_server_response/, JSON.stringify(o));
});
