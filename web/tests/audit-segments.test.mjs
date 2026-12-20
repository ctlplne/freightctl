import assert from "node:assert/strict";
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "esbuild";
const result = await build({
  entryPoints: ["src/audit-segments.ts"],
  absWorkingDir: new URL("..", import.meta.url).pathname,
  bundle: true,
  write: false,
  format: "esm",
  target: "es2022",
});
const { asAuditSegmentAnswer, auditSegmentsIndex, nextAuditSegment, segmentFileName, ustar } = await import(
  "data:text/javascript;base64," + Buffer.from(result.outputFiles[0].contents).toString("base64")
);

const tenant = "11111111-1111-4111-8111-111111111111",
  partner = "22222222-2222-4222-8222-222222222222",
  exportID = "33333333-3333-4333-8333-333333333333",
  cursor = (n) => ({ recorded_at: `2026-12-20T03:13:1${n}.413738Z`, event_id: `4444444${n}-4444-4444-8444-444444444444` }),
  first = { export_id: exportID, sequence: 1, after: null, prior_event_count: 0, previous_segment_sha256: "" };

function answer(request, changes = {}, payloadChanges = {}) {
  const signed = {
    format: "freightctl-audit-segment-v1", id: "55555555-5555-4555-8555-555555555555", export_id: request.export_id, sequence: request.sequence,
    tenant_id: tenant, partner_id: partner, snapshot_at: "2026-12-20T03:14:00Z", after: request.after, prior_event_count: request.prior_event_count,
    previous_segment_sha256: request.previous_segment_sha256, event_count: 2, events: [], last: cursor(2), complete: false, protection_boundary: "…",
    ...payloadChanges,
  };
  const payload = Buffer.from(JSON.stringify(signed) + "\n");
  return {
    segment: { format: "freightctl-audit-segment-v1", payload_base64: payload.toString("base64"), signature_base64: Buffer.alloc(64, 7).toString("base64"),
      public_key_pem: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n", key_sha256_der: "a".repeat(64) },
    payload_sha256: createHash("sha256").update(payload).digest("hex"),
    event_count: signed.event_count, last: signed.last, complete: signed.complete,
    ...changes,
  };
}

test("a segment answer is accepted only as the continuation it was asked for", () => {
  const a = asAuditSegmentAnswer(answer(first), first, tenant, partner);
  assert.equal(a.event_count, 2);
  assert.deepEqual(a.last, cursor(2));
  const second = nextAuditSegment(first, a);
  assert.deepEqual(second, { export_id: exportID, sequence: 2, after: cursor(2), prior_event_count: 2, previous_segment_sha256: a.payload_sha256 });
  assert.equal(asAuditSegmentAnswer(answer(second, {}, { complete: true, last: cursor(3) }), second, tenant, partner).complete, true);
  for (const [name, v, request] of [
    ["a changed payload digest", answer(first, { payload_sha256: "b".repeat(64) }), first],
    ["another export", answer({ ...first, export_id: "66666666-6666-4666-8666-666666666666" }), first],
    ["another place", answer({ ...first, sequence: 2 }), first],
    ["another tenant", answer(first, {}, { tenant_id: partner }), first],
    ["a different starting event", answer({ ...second, after: cursor(1) }), second],
    ["a different running count", answer({ ...second, prior_event_count: 1 }), second],
    ["a different previous digest", answer({ ...second, previous_segment_sha256: "c".repeat(64) }), second],
    ["a last event that differs from the signed one", answer(first, { last: cursor(3) }), first],
    ["a completeness that differs from the signed one", answer(first, { complete: true }), first],
    ["an event count that differs from the signed one", answer(first, { event_count: 3 }), first],
    ["a short signature", answer(first, { segment: { ...answer(first).segment, signature_base64: Buffer.alloc(32).toString("base64") } }), first],
    ["another format", answer(first, { segment: { ...answer(first).segment, format: "freightctl-audit-snapshot-v1" } }), first],
    ["an extra field", answer(first, { extra: true }), first],
  ]) assert.throws(() => asAuditSegmentAnswer(v, request, tenant, partner), undefined, name);
});

test("the tar the browser saves is read by stock tar, with the index the verifier expects", () => {
  const a = asAuditSegmentAnswer(answer(first, {}, { complete: true }), first, tenant, partner);
  const segment = new TextEncoder().encode(JSON.stringify(a.segment) + "\n"),
    index = auditSegmentsIndex(exportID, tenant, partner, [a]);
  assert.deepEqual(JSON.parse(index), { profile: "freightctl-audit-segments-index-v1", export_id: exportID, tenant_id: tenant, partner_id: partner, event_count: 2,
    segments: [{ file: "audit-segment-000001.json", sequence: 1, event_count: 2, payload_sha256: a.payload_sha256, complete: true }] });
  const archive = ustar([{ name: segmentFileName(1), bytes: segment }, { name: "audit-segments.json", bytes: new TextEncoder().encode(index) }]);
  assert.equal(archive.length % 512, 0);
  const dir = mkdtempSync(join(tmpdir(), "freightctl-ustar-")), path = join(dir, "export.tar");
  try {
    writeFileSync(path, archive);
    assert.deepEqual(execFileSync("tar", ["-tf", path]).toString().trim().split("\n"), ["audit-segment-000001.json", "audit-segments.json"]);
    assert.deepEqual(Buffer.compare(execFileSync("tar", ["-xOf", path, "audit-segment-000001.json"]), Buffer.from(segment)), 0);
    assert.equal(execFileSync("tar", ["-xOf", path, "audit-segments.json"]).toString(), index);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.throws(() => ustar([{ name: "a/b.json", bytes: new Uint8Array(1) }]));
  assert.throws(() => ustar([{ name: "x".repeat(101), bytes: new Uint8Array(1) }]));
});
