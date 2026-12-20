import { digestBytes } from "./crypto";
import { ApiError } from "./types";

// A segmented signed audit export in the browser: the same segments
// audit-export-segments writes, requested one at a time over HTTPS, each
// checked against the request that asked for it, then packed with their
// index into one USTAR tar that stock tar unpacks for the stock-OpenSSL
// verifier (scripts/verify-audit-segments.py).

export interface AuditCursor {
  recorded_at: string;
  event_id: string;
}
export interface AuditSegmentRequest {
  export_id: string;
  sequence: number;
  after: AuditCursor | null;
  prior_event_count: number;
  previous_segment_sha256: string;
}
export interface AuditSegmentEnvelope {
  format: "freightctl-audit-segment-v1";
  payload_base64: string;
  signature_base64: string;
  public_key_pem: string;
  key_sha256_der: string;
}
export interface AuditSegmentAnswer {
  segment: AuditSegmentEnvelope;
  payload_sha256: string;
  event_count: number;
  last: AuditCursor | null;
  complete: boolean;
}

// The browser keeps the whole export in memory until it saves the file.
export const maxBrowserAuditExportBytes = 64 << 20;

const uuidShape =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  hexShape = /^[0-9a-f]{64}$/,
  base64Shape = /^[A-Za-z0-9+/]*={0,2}$/,
  instantShape =
    /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$/;

function bad(): never {
  throw new ApiError("invalid_server_response", 502);
}
function exact(v: unknown, keys: string): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) bad();
  const o = v as Record<string, unknown>;
  if (Object.keys(o).sort().join(",") !== keys) bad();
  return o;
}
function cursor(v: unknown): AuditCursor | null {
  if (v === null) return null;
  const o = exact(v, "event_id,recorded_at");
  if (
    typeof o.event_id !== "string" ||
    !uuidShape.test(o.event_id) ||
    typeof o.recorded_at !== "string" ||
    !instantShape.test(o.recorded_at)
  )
    bad();
  return { recorded_at: o.recorded_at, event_id: o.event_id };
}
function sameCursor(a: AuditCursor | null, b: AuditCursor | null): boolean {
  return (
    a === b ||
    (a !== null &&
      b !== null &&
      a.event_id === b.event_id &&
      a.recorded_at === b.recorded_at)
  );
}
function base64Bytes(text: string): Uint8Array {
  if (!base64Shape.test(text) || text.length % 4 !== 0) bad();
  const raw = atob(text),
    out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

// asAuditSegmentAnswer decodes one answer strictly and checks it against
// the request that asked for it: the signed payload's digest, and that the
// payload names this export, this place in it, the requested starting
// event, running count and previous digest, and the same last event and
// completeness the answer gives. The signature itself is checked by the
// stock verifier with the separately kept key.
export function asAuditSegmentAnswer(
  v: unknown,
  request: AuditSegmentRequest,
  tenant: string,
  partner: string,
): AuditSegmentAnswer {
  const o = exact(v, "complete,event_count,last,payload_sha256,segment"),
    e = exact(
      o.segment,
      "format,key_sha256_der,payload_base64,public_key_pem,signature_base64",
    );
  if (
    e.format !== "freightctl-audit-segment-v1" ||
    typeof e.payload_base64 !== "string" ||
    typeof e.signature_base64 !== "string" ||
    typeof e.public_key_pem !== "string" ||
    e.public_key_pem.length > 4096 ||
    typeof e.key_sha256_der !== "string" ||
    !hexShape.test(e.key_sha256_der) ||
    typeof o.payload_sha256 !== "string" ||
    !hexShape.test(o.payload_sha256) ||
    typeof o.event_count !== "number" ||
    !Number.isSafeInteger(o.event_count) ||
    o.event_count < 0 ||
    typeof o.complete !== "boolean"
  )
    bad();
  const payload = base64Bytes(e.payload_base64);
  if (
    base64Bytes(e.signature_base64).length !== 64 ||
    digestBytes(payload) !== o.payload_sha256
  )
    bad();
  let signed: Record<string, unknown>;
  try {
    signed = JSON.parse(new TextDecoder().decode(payload)) as Record<
      string,
      unknown
    >;
  } catch {
    bad();
  }
  const last = cursor(o.last);
  if (
    typeof signed !== "object" ||
    signed === null ||
    signed.format !== "freightctl-audit-segment-v1" ||
    signed.export_id !== request.export_id ||
    signed.sequence !== request.sequence ||
    signed.tenant_id !== tenant ||
    signed.partner_id !== partner ||
    signed.prior_event_count !== request.prior_event_count ||
    signed.previous_segment_sha256 !== request.previous_segment_sha256 ||
    !sameCursor(cursor(signed.after ?? null), request.after) ||
    !sameCursor(cursor(signed.last ?? null), last) ||
    signed.event_count !== o.event_count ||
    signed.complete !== o.complete
  )
    bad();
  return {
    segment: e as unknown as AuditSegmentEnvelope,
    payload_sha256: o.payload_sha256,
    event_count: o.event_count,
    last,
    complete: o.complete,
  };
}

// The request that continues after an answer.
export function nextAuditSegment(
  request: AuditSegmentRequest,
  answer: AuditSegmentAnswer,
): AuditSegmentRequest {
  return {
    export_id: request.export_id,
    sequence: request.sequence + 1,
    after: answer.last,
    prior_event_count: request.prior_event_count + answer.event_count,
    previous_segment_sha256: answer.payload_sha256,
  };
}

export function segmentFileName(sequence: number): string {
  return `audit-segment-${String(sequence).padStart(6, "0")}.json`;
}

// The index audit-export-segments writes last (not signed: the chain in the
// signed segments is what counts).
export function auditSegmentsIndex(
  exportID: string,
  tenant: string,
  partner: string,
  answers: AuditSegmentAnswer[],
): string {
  return (
    JSON.stringify({
      profile: "freightctl-audit-segments-index-v1",
      export_id: exportID,
      tenant_id: tenant,
      partner_id: partner,
      event_count: answers.reduce((n, a) => n + a.event_count, 0),
      segments: answers.map((a, i) => ({
        file: segmentFileName(i + 1),
        sequence: i + 1,
        event_count: a.event_count,
        payload_sha256: a.payload_sha256,
        complete: a.complete,
      })),
    }) + "\n"
  );
}

// ustar packs regular files into a USTAR archive that stock tar reads:
// one 512-byte header per file (mode 0600, no owner, time zero), its bytes
// padded to 512, and two zero blocks at the end.
export function ustar(files: { name: string; bytes: Uint8Array }[]): Uint8Array<ArrayBuffer> {
  const encoder = new TextEncoder(),
    blocks: Uint8Array[] = [];
  for (const f of files) {
    const name = encoder.encode(f.name);
    if (name.length < 1 || name.length > 100 || f.name.includes("/"))
      throw new Error("tar member name");
    const header = new Uint8Array(512),
      put = (offset: number, text: string) =>
        header.set(encoder.encode(text), offset);
    header.set(name, 0);
    put(100, "0000600\0");
    put(108, "0000000\0");
    put(116, "0000000\0");
    put(124, f.bytes.length.toString(8).padStart(11, "0") + "\0");
    put(136, "00000000000\0");
    put(148, "        ");
    put(156, "0");
    put(257, "ustar\0");
    put(263, "00");
    let sum = 0;
    for (const b of header) sum += b;
    put(148, sum.toString(8).padStart(6, "0") + "\0 ");
    blocks.push(header, f.bytes);
    const pad = (512 - (f.bytes.length % 512)) % 512;
    if (pad) blocks.push(new Uint8Array(pad));
  }
  blocks.push(new Uint8Array(1024));
  const out = new Uint8Array(blocks.reduce((n, b) => n + b.length, 0));
  let offset = 0;
  for (const b of blocks) {
    out.set(b, offset);
    offset += b.length;
  }
  return out;
}
