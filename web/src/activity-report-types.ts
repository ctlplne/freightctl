import { ApiError, object, uuid, type Session } from "./types";
import { instant } from "./audit-history-types";

export interface ActivityReportRequest {
  actor_id?: string;
  resource_id?: string;
  kinds: string[];
  from: string;
  until: string;
}
export interface ActivityReportResult {
  profile: "event-activity-counts-v1";
  tenant_id: string;
  partner_id: string;
  reader_actor_id: string;
  actor_id?: string;
  resource_id?: string;
  from: string;
  until: string;
  observed_at: string;
  observation: "single-statement-snapshot" | "repeatable-read-snapshot";
  source: "events";
  payloads: "omitted";
  counts: { kind: string; count: number }[];
  total: number;
}
function bad(): never {
  throw new ApiError("invalid_activity_report", 400);
}
function exact(value: unknown, required: string[], optional: string[] = []) {
  let o: Record<string, unknown>;
  try {
    o = object(value);
  } catch {
    bad();
  }
  if (
    required.some((k) => !Object.hasOwn(o, k)) ||
    Object.keys(o).some((k) => !required.includes(k) && !optional.includes(k))
  )
    bad();
  return o;
}
function id(value: unknown): string {
  if (typeof value !== "string" || !uuid(value)) bad();
  return value;
}
function reportInstant(value: unknown): string {
  try {
    return instant(value);
  } catch {
    return bad();
  }
}
function micros(value: string): bigint {
  const at = Date.parse(value);
  const fraction =
    value[19] === "." ? value.slice(20, -1).padEnd(6, "0") : "000000";
  return BigInt(at) * 1000n + BigInt(fraction.slice(3));
}
export function normalizeActivityReport(value: unknown): ActivityReportRequest {
  const o = exact(
    value,
    ["kinds", "from", "until"],
    ["actor_id", "resource_id"],
  );
  if (
    !Array.isArray(o.kinds) ||
    o.kinds.length < 1 ||
    o.kinds.length > 16 ||
    o.kinds.some(
      (kind) =>
        typeof kind !== "string" ||
        !/^[A-Za-z][A-Za-z0-9_.:-]{0,127}$/.test(kind),
    )
  )
    bad();
  const kinds = [...new Set(o.kinds as string[])].sort();
  const from = reportInstant(o.from),
    until = reportInstant(o.until);
  const width = micros(until) - micros(from);
  if (width <= 0n || width > 31n * 24n * 60n * 60n * 1000000n) bad();
  const r: ActivityReportRequest = { from, until, kinds };
  for (const key of ["actor_id", "resource_id"] as const)
    if (o[key] !== undefined && o[key] !== "") r[key] = id(o[key]);
  if (new TextEncoder().encode(JSON.stringify(r)).length > 8192) bad();
  return r;
}
export function asActivityReport(
  value: unknown,
  identity: Session["identity"],
  request: ActivityReportRequest,
  expectedObservation: ActivityReportResult["observation"] = "single-statement-snapshot",
): ActivityReportResult {
  try {
    const r = normalizeActivityReport(request);
    const o = exact(
      value,
      [
        "profile",
        "tenant_id",
        "partner_id",
        "reader_actor_id",
        "from",
        "until",
        "observed_at",
        "observation",
        "source",
        "payloads",
        "counts",
        "total",
      ],
      ["actor_id", "resource_id"],
    );
    if (
      o.profile !== "event-activity-counts-v1" ||
      o.tenant_id !== identity.tenant_id ||
      o.partner_id !== identity.partner_id ||
      o.reader_actor_id !== identity.actor_id ||
      o.observation !== expectedObservation ||
      o.source !== "events" ||
      o.payloads !== "omitted" ||
      instant(o.from) !== r.from ||
      instant(o.until) !== r.until ||
      o.actor_id !== r.actor_id ||
      o.resource_id !== r.resource_id ||
      !Array.isArray(o.counts) ||
      o.counts.length !== r.kinds.length ||
      !Number.isSafeInteger(o.total) ||
      (o.total as number) < 0
    )
      bad();
    let total = 0;
    const counts = o.counts.map((value, i) => {
      const c = exact(value, ["kind", "count"]);
      if (
        c.kind !== r.kinds[i] ||
        !Number.isSafeInteger(c.count) ||
        (c.count as number) < 0
      )
        bad();
      total += c.count as number;
      if (!Number.isSafeInteger(total)) bad();
      return { kind: c.kind as string, count: c.count as number };
    });
    if (total !== o.total) bad();
    return {
      profile: "event-activity-counts-v1",
      tenant_id: identity.tenant_id,
      partner_id: identity.partner_id,
      reader_actor_id: identity.actor_id,
      ...(r.actor_id ? { actor_id: r.actor_id } : {}),
      ...(r.resource_id ? { resource_id: r.resource_id } : {}),
      from: r.from,
      until: r.until,
      observed_at: instant(o.observed_at),
      observation: expectedObservation,
      source: "events",
      payloads: "omitted",
      counts,
      total,
    };
  } catch {
    throw new ApiError("invalid_server_response", 502);
  }
}

// This checks the export's scope and arithmetic before offering it for save.
// It cannot establish trust in the signing key; the offline verifier does that.
export function asSignedActivityReport(
  value: unknown,
  identity: Session["identity"],
  request: ActivityReportRequest,
): Record<string, string> {
  try {
    const envelope = exact(value, [
      "format", "payload_base64", "signature_base64", "public_key_pem", "key_sha256_der",
    ]);
    if (
      envelope.format !== "freightctl-activity-report-snapshot-v1" ||
      typeof envelope.payload_base64 !== "string" ||
      envelope.payload_base64.length > 23 * 1024 * 1024 ||
      !/^[A-Za-z0-9+/]*={0,2}$/.test(envelope.payload_base64) ||
      typeof envelope.signature_base64 !== "string" ||
      !/^[A-Za-z0-9+/]{86}==$/.test(envelope.signature_base64) ||
      typeof envelope.public_key_pem !== "string" ||
      envelope.public_key_pem.length > 4096 ||
      typeof envelope.key_sha256_der !== "string" ||
      !/^[0-9a-f]{64}$/.test(envelope.key_sha256_der)
    ) bad();
    const raw = atob(envelope.payload_base64);
    if (raw.length > (16 << 20) || btoa(raw) !== envelope.payload_base64) bad();
    const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } finally {
      bytes.fill(0);
    }
    const snapshot = exact(parsed, ["format", "id", "report", "events", "protection_boundary"]);
    if (snapshot.format !== envelope.format || !id(snapshot.id) || typeof snapshot.protection_boundary !== "string") bad();
    const report = asActivityReport(snapshot.report, identity, request, "repeatable-read-snapshot");
    if (!Array.isArray(snapshot.events) || snapshot.events.length > 100000 || report.total !== snapshot.events.length) bad();
    const counts = new Map(report.counts.map(({ kind }) => [kind, 0]));
    const seen = new Set<string>();
    let previousAt: bigint | null = null;
    let previousID = "";
    for (const value of snapshot.events) {
      const event = exact(value, ["event_id", "actor_id", "kind", "resource_id", "recorded_at"]);
      const eventID = id(event.event_id), actorID = id(event.actor_id), resourceID = id(event.resource_id);
      if (typeof event.kind !== "string" || !counts.has(event.kind)) bad();
      const at = reportInstant(event.recorded_at);
	  const atMicros = micros(at);
      if (
        atMicros < micros(report.from) || atMicros >= micros(report.until) ||
        (report.actor_id && actorID !== report.actor_id) ||
        (report.resource_id && resourceID !== report.resource_id) ||
        seen.has(eventID) ||
        (previousAt !== null && (atMicros < previousAt || (atMicros === previousAt && eventID <= previousID)))
      ) bad();
      previousAt = atMicros;
      previousID = eventID;
      seen.add(eventID);
      counts.set(event.kind, counts.get(event.kind)! + 1);
    }
    for (const bucket of report.counts) if (bucket.count !== counts.get(bucket.kind)) bad();
    return envelope as Record<string, string>;
  } catch {
    throw new ApiError("invalid_server_response", 502);
  }
}
