import { ApiError, object, uuid, type Session } from "./types";
import { instant } from "./audit-history-types";

export interface ActivityReportRequest {
  actor_id?: string;
  resource_id?: string;
  kinds: string[];
  from: string;
  until: string;
}
export interface ActivityReportDefinitionInput {
  request_key: string;
  name: string;
  actor_id?: string;
  resource_id?: string;
  kinds: string[];
  window_seconds: number;
}
export interface ActivityReportDefinition extends ActivityReportDefinitionInput {
  id: string;
  creator_actor_id: string;
  definition_hash: string;
  created_at: string;
  created_event_id: string;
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
export function normalizeActivityReportDefinition(value: unknown): ActivityReportDefinitionInput {
  const o = exact(value, ["request_key", "name", "kinds", "window_seconds"], ["actor_id", "resource_id"]);
  if (typeof o.request_key !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(o.request_key) ||
    typeof o.name !== "string" || !/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$/.test(o.name) ||
    !Number.isSafeInteger(o.window_seconds) || (o.window_seconds as number) < 1 || (o.window_seconds as number) > 31 * 24 * 3600) bad();
  const report = normalizeActivityReport({
    from: "2026-01-01T00:00:00Z", until: "2026-01-02T00:00:00Z", kinds: o.kinds,
    ...(o.actor_id !== undefined ? { actor_id: o.actor_id } : {}),
    ...(o.resource_id !== undefined ? { resource_id: o.resource_id } : {}),
  });
  return { request_key: o.request_key as string, name: o.name as string,
    kinds: report.kinds, window_seconds: o.window_seconds as number,
    ...(report.actor_id ? { actor_id: report.actor_id } : {}),
    ...(report.resource_id ? { resource_id: report.resource_id } : {}),
  };
}
export function asActivityReportDefinition(value: unknown, identity: Session["identity"]): ActivityReportDefinition {
  try {
    const o = exact(value, ["id", "request_key", "name", "kinds", "window_seconds", "creator_actor_id", "definition_hash", "created_at", "created_event_id"], ["actor_id", "resource_id"]);
    const input = normalizeActivityReportDefinition({ request_key: o.request_key, name: o.name, kinds: o.kinds,
      window_seconds: o.window_seconds, ...(o.actor_id ? { actor_id: o.actor_id } : {}),
      ...(o.resource_id ? { resource_id: o.resource_id } : {}) });
    if (!id(o.id) || id(o.creator_actor_id) !== identity.actor_id || !id(o.created_event_id) ||
      typeof o.definition_hash !== "string" || !/^[0-9a-f]{64}$/.test(o.definition_hash)) bad();
    return { ...input, id: o.id as string, creator_actor_id: identity.actor_id,
      definition_hash: o.definition_hash, created_at: reportInstant(o.created_at), created_event_id: o.created_event_id as string };
  } catch {
    throw new ApiError("invalid_server_response", 502);
  }
}
export function asActivityReportDefinitionPage(value: unknown, identity: Session["identity"]): { definitions: ActivityReportDefinition[]; next?: string } {
  try {
    const o = exact(value, ["definitions"], ["next"]);
    if (!Array.isArray(o.definitions) || o.definitions.length > 20) bad();
    const definitions = o.definitions.map((d) => asActivityReportDefinition(d, identity));
    if (o.next !== undefined && (!id(o.next) || definitions.length !== 20 || definitions.at(-1)?.id !== o.next)) bad();
    for (let i = 1; i < definitions.length; i++) if (definitions[i - 1]!.id >= definitions[i]!.id) bad();
    return { definitions, ...(o.next ? { next: o.next as string } : {}) };
  } catch {
    throw new ApiError("invalid_server_response", 502);
  }
}
export function asSavedActivityReportExport(value: unknown, identity: Session["identity"], definition: ActivityReportDefinition) {
  try {
    const o = exact(value, ["selectors", "envelope"]);
    const selectors = normalizeActivityReport(o.selectors);
    if (selectors.kinds.join("\0") !== definition.kinds.join("\0") ||
      selectors.actor_id !== definition.actor_id || selectors.resource_id !== definition.resource_id ||
      micros(selectors.until) - micros(selectors.from) !== BigInt(definition.window_seconds) * 1000000n) bad();
    return { selectors, envelope: asSignedActivityReport(o.envelope, identity, selectors) };
  } catch {
    throw new ApiError("invalid_server_response", 502);
  }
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

// A schedule is an alarm clock for one saved definition: each ring is a fixed
// UTC due instant, and the signed window ends exactly at that instant.
export interface ActivityReportScheduleInput {
  request_key: string;
  definition_id: string;
  first_due: string;
  every_seconds: number;
  late_grace_seconds: number;
}
export interface ActivityReportSchedule extends ActivityReportScheduleInput {
  id: string;
  actor_id: string;
  input_hash: string;
  definition_hash: string;
  state: "active" | "paused";
  revision: number;
  authority_revision: number;
  next_due: string;
  fence: number;
  created_at: string;
  changed_event_id: string;
}
function wholeSecond(value: unknown): string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) bad();
  const at = Date.parse(value);
  if (!Number.isFinite(at) || new Date(at).toISOString().replace(".000Z", "Z") !== value) bad();
  return value;
}
function count(value: unknown, minimum: number): number {
  if (!Number.isSafeInteger(value) || (value as number) < minimum) bad();
  return value as number;
}
export function normalizeActivityReportSchedule(value: unknown): ActivityReportScheduleInput {
  try {
    return normalizeScheduleInput(value);
  } catch {
    throw new ApiError("invalid_activity_report_schedule", 400);
  }
}
function normalizeScheduleInput(value: unknown): ActivityReportScheduleInput {
  const o = exact(value, ["request_key", "definition_id", "first_due", "every_seconds", "late_grace_seconds"]);
  if (typeof o.request_key !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(o.request_key)) bad();
  const every = count(o.every_seconds, 60), grace = count(o.late_grace_seconds, 1);
  if (every > 366 * 24 * 3600 || grace >= every || grace > 24 * 3600) bad();
  return { request_key: o.request_key, definition_id: id(o.definition_id), first_due: wholeSecond(o.first_due),
    every_seconds: every, late_grace_seconds: grace };
}
export function asActivityReportSchedule(value: unknown, identity: Session["identity"]): ActivityReportSchedule {
  try {
    const o = exact(value, ["id", "request_key", "definition_id", "first_due", "every_seconds", "late_grace_seconds",
      "actor_id", "input_hash", "definition_hash", "state", "revision", "authority_revision", "next_due", "fence",
      "created_at", "changed_event_id"]);
    const input = normalizeScheduleInput({ request_key: o.request_key, definition_id: o.definition_id,
      first_due: o.first_due, every_seconds: o.every_seconds, late_grace_seconds: o.late_grace_seconds });
    for (const hash of [o.input_hash, o.definition_hash])
      if (typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash)) bad();
    if (id(o.actor_id) !== identity.actor_id || (o.state !== "active" && o.state !== "paused")) bad();
    const next = wholeSecond(o.next_due);
    if (Date.parse(next) < Date.parse(input.first_due) ||
      ((Date.parse(next) - Date.parse(input.first_due)) / 1000) % input.every_seconds !== 0) bad();
    return { ...input, id: id(o.id), actor_id: identity.actor_id, input_hash: o.input_hash as string,
      definition_hash: o.definition_hash as string, state: o.state, revision: count(o.revision, 1),
      authority_revision: count(o.authority_revision, 1), next_due: next, fence: count(o.fence, 0),
      created_at: reportInstant(o.created_at), changed_event_id: id(o.changed_event_id) };
  } catch {
    throw new ApiError("invalid_server_response", 502);
  }
}
export function asActivityReportSchedulePage(value: unknown, identity: Session["identity"]): { schedules: ActivityReportSchedule[]; next?: string } {
  try {
    const o = exact(value, ["schedules"], ["next"]);
    if (!Array.isArray(o.schedules) || o.schedules.length > 20) bad();
    const schedules = o.schedules.map((s) => asActivityReportSchedule(s, identity));
    if (o.next !== undefined && (!id(o.next) || schedules.length !== 20 || schedules.at(-1)?.id !== o.next)) bad();
    for (let i = 1; i < schedules.length; i++) if (schedules[i - 1]!.id >= schedules[i]!.id) bad();
    return { schedules, ...(o.next ? { next: o.next as string } : {}) };
  } catch {
    throw new ApiError("invalid_server_response", 502);
  }
}
// The retained result must be the window that ends exactly at the requested
// due instant, with the saved definition's kinds, filters and width.
export function asScheduledActivityReportResult(value: unknown, identity: Session["identity"],
  schedule: ActivityReportSchedule, definition: ActivityReportDefinition, due: string) {
  try {
    const o = exact(value, ["selectors", "envelope", "result_id", "schedule_id", "due"]);
    const selectors = normalizeActivityReport(o.selectors);
    if (o.schedule_id !== schedule.id || schedule.definition_id !== definition.id || wholeSecond(o.due) !== due ||
      selectors.until !== due || selectors.kinds.join("\0") !== definition.kinds.join("\0") ||
      selectors.actor_id !== definition.actor_id || selectors.resource_id !== definition.resource_id ||
      micros(selectors.until) - micros(selectors.from) !== BigInt(definition.window_seconds) * 1000000n) bad();
    return { result_id: id(o.result_id), selectors, envelope: asSignedActivityReport(o.envelope, identity, selectors) };
  } catch {
    throw new ApiError("invalid_server_response", 502);
  }
}
