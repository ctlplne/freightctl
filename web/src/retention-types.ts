import { ApiError, object, uuid } from "./types";
import { instant } from "./audit-history-types";

export const MAX_RETENTION_SECONDS = 315360000;
export const caseReferencePattern = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/;

export interface RetentionPolicy {
  revision: number;
  minimum_seconds: number;
  expire_after_seconds: number | null;
  changed_at: string;
}
export interface LegalHold {
  hold_id: string;
  file_id: string;
  case_reference: string;
  placed_at: string;
  released_at?: string;
}
export interface FileDeletion {
  file_id: string;
  reason: "operator" | "retention_expired";
  state: "removing" | "deleted";
  policy_revision: number | null;
  object_count: number;
  requested_at: string;
  completed_at?: string;
}
export const retentionStates = ["retained", "held", "in_use", "deletable", "expired", "removing", "deleted"] as const;
export type RetentionState = (typeof retentionStates)[number];
export const inUseReasons = ["current_path", "delivery_active", "workflow_run_active", "exchange_open", "check_running", "recheck_pending", "projection_pending", "collection_active"] as const;
export interface FileRetention {
  observed_at: string;
  file_id: string;
  size_bytes: number;
  sha256: string;
  accepted_at: string;
  state: RetentionState;
  policy: RetentionPolicy | null;
  deletable_from: string;
  expires_at?: string;
  holds: LegalHold[];
  in_use?: (typeof inUseReasons)[number];
  deletion?: FileDeletion;
}
export interface RetentionResult {
  policy?: RetentionPolicy;
  hold?: LegalHold;
  deletion?: FileDeletion;
  replayed: boolean;
}

function bad(): never {
  throw new ApiError("invalid_server_response", 502);
}
function exact(value: unknown, required: string[], optional: string[] = []) {
  let o: Record<string, unknown>;
  try {
    o = object(value);
  } catch {
    bad();
  }
  if (required.some((k) => !Object.hasOwn(o, k)) || Object.keys(o).some((k) => !required.includes(k) && !optional.includes(k))) bad();
  return o;
}
function at(value: unknown): string {
  try {
    return instant(value);
  } catch {
    return bad();
  }
}
function id(value: unknown): string {
  if (typeof value !== "string" || !uuid(value)) bad();
  return value;
}
function count(value: unknown, minimum: number, maximum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum || value > maximum) bad();
  return value;
}
function optionalAt(o: Record<string, unknown>, key: string): { [k: string]: string } {
  return o[key] === undefined ? {} : { [key]: at(o[key]) };
}

export function asRetentionPolicy(value: unknown): RetentionPolicy {
  const o = exact(value, ["revision", "minimum_seconds", "expire_after_seconds", "changed_at"]);
  const minimum = count(o.minimum_seconds, 0, MAX_RETENTION_SECONDS);
  const expire = o.expire_after_seconds === null ? null : count(o.expire_after_seconds, Math.max(3600, minimum), MAX_RETENTION_SECONDS);
  return { revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER), minimum_seconds: minimum, expire_after_seconds: expire, changed_at: at(o.changed_at) };
}
export function asOptionalRetentionPolicy(value: unknown): RetentionPolicy | null {
  return value === null ? null : asRetentionPolicy(value);
}
function asHold(value: unknown, file?: string): LegalHold {
  const o = exact(value, ["hold_id", "file_id", "case_reference", "placed_at"], ["released_at"]);
  if (typeof o.case_reference !== "string" || !caseReferencePattern.test(o.case_reference)) bad();
  const hold = { hold_id: id(o.hold_id), file_id: id(o.file_id), case_reference: o.case_reference, placed_at: at(o.placed_at), ...optionalAt(o, "released_at") } as LegalHold;
  if (file !== undefined && hold.file_id !== file) bad();
  return hold;
}
function asDeletion(value: unknown, file?: string): FileDeletion {
  const o = exact(value, ["file_id", "reason", "state", "policy_revision", "object_count", "requested_at"], ["completed_at"]);
  if ((o.reason !== "operator" && o.reason !== "retention_expired") || (o.state !== "removing" && o.state !== "deleted")) bad();
  if ((o.state === "deleted") !== (o.completed_at !== undefined)) bad();
  const deletion = {
    file_id: id(o.file_id),
    reason: o.reason,
    state: o.state,
    policy_revision: o.policy_revision === null ? null : count(o.policy_revision, 1, Number.MAX_SAFE_INTEGER),
    object_count: count(o.object_count, 1, 4200),
    requested_at: at(o.requested_at),
    ...optionalAt(o, "completed_at"),
  } as FileDeletion;
  if (file !== undefined && deletion.file_id !== file) bad();
  return deletion;
}

// The view must be internally consistent: a deleted or removing state has its
// deletion record, an in_use state names a known reason, and a held state has
// an active hold. Anything else is a server error, not something to display.
export function asFileRetention(value: unknown, file: string): FileRetention {
  const o = exact(value, ["observed_at", "file_id", "size_bytes", "sha256", "accepted_at", "state", "policy", "deletable_from", "holds"], ["expires_at", "in_use", "deletion"]);
  if (id(o.file_id) !== file || typeof o.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(o.sha256)) bad();
  if (typeof o.state !== "string" || !(retentionStates as readonly string[]).includes(o.state) || !Array.isArray(o.holds) || o.holds.length > 101) bad();
  const holds = o.holds.map((h) => asHold(h, file));
  const deletion = o.deletion === undefined ? undefined : asDeletion(o.deletion, file);
  const state = o.state as RetentionState;
  if ((state === "removing" || state === "deleted") !== (deletion !== undefined) || (deletion && deletion.state !== state)) bad();
  if ((state === "in_use") !== (o.in_use !== undefined) || (o.in_use !== undefined && !(inUseReasons as readonly string[]).includes(o.in_use as string))) bad();
  if (state === "held" && !holds.some((h) => h.released_at === undefined)) bad();
  return {
    observed_at: at(o.observed_at),
    file_id: file,
    size_bytes: count(o.size_bytes, 0, Number.MAX_SAFE_INTEGER),
    sha256: o.sha256,
    accepted_at: at(o.accepted_at),
    state,
    policy: asOptionalRetentionPolicy(o.policy),
    deletable_from: at(o.deletable_from),
    ...optionalAt(o, "expires_at"),
    holds,
    ...(o.in_use !== undefined ? { in_use: o.in_use as (typeof inUseReasons)[number] } : {}),
    ...(deletion ? { deletion } : {}),
  };
}

export function asRetentionResult(value: unknown, expect: "policy" | "hold" | "deletion", file?: string): RetentionResult {
  const o = exact(value, ["replayed"], ["policy", "hold", "deletion"]);
  if (typeof o.replayed !== "boolean" || o[expect] === undefined || Object.keys(o).length !== 2) bad();
  if (expect === "policy") return { policy: asRetentionPolicy(o.policy), replayed: o.replayed };
  if (expect === "hold") return { hold: asHold(o.hold, file), replayed: o.replayed };
  return { deletion: asDeletion(o.deletion, file), replayed: o.replayed };
}
