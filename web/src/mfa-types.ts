import { ApiError, object, uuid } from "./types";
import { instant } from "./audit-history-types";

// Two-step sign-in (TOTP). Decoders refuse anything but the exact server
// shapes, so an inconsistent reply is an error, not something to show.
export const mfaStates = ["none", "pending", "active", "disabled"] as const;
export type MFAState = (typeof mfaStates)[number];
export const mfaOperations = ["enroll", "confirm", "verify", "recover", "fail", "disable", "reset", "rekey"] as const;
export interface MFAStatus {
  account_id: string;
  state: MFAState;
  revision: number;
  enrollment_id?: string;
  recovery_codes_remaining: number;
  failures: number;
  locked_until?: string;
  last_operation?: (typeof mfaOperations)[number];
  changed_by?: string;
  // The deployment key the seed is sealed with, named by a keyed hash.
  key_id?: string;
}
export interface MFAEnrollment {
  status: MFAStatus;
  secret: string;
  otpauth_uri: string;
  recovery_codes: string[];
  replayed: boolean;
}
export interface MFAResult {
  status: MFAStatus;
  revoked_sessions: number;
  replayed: boolean;
}
// A six-digit code, or a recovery code typed with or without dashes.
export const totpPattern = /^\d{6}$/;
export const recoveryPattern = /^[A-Za-z2-7]{4}[- ]?[A-Za-z2-7]{4}[- ]?[A-Za-z2-7]{4}[- ]?[A-Za-z2-7]{4}$/;
export function validMFACode(code: string, recovery: boolean): boolean {
  return totpPattern.test(code) || (recovery && recoveryPattern.test(code));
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
function id(value: unknown): string {
  if (typeof value !== "string" || !uuid(value)) bad();
  return value;
}
function count(value: unknown, minimum: number, maximum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum || value > maximum) bad();
  return value;
}

export function asMFAStatus(value: unknown, account?: string): MFAStatus {
  const o = exact(value, ["account_id", "state", "revision", "recovery_codes_remaining", "failures"], ["enrollment_id", "locked_until", "last_operation", "changed_by", "key_id"]);
  if (typeof o.state !== "string" || !(mfaStates as readonly string[]).includes(o.state)) bad();
  const state = o.state as MFAState;
  const s: MFAStatus = {
    account_id: id(o.account_id),
    state,
    revision: count(o.revision, state === "none" ? 0 : 1, Number.MAX_SAFE_INTEGER),
    recovery_codes_remaining: count(o.recovery_codes_remaining, 0, 10),
    failures: count(o.failures, 0, 5),
  };
  if (account !== undefined && s.account_id !== account) bad();
  if ((state === "none") !== (s.revision === 0) || (state === "none" || state === "disabled") !== (o.enrollment_id === undefined)) bad();
  if (o.enrollment_id !== undefined) s.enrollment_id = id(o.enrollment_id);
  if (o.locked_until !== undefined) {
    if (s.failures !== 5) bad();
    try {
      s.locked_until = instant(o.locked_until);
    } catch {
      bad();
    }
  }
  if ((state === "none") !== (o.last_operation === undefined) || (state === "none") !== (o.changed_by === undefined)) bad();
  if (o.last_operation !== undefined) {
    if (!(mfaOperations as readonly string[]).includes(o.last_operation as string)) bad();
    s.last_operation = o.last_operation as (typeof mfaOperations)[number];
    s.changed_by = id(o.changed_by);
  }
  if ((state === "disabled" || state === "none") && (s.recovery_codes_remaining !== 0 || s.failures !== 0)) bad();
  // Only an enrollment's seed is sealed, so only an enrollment names a key.
  if ((state === "pending" || state === "active") !== (o.key_id !== undefined)) bad();
  if (o.key_id !== undefined) {
    if (typeof o.key_id !== "string" || !/^[0-9a-f]{64}$/.test(o.key_id)) bad();
    s.key_id = o.key_id;
  }
  return s;
}
export function asMFAEnrollment(value: unknown, account: string): MFAEnrollment {
  const o = exact(value, ["status", "secret", "otpauth_uri", "recovery_codes", "replayed"]);
  const status = asMFAStatus(o.status, account);
  if (status.state !== "pending" || status.recovery_codes_remaining !== 10 || typeof o.replayed !== "boolean") bad();
  if (typeof o.secret !== "string" || !/^[A-Z2-7]{32}$/.test(o.secret)) bad();
  if (!Array.isArray(o.recovery_codes) || o.recovery_codes.length !== 10 || new Set(o.recovery_codes).size !== 10 ||
    !o.recovery_codes.every((c) => typeof c === "string" && /^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/.test(c))) bad();
  let uri: URL;
  try {
    uri = new URL(o.otpauth_uri as string);
  } catch {
    bad();
  }
  // The link must carry exactly this secret and the RFC 6238 defaults that
  // every authenticator app supports.
  const q = uri.searchParams;
  if (uri.protocol !== "otpauth:" || q.get("secret") !== o.secret || q.get("algorithm") !== "SHA1" || q.get("digits") !== "6" || q.get("period") !== "30" || q.get("issuer") !== "freightctl") bad();
  return { status, secret: o.secret, otpauth_uri: o.otpauth_uri as string, recovery_codes: o.recovery_codes as string[], replayed: o.replayed };
}
export function asMFAResult(value: unknown, account: string, want: MFAState): MFAResult {
  const o = exact(value, ["status", "revoked_sessions", "replayed"]);
  const status = asMFAStatus(o.status, account);
  if (status.state !== want || typeof o.replayed !== "boolean") bad();
  return { status, revoked_sessions: count(o.revoked_sessions, 0, 8), replayed: o.replayed };
}
