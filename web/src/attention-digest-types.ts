import { ApiError, object } from "./types";
import { attentionKinds, type AttentionKind } from "./attention-types";

// An attention digest (docs/attention-digests.md): the account's own
// Attention list mailed on a cadence, as counts only. Listed and revoked
// here; making one names the operator's relay, a CLI action.
export interface DigestRun {
  run_id: string;
  window_at: string;
  state: "queued" | "sent" | "nothing_to_report" | "failed" | "superseded";
  attempts: number;
  last_status: number | null;
  last_error: string | null;
  items: number | null;
}
export interface AttentionDigest {
  digest_id: string;
  to: string;
  mail_sha256: string;
  horizon_seconds: number;
  every_seconds: number;
  // The only sections it mails, in the list's order; absent means all.
  sections?: AttentionKind[];
  next_due_at: string;
  state: "active" | "revoked";
  recent_runs: DigestRun[];
}

const bad = (): never => {
  throw new ApiError("invalid_server_response", 502);
};
const uuid = (v: unknown) => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const time = (v: unknown) => typeof v === "string" && v.length <= 64 && Number.isFinite(Date.parse(v));
const int = (v: unknown, lo: number, hi: number) => typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
function exact(v: unknown, keys: string[], optional: string[] = []): Record<string, unknown> {
  const o = object(v);
  const present = Object.keys(o).filter((k) => !optional.includes(k));
  if (present.sort().join() !== [...keys].sort().join() || Object.keys(o).some((k) => !keys.includes(k) && !optional.includes(k))) bad();
  return o;
}

// A digest's chosen sections: known kinds, each once, at most all of them.
function sections(v: unknown): AttentionKind[] {
  if (!Array.isArray(v) || v.length < 1 || v.length > attentionKinds.length || new Set(v).size !== v.length || v.some((k) => !(attentionKinds as readonly unknown[]).includes(k)))
    bad();
  return v as AttentionKind[];
}

function asRun(v: unknown): DigestRun {
  const o = exact(v, ["run_id", "window_at", "state", "attempts", "last_status", "last_error", "items"]);
  if (
    !uuid(o.run_id) || !time(o.window_at) ||
    !["queued", "sent", "nothing_to_report", "failed", "superseded"].includes(o.state as string) ||
    !int(o.attempts, 0, 8) ||
    (o.last_status !== null && !int(o.last_status, 100, 599)) ||
    (o.last_error !== null && (typeof o.last_error !== "string" || o.last_error.length > 256)) ||
    (o.items !== null && !int(o.items, 0, 10000))
  )
    bad();
  return o as unknown as DigestRun;
}

export function asAttentionDigestList(value: unknown): AttentionDigest[] {
  const o = exact(value, ["digests"]);
  if (!Array.isArray(o.digests) || o.digests.length > 64) bad();
  return (o.digests as unknown[]).map((v) => {
    const d = exact(v, ["digest_id", "to", "mail_sha256", "horizon_seconds", "every_seconds", "next_due_at", "state", "recent_runs"], ["sections"]);
    if ("sections" in d) d.sections = sections(d.sections);
    if (
      !uuid(d.digest_id) || typeof d.to !== "string" || d.to.length > 254 || !/^[0-9a-f]{64}$/.test(String(d.mail_sha256)) ||
      !int(d.horizon_seconds, 3600, 90 * 86400) || !int(d.every_seconds, 3600, 7 * 86400) || !time(d.next_due_at) ||
      (d.state !== "active" && d.state !== "revoked") || !Array.isArray(d.recent_runs) || d.recent_runs.length > 5
    )
      bad();
    return { ...(d as unknown as AttentionDigest), recent_runs: (d.recent_runs as unknown[]).map(asRun) };
  });
}

// How often, in plain words.
export function cadenceWords(seconds: number): string {
  if (seconds % (7 * 86400) === 0) return seconds === 7 * 86400 ? "every week" : `every ${seconds / (7 * 86400)} weeks`;
  if (seconds % 86400 === 0) return seconds === 86400 ? "every day" : `every ${seconds / 86400} days`;
  if (seconds % 3600 === 0) return seconds === 3600 ? "every hour" : `every ${seconds / 3600} hours`;
  return `every ${seconds} seconds`;
}

// A length of time in plain words: "1 hour", "4 hours", "1 day", "1 week".
export function durationWords(seconds: number): string {
  const unit = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;
  if (seconds % (7 * 86400) === 0) return unit(seconds / (7 * 86400), "week");
  if (seconds % 86400 === 0) return unit(seconds / 86400, "day");
  if (seconds % 3600 === 0) return unit(seconds / 3600, "hour");
  return unit(seconds, "second");
}

// What one run came to, in plain words.
export function runWords(r: DigestRun): string {
  switch (r.state) {
    case "sent":
      return `mailed ${r.items} ${r.items === 1 ? "thing" : "things"} on ${r.window_at.slice(0, 16).replace("T", " ")} UTC`;
    case "nothing_to_report":
      return `nothing to report on ${r.window_at.slice(0, 16).replace("T", " ")} UTC`;
    case "queued":
      return r.attempts === 0 ? "waiting to be sent" : `retrying after ${r.attempts} ${r.attempts === 1 ? "attempt" : "attempts"}${r.last_error ? ` (${r.last_error})` : ""}`;
    case "failed":
      return `not delivered${r.last_status ? `: the relay answered ${r.last_status}` : r.last_error ? ` (${r.last_error})` : ""}`;
    default:
      return "skipped: a newer window or a revocation overtook it";
  }
}
