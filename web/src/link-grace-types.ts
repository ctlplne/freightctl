import { ApiError, object } from "./types";

// A partner's link rule (docs/link-grace.md): what somebody hands out who
// signs in through an identity provider works until grace_days after their
// latest sign-in. grace_days is null while the rule is off.
export interface LinkGraceRule {
  grace_days: number | null;
  revision: number;
  changed_by: string | null;
  changed_event_id: string | null;
  observed_at: string;
}

export const minGraceDays = 1;
export const maxGraceDays = 90;

export function validGraceDays(n: number): boolean {
  return Number.isSafeInteger(n) && n >= minGraceDays && n <= maxGraceDays;
}

const uuid = (v: unknown) => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
function exact(o: Record<string, unknown>, keys: string[]) {
  if (Object.keys(o).sort().join() !== [...keys].sort().join()) throw new ApiError("invalid_server_response", 502);
}

export function asLinkGrace(value: unknown): LinkGraceRule {
  const o = object(value);
  exact(o, ["grace_days", "revision", "changed_by", "changed_event_id", "observed_at"]);
  const never = o.revision === 0;
  if (
    typeof o.revision !== "number" ||
    !Number.isSafeInteger(o.revision) ||
    o.revision < 0 ||
    (o.grace_days !== null && (never || typeof o.grace_days !== "number" || !validGraceDays(o.grace_days))) ||
    (never ? o.changed_by !== null || o.changed_event_id !== null : !uuid(o.changed_by) || !uuid(o.changed_event_id)) ||
    typeof o.observed_at !== "string" ||
    o.observed_at.length > 64 ||
    !Number.isFinite(Date.parse(o.observed_at))
  )
    throw new ApiError("invalid_server_response", 502);
  return o as unknown as LinkGraceRule;
}

export function asLinkGraceResult(value: unknown): { rule: LinkGraceRule; replayed: boolean } {
  const o = object(value);
  exact(o, ["rule", "replayed"]);
  if (typeof o.replayed !== "boolean") throw new ApiError("invalid_server_response", 502);
  return { rule: asLinkGrace(o.rule), replayed: o.replayed };
}

// The rule in words, as the Accounts tab shows it.
export function linkGraceWords(rule: LinkGraceRule): string {
  if (rule.grace_days === null) return "Off: what somebody hands out who signs in through your identity provider stops when that sign-in runs out, often after 15 minutes. Most links also stop at their next sign-in.";
  return `On: it keeps working until ${rule.grace_days === 1 ? "1 day" : `${rule.grace_days} days`} after their latest sign-in. Somebody who left your company counts as signed in until then, unless you revoke the account.`;
}
