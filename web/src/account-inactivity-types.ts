import { ApiError, asAccount, object, type Account } from "./types";

// A partner's inactivity rule (docs/account-inactivity.md): an account
// unused for inactive_days stops working until a manager reactivates it.
// inactive_days is null while the rule is off; enabled_at is when it was
// last turned on. stopped_accounts counts the accounts it stops right now.
export interface InactivityRule {
  inactive_days: number | null;
  enabled_at: string | null;
  revision: number;
  changed_by: string | null;
  changed_event_id: string | null;
  stopped_accounts: number;
  observed_at: string;
}
export interface InactivityPreview {
  inactive_days: number;
  would_stop: number;
}

export const minInactiveDays = 7;
export const maxInactiveDays = 3650;

export function validInactiveDays(n: number): boolean {
  return Number.isSafeInteger(n) && n >= minInactiveDays && n <= maxInactiveDays;
}

const uuid = (v: unknown) => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const time = (v: unknown) => typeof v === "string" && v.length <= 64 && Number.isFinite(Date.parse(v));
const count = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
function exact(o: Record<string, unknown>, keys: string[]) {
  if (Object.keys(o).sort().join() !== [...keys].sort().join()) throw new ApiError("invalid_server_response", 502);
}

export function asInactivityRule(value: unknown): InactivityRule {
  const o = object(value);
  exact(o, ["inactive_days", "enabled_at", "revision", "changed_by", "changed_event_id", "stopped_accounts", "observed_at"]);
  const days = o.inactive_days;
  const on = days !== null;
  if (
    (on && (typeof days !== "number" || !validInactiveDays(days))) ||
    (on ? !time(o.enabled_at) : o.enabled_at !== null) ||
    !count(o.revision) ||
    (o.revision === 0) !== (o.changed_by === null) ||
    (o.changed_by !== null && !uuid(o.changed_by)) ||
    (o.changed_event_id !== null && !uuid(o.changed_event_id)) ||
    (o.changed_by === null) !== (o.changed_event_id === null) ||
    !count(o.stopped_accounts) ||
    (!on && o.stopped_accounts !== 0) ||
    !time(o.observed_at)
  )
    throw new ApiError("invalid_server_response", 502);
  return o as unknown as InactivityRule;
}

export function asInactivityView(value: unknown): { rule: InactivityRule; preview?: InactivityPreview } {
  const o = object(value);
  if (!("rule" in o) || Object.keys(o).some((k) => k !== "rule" && k !== "preview")) throw new ApiError("invalid_server_response", 502);
  const rule = asInactivityRule(o.rule);
  if (o.preview === undefined) return { rule };
  const p = object(o.preview);
  exact(p, ["inactive_days", "would_stop"]);
  if (typeof p.inactive_days !== "number" || !validInactiveDays(p.inactive_days) || !count(p.would_stop)) throw new ApiError("invalid_server_response", 502);
  return { rule, preview: { inactive_days: p.inactive_days, would_stop: p.would_stop as number } };
}

export function asInactivityResult(value: unknown): { rule: InactivityRule; replayed: boolean } {
  const o = object(value);
  exact(o, ["rule", "replayed"]);
  if (typeof o.replayed !== "boolean") throw new ApiError("invalid_server_response", 502);
  return { rule: asInactivityRule(o.rule), replayed: o.replayed };
}

export function asReactivation(value: unknown): { account: Account; reactivated: boolean } {
  const o = object(value);
  exact(o, ["account", "reactivated"]);
  if (typeof o.reactivated !== "boolean") throw new ApiError("invalid_server_response", 502);
  return { account: asAccount(o.account), reactivated: o.reactivated };
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

// The rule in words, as the Accounts tab shows it.
export function ruleWords(rule: InactivityRule): string {
  if (rule.inactive_days === null) return "Off: accounts are never stopped for being unused.";
  return `On since ${rule.enabled_at!.slice(0, 10)}: an account unused for ${plural(rule.inactive_days, "day", "days")} stops working until a manager reactivates it. Account managers are never stopped. ${rule.stopped_accounts === 0 ? "No account is" : plural(rule.stopped_accounts, "account is", "accounts are")} stopped now.`;
}

// What saving a rule of `days` would do, given the current rule and its
// preview. Turning the rule on stops no account at once: everyone gets the
// full window from that moment.
export function previewWords(rule: InactivityRule, preview: InactivityPreview): string {
  if (rule.inactive_days === null) return `Turning the rule on stops no account at once: each gets ${plural(preview.inactive_days, "day", "days")} from now.`;
  return preview.would_stop === 0
    ? `Saving ${plural(preview.inactive_days, "day", "days")} stops no account at once.`
    : `Saving ${plural(preview.inactive_days, "day", "days")} stops ${plural(preview.would_stop, "account", "accounts")} at once.`;
}

// When an account was last used, in whole days before `now`.
export function lastUsedWords(a: Account, now: number): string {
  if (a.last_used_at === undefined) return "Not used since use was first recorded";
  const days = Math.floor((now - Date.parse(a.last_used_at)) / 86_400_000);
  return days <= 0 ? "Last used today" : days === 1 ? "Last used yesterday" : `Last used ${days} days ago`;
}
