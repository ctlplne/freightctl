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
  // Live accounts the rule stops within the coming week unless used.
  stopping_within_7_days: number;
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
  exact(o, ["inactive_days", "enabled_at", "revision", "changed_by", "changed_event_id", "stopped_accounts", "stopping_within_7_days", "observed_at"]);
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
    !count(o.stopping_within_7_days) ||
    (!on && (o.stopped_accounts !== 0 || o.stopping_within_7_days !== 0)) ||
    !time(o.observed_at)
  )
    throw new ApiError("invalid_server_response", 502);
  return o as unknown as InactivityRule;
}

export function asInactivityView(value: unknown): { rule: InactivityRule; preview?: InactivityPreview } {
  const o = object(value);
  if (!("rule" in o) || Object.keys(o).some((k) => k !== "rule" && k !== "preview")) throw new ApiError("invalid_server_response", 502);
  const rule = asInactivityRule(o.rule);
  return o.preview === undefined ? { rule } : { rule, preview: asPreview(o.preview) };
}

function asPreview(value: unknown): InactivityPreview {
  const p = object(value);
  exact(p, ["inactive_days", "would_stop"]);
  if (typeof p.inactive_days !== "number" || !validInactiveDays(p.inactive_days) || !count(p.would_stop)) throw new ApiError("invalid_server_response", 502);
  return { inactive_days: p.inactive_days, would_stop: p.would_stop as number };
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
  const soon = rule.stopping_within_7_days === 0 ? "" : ` ${plural(rule.stopping_within_7_days, "more stops", "more stop")} within 7 days unless used.`;
  return `On since ${rule.enabled_at!.slice(0, 10)}: an account unused for ${plural(rule.inactive_days, "day", "days")} stops working until a manager reactivates it. Account managers are never stopped. ${rule.stopped_accounts === 0 ? "No account is" : plural(rule.stopped_accounts, "account is", "accounts are")} stopped now.${soon}`;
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

// When the rule stops, or stopped, an account; empty while the rule is off
// or for an account manager, whom it never stops.
export function stopWords(a: Account): string {
  if (a.stops_at === undefined || a.state === "revoked" || a.state === "expired") return "";
  return a.state === "inactive" ? `Stopped on ${a.stops_at.slice(0, 10)}` : `Stops on ${a.stops_at.slice(0, 10)} unless used`;
}

// An account group's own, stricter rule (docs/account-inactivity.md): the
// same fields for one group, whose members stop at the earliest date the
// partner's rule or any of their groups' rules gives.
export interface GroupInactivityRule extends InactivityRule {
  group_id: string;
}

function asGroupInactivityRule(value: unknown, group: string): GroupInactivityRule {
  const o = object(value);
  if (o.group_id !== group) throw new ApiError("invalid_server_response", 502);
  const { group_id: _, ...rule } = o;
  return { ...asInactivityRule(rule), group_id: group };
}

export function asGroupInactivityView(value: unknown, group: string): { rule: GroupInactivityRule; preview?: InactivityPreview } {
  const o = object(value);
  if (!("rule" in o) || Object.keys(o).some((k) => k !== "rule" && k !== "preview")) throw new ApiError("invalid_server_response", 502);
  const rule = asGroupInactivityRule(o.rule, group);
  return o.preview === undefined ? { rule } : { rule, preview: asPreview(o.preview) };
}

export function asGroupInactivityResult(value: unknown, group: string): { rule: GroupInactivityRule; replayed: boolean } {
  const o = object(value);
  exact(o, ["rule", "replayed"]);
  if (typeof o.replayed !== "boolean") throw new ApiError("invalid_server_response", 502);
  return { rule: asGroupInactivityRule(o.rule, group), replayed: o.replayed };
}

// A group's rule in words.
export function groupRuleWords(rule: GroupInactivityRule): string {
  if (rule.inactive_days === null) return "Off: this group's members follow the partner's rule only.";
  const soon = rule.stopping_within_7_days === 0 ? "" : ` ${plural(rule.stopping_within_7_days, "more member stops", "more members stop")} within 7 days unless used.`;
  return `On since ${rule.enabled_at!.slice(0, 10)}: a member unused for ${plural(rule.inactive_days, "day", "days")} stops working, even if the partner's rule allows longer. Account managers are never stopped. ${rule.stopped_accounts === 0 ? "No member is" : plural(rule.stopped_accounts, "member is", "members are")} stopped now.${soon}`;
}
