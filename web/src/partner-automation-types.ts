import { ApiError, object } from "./types";
import { utcMinute } from "./migration-wave-types";

// Pause and drain (docs/partner-automation.md): an account manager pauses
// the partner's automation, like a shop closing its doors to new customers
// while those inside finish: no schedule starts anything new, and work
// already under way goes on. The drain count says how much is still inside.
export interface AutomationPause {
  pause_id: string;
  reason: string;
  paused_by: string;
  paused_at: string;
  resumed_by?: string;
  resumed_at?: string;
  replayed?: boolean;
  in_force: boolean;
}
export interface AutomationDrain {
  in_flight: { workflow_runs: number; deliveries: number; collections: number; agent_jobs: number };
  attention: { workflow_runs: number; deliveries: number; collections: number };
  drained: boolean;
}
export interface PartnerAutomation {
  paused: boolean;
  pause?: AutomationPause;
  drain?: AutomationDrain;
  observed_at: string;
  manager_view: boolean;
}

const bad = (): never => {
  throw new ApiError("invalid_server_response", 502);
};
const uuid = (v: unknown) => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const time = (v: unknown) => typeof v === "string" && v.length <= 64 && /Z$/.test(v) && Number.isFinite(Date.parse(v));
const count = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const line = (v: unknown) => typeof v === "string" && v.length > 0 && v.length <= 500 && !/[\u0000-\u001f\u007f]/.test(v);
const exactly = (o: Record<string, unknown>, keys: string[]) => Object.keys(o).length === keys.length && keys.every((k) => k in o);

export function asAutomationPause(v: unknown): AutomationPause {
  const o = object(v);
  const resumed = "resumed_at" in o;
  if (
    Object.keys(o).some((k) => !["pause_id", "reason", "paused_by", "paused_at", "resumed_by", "resumed_at", "replayed", "in_force"].includes(k)) ||
    !uuid(o.pause_id) || !line(o.reason) || !uuid(o.paused_by) || !time(o.paused_at) || typeof o.in_force !== "boolean" ||
    // A pause in force has not been resumed; a resumed one names who and when.
    o.in_force === resumed || ("resumed_by" in o) !== resumed || (resumed && (!uuid(o.resumed_by) || !time(o.resumed_at))) ||
    ("replayed" in o && o.replayed !== true)
  )
    bad();
  return o as unknown as AutomationPause;
}

function asDrain(v: unknown): AutomationDrain {
  const o = object(v);
  if (!exactly(o, ["in_flight", "attention", "drained"]) || typeof o.drained !== "boolean") bad();
  const busy = object(o.in_flight),
    waiting = object(o.attention);
  if (
    !exactly(busy, ["workflow_runs", "deliveries", "collections", "agent_jobs"]) || Object.values(busy).some((n) => !count(n)) ||
    !exactly(waiting, ["workflow_runs", "deliveries", "collections"]) || Object.values(waiting).some((n) => !count(n)) ||
    // Drained means nothing is in flight; work waiting for a person does not count.
    o.drained !== Object.values(busy).every((n) => n === 0)
  )
    bad();
  return o as unknown as AutomationDrain;
}

export function asPartnerAutomation(v: unknown): PartnerAutomation {
  const o = object(v);
  if (
    Object.keys(o).some((k) => !["paused", "pause", "drain", "observed_at", "manager_view"].includes(k)) || typeof o.paused !== "boolean" ||
    typeof o.manager_view !== "boolean" || !time(o.observed_at) || ("drain" in o) !== o.manager_view
  )
    bad();
  const pause = "pause" in o ? asAutomationPause(o.pause) : undefined;
  // Paused exactly when the pause shown is in force.
  if (o.paused !== (pause?.in_force ?? false)) bad();
  return { paused: o.paused as boolean, observed_at: o.observed_at as string, manager_view: o.manager_view as boolean, ...(pause ? { pause } : {}), ...("drain" in o ? { drain: asDrain(o.drain) } : {}) };
}

const many = (n: number, one: string, more: string) => `${n} ${n === 1 ? one : more}`;

// Where automation stands, in plain words.
export function automationWords(a: PartnerAutomation): string {
  if (a.paused && a.pause) return `Automation is paused since ${utcMinute(a.pause.paused_at)}: ${a.pause.reason}.`;
  if (a.pause?.resumed_at) return `Automation is running; it was last paused from ${utcMinute(a.pause.paused_at)} to ${utcMinute(a.pause.resumed_at)} (${a.pause.reason}).`;
  return "Automation is running.";
}

// How much is still under way, in plain words.
export function drainWords(d: AutomationDrain): string {
  const busy = [
    d.in_flight.workflow_runs && many(d.in_flight.workflow_runs, "workflow run", "workflow runs"),
    d.in_flight.deliveries && many(d.in_flight.deliveries, "delivery", "deliveries"),
    d.in_flight.collections && many(d.in_flight.collections, "collection", "collections"),
    d.in_flight.agent_jobs && many(d.in_flight.agent_jobs, "agent job", "agent jobs"),
  ].filter(Boolean);
  const waiting = [
    d.attention.workflow_runs && many(d.attention.workflow_runs, "workflow run", "workflow runs"),
    d.attention.deliveries && many(d.attention.deliveries, "delivery", "deliveries"),
    d.attention.collections && many(d.attention.collections, "collection", "collections"),
  ].filter(Boolean);
  const first = d.drained ? "Drained: nothing is under way" : `Still under way: ${busy.join(", ")}`;
  return waiting.length ? `${first}; waiting for a person: ${waiting.join(", ")}.` : `${first}.`;
}
