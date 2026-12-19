import { ApiError, object } from "./types";

// A workflow run's timeline (docs/scheduled-workflows.md, "Follow a run"):
// like a parcel's tracking page, every recorded moment in order, from when
// the file was expected to the outcome the run observed. Only fixed fields
// arrive: what happened, to which part, its state and reason.
export type TimelineEvent = "accepted" | "check" | "run" | "step_bound" | "encrypted" | "delivery" | "reconciliation";
export interface RunTimelineEntry {
  at: string;
  event: TimelineEvent;
  subject: string;
  state?: string;
  reason?: string;
  attempts?: number;
}
export interface RunTimeline {
  run_id: string;
  expected?: { schedule_id: string; occurrence_id: string; due_at: string; deadline_at: string };
  entries: RunTimelineEntry[];
  truncated?: boolean;
  outcome: { state: string; reason: string };
}

const bad = (): never => {
  throw new ApiError("invalid_server_response", 502);
};
const uuid = (v: unknown) => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const time = (v: unknown) => typeof v === "string" && v.length <= 64 && /Z$/.test(v) && Number.isFinite(Date.parse(v));
const word = (v: unknown) => typeof v === "string" && /^[A-Za-z0-9_.:-]{1,120}$/.test(v);
const events: TimelineEvent[] = ["accepted", "check", "run", "step_bound", "encrypted", "delivery", "reconciliation"];

function asEntry(v: unknown): RunTimelineEntry {
  const o = object(v);
  if (
    Object.keys(o).some((k) => !["at", "event", "subject", "state", "reason", "attempts"].includes(k)) || !time(o.at) ||
    !events.includes(o.event as TimelineEvent) || typeof o.subject !== "string" || !/^(run|source|step [1-9][0-9]{0,2})$/.test(o.subject) ||
    ("state" in o && !word(o.state)) || ("reason" in o && !word(o.reason)) ||
    ("attempts" in o && !(typeof o.attempts === "number" && Number.isSafeInteger(o.attempts) && o.attempts > 0))
  )
    bad();
  return o as unknown as RunTimelineEntry;
}

export function asRunTimeline(v: unknown, run: string): RunTimeline {
  const o = object(v);
  if (
    Object.keys(o).some((k) => !["run_id", "expected", "entries", "truncated", "outcome"].includes(k)) || o.run_id !== run ||
    !Array.isArray(o.entries) || o.entries.length > 500 || ("truncated" in o && o.truncated !== true)
  )
    bad();
  if ("expected" in o) {
    const e = object(o.expected);
    if (
      Object.keys(e).length !== 4 || !uuid(e.schedule_id) || !uuid(e.occurrence_id) || !time(e.due_at) || !time(e.deadline_at) ||
      Date.parse(e.deadline_at as string) < Date.parse(e.due_at as string)
    )
      bad();
  }
  const outcome = object(o.outcome);
  if (Object.keys(outcome).length !== 2 || !word(outcome.state) || typeof outcome.reason !== "string" || outcome.reason.length > 120) bad();
  const entries = (o.entries as unknown[]).map(asEntry);
  // In time order, as the journal recorded them.
  if (entries.some((x, i) => i > 0 && Date.parse(x.at) < Date.parse(entries[i - 1]!.at))) bad();
  return { ...(o as unknown as RunTimeline), entries };
}

const second = (t: string) => new Date(t).toISOString().slice(0, 19).replace("T", " ") + " UTC";
const words = (s: string) => s.replace(/_/g, " ");
const part = (subject: string) => (subject === "run" ? "Run" : subject === "source" ? "Source file" : subject.charAt(0).toUpperCase() + subject.slice(1));

// How long after `from` the instant `to` came, in words: minutes up to two
// hours, then hours up to two days, then days.
function howLong(from: string, to: string): string {
  const minutes = Math.round((Date.parse(to) - Date.parse(from)) / 60_000);
  if (minutes < 120) return `${minutes} ${minutes === 1 ? "minute" : "minutes"}`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} hours`;
  return `${Math.round(hours / 24)} days`;
}

// Whether the source file came in time for the occurrence that expected
// it: before it was due, late, or after its deadline.
export function arrivalWords(at: string, expected: NonNullable<RunTimeline["expected"]>): string {
  if (Date.parse(at) <= Date.parse(expected.due_at)) return "before it was due";
  if (Date.parse(at) <= Date.parse(expected.deadline_at)) return `${howLong(expected.due_at, at)} after it was due`;
  return `after its deadline, ${howLong(expected.due_at, at)} after it was due`;
}

// One moment, in plain words; a scheduled run's source file also says
// whether it came in time.
export function timelineWords(e: RunTimelineEntry, expected?: RunTimeline["expected"]): string {
  const state = e.state ? words(e.state) : "";
  const reason = e.reason ? ` (${words(e.reason)})` : "";
  switch (e.event) {
    case "accepted":
      return expected ? `Source file accepted, ${arrivalWords(e.at, expected)}` : "Source file accepted";
    case "check":
      return `Source file check: ${state}${reason}`;
    case "run":
      return `Run ${state}${reason}`;
    case "step_bound":
      return `${part(e.subject)} bound to its delivery`;
    case "encrypted":
      return `${part(e.subject)} encrypted for its recipient`;
    case "reconciliation":
      return `${part(e.subject)} reconciliation: ${state}${reason}`;
    default:
      return `${part(e.subject)} delivery ${state}${e.reason ? `: ${words(e.reason)}` : ""}${e.attempts ? ` (attempt ${e.attempts})` : ""}`;
  }
}

export function timelineAt(e: RunTimelineEntry): string {
  return second(e.at);
}

export function expectedWords(x: NonNullable<RunTimeline["expected"]>): string {
  return `Expected ${second(x.due_at)}, deadline ${second(x.deadline_at)}`;
}

export function outcomeWords(o: RunTimeline["outcome"]): string {
  return `Outcome: ${words(o.state)}${o.reason ? ` (${words(o.reason)})` : ""}`;
}
