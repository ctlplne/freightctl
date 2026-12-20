import { ApiError } from "./types";

// One of the caller's own workflow runs as recorded (GET workflow-runs):
// which workflow revision ran over which file, the run's recorded state,
// reason and revision, and when that revision was made.
export interface RunListItem {
  id: string;
  workflow: { id: string; version: number; hash: string };
  file_id: string;
  state: string;
  reason: string;
  revision: number;
  changed_at: string;
}
export interface RunPage {
  runs: RunListItem[];
  next?: string;
  blocked_by_access_change: boolean;
}

const uuidShape =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  hashShape = /^[0-9a-f]{64}$/,
  reasonShape = /^[a-z_]{1,64}$/,
  runStatesList = [
    "queued",
    "running",
    "attention",
    "succeeded",
    "cancelled",
    "kept_local",
  ];

// The states a run can be in, for the Runs filter.
export const runStates: readonly string[] = runStatesList;

function bad(): never {
  throw new ApiError("invalid_server_response", 502);
}
function object(v: unknown, keys: string): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) bad();
  const o = v as Record<string, unknown>;
  // Exactly these fields, so nothing unexpected is shown or trusted.
  if (Object.keys(o).sort().join(",") !== keys) bad();
  return o;
}
function uuid(v: unknown): string {
  if (typeof v !== "string" || !uuidShape.test(v)) bad();
  return v;
}
function count(v: unknown, min: number): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min) bad();
  return v;
}

// asRunPage decodes one page of the caller's own runs strictly: at most
// the limit asked for, each ID once and in ID order after `after`, a known
// state, a reason of plain words, and a next that is exactly the last row
// of a full page (the server never leaves a run out after choosing next).
export function asRunPage(
  v: unknown,
  after: string,
  limit: number,
  state = "",
): RunPage {
  // A filter the server did not apply is refused, not shown as if it had.
  if (state !== "" && !runStatesList.includes(state)) bad();
  if (typeof v !== "object" || v === null || Array.isArray(v)) bad();
  const o = v as Record<string, unknown>,
    keys = Object.keys(o).sort().join(",");
  if (
    keys !== "blocked_by_access_change,runs" &&
    keys !== "blocked_by_access_change,next,runs"
  )
    bad();
  if (
    !Array.isArray(o.runs) ||
    o.runs.length > limit ||
    typeof o.blocked_by_access_change !== "boolean"
  )
    bad();
  const runs = (o.runs as unknown[]).map((v) => {
    const r = object(
        v,
        "changed_at,file_id,id,reason,revision,state,workflow",
      ),
      w = object(r.workflow, "hash,id,version");
    if (
      typeof r.state !== "string" ||
      !runStatesList.includes(r.state) ||
      (state !== "" && r.state !== state) ||
      typeof r.reason !== "string" ||
      !reasonShape.test(r.reason) ||
      typeof r.changed_at !== "string" ||
      r.changed_at.length > 64 ||
      !Number.isFinite(Date.parse(r.changed_at)) ||
      typeof w.hash !== "string" ||
      !hashShape.test(w.hash)
    )
      bad();
    return {
      id: uuid(r.id),
      workflow: { id: uuid(w.id), version: count(w.version, 1), hash: w.hash },
      file_id: uuid(r.file_id),
      state: r.state,
      reason: r.reason,
      revision: count(r.revision, 1),
      changed_at: r.changed_at,
    };
  });
  let previous = after;
  for (const r of runs) {
    if (previous && r.id <= previous) bad();
    previous = r.id;
  }
  if (o.next !== undefined) {
    const next = uuid(o.next);
    if (runs.length !== limit || next !== runs[runs.length - 1]?.id) bad();
    return {
      runs,
      next,
      blocked_by_access_change: o.blocked_by_access_change,
    };
  }
  return { runs, blocked_by_access_change: o.blocked_by_access_change };
}

// Plain words for a recorded state, for the list.
export function runStateWords(r: RunListItem): string {
  const reason = r.reason.replaceAll("_", " ");
  switch (r.state) {
    case "queued":
      return `waiting (${reason})`;
    case "running":
      return `running (${reason})`;
    case "attention":
      return `needs attention (${reason})`;
    case "succeeded":
      return `succeeded (${reason})`;
    case "cancelled":
      return `cancelled (${reason})`;
    default:
      return `kept local (${reason})`;
  }
}
