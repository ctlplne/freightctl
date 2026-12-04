import { bad, count, exact, id, oneOf, text, when } from "./package-types";
import { validFolder } from "./guest-types";

// Remote agents (docs/agents.md). A manager watches each agent's health and
// check-ins, queues collect, deliver and update jobs, cancels jobs, rotates
// an agent to the next credential it proposed, and revokes it. Enrollment
// codes are issued with the CLI. Decoders accept only the exact server
// shapes.
export const agentPermissions = [
  "list",
  "manage_paths",
  "read",
  "write",
] as const;
export const agentStates = ["active", "revoked", "expired"] as const;
export const agentHealths = [
  "online",
  "late",
  "never_seen",
  "revoked",
  "expired",
] as const;
export const jobKinds = ["collect", "deliver", "update"] as const;
export const jobStates = [
  "queued",
  "leased",
  "succeeded",
  "failed",
  "cancelled",
] as const;
export const jobOperations = [
  "create",
  "lease",
  "complete",
  "cancel",
  "exhaust",
] as const;
export const jobOutcomes: Record<(typeof jobKinds)[number], readonly string[]> =
  {
    collect: ["stored", "replayed", "conflict", "changed", "refused"],
    deliver: ["written", "identical", "conflict"],
    update: ["installed", "current"],
  };

export interface AgentPresence {
  sequence: number;
  version: string;
  platform: string;
  interval_seconds: number;
  running_jobs: number;
  next_credential_sha256?: string;
  last_error: string;
  started_at: string;
  reported_at: string;
}
export interface Agent {
  id: string;
  enrollment_id: string;
  label: string;
  namespace_root: string;
  permissions: (typeof agentPermissions)[number][];
  max_jobs: number;
  account_revision: number;
  state: (typeof agentStates)[number];
  health: (typeof agentHealths)[number];
  presence: AgentPresence | null;
  observed_at: string;
}
export interface AgentJobFile {
  name: string;
  size: number;
  sha256: string;
  file_id?: string;
  outcome: string;
}
export interface AgentJob {
  id: string;
  agent_id: string;
  kind: (typeof jobKinds)[number];
  folder: string;
  remote_path: string;
  max_files: number;
  lease_seconds: number;
  max_attempts: number;
  created_by: string;
  created_at: string;
  state: (typeof jobStates)[number];
  operation: (typeof jobOperations)[number];
  fence: number;
  attempt: number;
  lease_expires_at: string | null;
  result: { files: AgentJobFile[]; error: string } | null;
  error: string;
  revision: number;
  changed_event_id: string;
  schedule_id: string | null;
}
export interface AgentJobInput {
  agent_id: string;
  kind: (typeof jobKinds)[number];
  folder?: string;
  remote_path: string;
  lease_seconds: number;
  max_attempts: number;
}

const folderName = /^[a-z0-9][a-z0-9-]{0,31}$/;
const version = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
const platform = /^[a-z0-9]{1,16}\/[a-z0-9]{1,16}$/;
const digest = /^[0-9a-f]{64}$/;

// Free text the agent or the database wrote (errors): bounded, no control
// characters, may be empty.
function note(value: unknown, maximum: number): string {
  if (
    typeof value !== "string" ||
    new TextEncoder().encode(value).length > maximum ||
    /[\u0000-\u001f\u007f]/.test(value)
  )
    bad();
  return value;
}
function pattern(value: unknown, re: RegExp): string {
  if (typeof value !== "string" || !re.test(value)) bad();
  return value;
}
function folder(value: unknown): string {
  if (typeof value !== "string" || !validFolder(value)) bad();
  return value;
}

export function validJobInput(j: AgentJobInput): boolean {
  if (
    !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(j.agent_id) ||
    !validFolder(j.remote_path)
  )
    return false;
  if (
    j.kind !== "update" &&
    (j.folder === undefined || !folderName.test(j.folder))
  )
    return false;
  if (j.kind === "update" && j.folder !== undefined) return false;
  if (j.kind !== "collect" && j.remote_path === "/") return false;
  return (
    Number.isSafeInteger(j.lease_seconds) &&
    j.lease_seconds >= 30 &&
    j.lease_seconds <= 900 &&
    Number.isSafeInteger(j.max_attempts) &&
    j.max_attempts >= 1 &&
    j.max_attempts <= 10
  );
}

function asPresence(value: unknown): AgentPresence {
  const o = exact(
    value,
    [
      "sequence",
      "version",
      "platform",
      "interval_seconds",
      "running_jobs",
      "last_error",
      "started_at",
      "reported_at",
    ],
    ["next_credential_sha256"],
  );
  const p: AgentPresence = {
    sequence: count(o.sequence, 1, Number.MAX_SAFE_INTEGER),
    version: pattern(o.version, version),
    platform: pattern(o.platform, platform),
    interval_seconds: count(o.interval_seconds, 5, 300),
    running_jobs: count(o.running_jobs, 0, 16),
    last_error: note(o.last_error, 256),
    started_at: when(o.started_at),
    reported_at: when(o.reported_at),
  };
  if (o.next_credential_sha256 !== undefined)
    p.next_credential_sha256 = pattern(o.next_credential_sha256, digest);
  return p;
}

export function asAgent(value: unknown, expected?: string): Agent {
  const o = exact(value, [
    "id",
    "enrollment_id",
    "label",
    "namespace_root",
    "permissions",
    "max_jobs",
    "account_revision",
    "state",
    "health",
    "presence",
    "observed_at",
  ]);
  if (
    !Array.isArray(o.permissions) ||
    o.permissions.length < 1 ||
    o.permissions.length > 4
  )
    bad();
  const a: Agent = {
    id: id(o.id),
    enrollment_id: id(o.enrollment_id),
    label: text(o.label, 128),
    namespace_root: folder(o.namespace_root),
    permissions: o.permissions.map((p, i) => {
      const v = oneOf(p, agentPermissions);
      if (i > 0 && (o.permissions as string[])[i - 1]! >= v) bad();
      return v;
    }),
    max_jobs: count(o.max_jobs, 1, 16),
    account_revision: count(o.account_revision, 1, Number.MAX_SAFE_INTEGER),
    state: oneOf(o.state, agentStates),
    health: oneOf(o.health, agentHealths),
    presence: o.presence === null ? null : asPresence(o.presence),
    observed_at: when(o.observed_at),
  };
  if (expected !== undefined && a.id !== expected) bad();
  // Health follows state: an inactive agent's health is its state; an
  // active one without a check-in was never seen.
  if (
    a.state !== "active"
      ? a.health !== a.state
      : a.health === "revoked" ||
        a.health === "expired" ||
        (a.presence === null) !== (a.health === "never_seen")
  )
    bad();
  return a;
}

export function asAgentPage(value: unknown): {
  agents: Agent[];
  next?: string;
} {
  const o = exact(value, ["agents"], ["next"]);
  if (!Array.isArray(o.agents) || o.agents.length > 100) bad();
  const page: { agents: Agent[]; next?: string } = {
    agents: o.agents.map((a) => asAgent(a)),
  };
  if (o.next !== undefined) page.next = id(o.next);
  return page;
}

function asResult(value: unknown, kind: AgentJob["kind"]): AgentJob["result"] {
  if (value === null) return null;
  const o = exact(value, ["files", "error"]);
  if (!Array.isArray(o.files) || o.files.length > 100) bad();
  const files = o.files.map((f) => {
    const r = exact(f, ["name", "size", "sha256", "outcome"], ["file_id"]);
    const file: AgentJobFile = {
      name: text(r.name, 255),
      size: count(r.size, 0, Number.MAX_SAFE_INTEGER),
      sha256: pattern(r.sha256, digest),
      outcome: oneOf(r.outcome, jobOutcomes[kind]),
    };
    if (r.file_id !== undefined) file.file_id = id(r.file_id);
    return file;
  });
  return { files, error: note(o.error, 256) };
}

export function asAgentJob(value: unknown, expected?: string): AgentJob {
  const o = exact(value, [
    "id",
    "agent_id",
    "kind",
    "folder",
    "remote_path",
    "max_files",
    "lease_seconds",
    "max_attempts",
    "created_by",
    "created_at",
    "state",
    "operation",
    "fence",
    "attempt",
    "lease_expires_at",
    "result",
    "error",
    "revision",
    "changed_event_id",
    "schedule_id",
  ]);
  const kind = oneOf(o.kind, jobKinds);
  const j: AgentJob = {
    id: id(o.id),
    agent_id: id(o.agent_id),
    kind,
    folder: pattern(o.folder, folderName),
    remote_path: folder(o.remote_path),
    max_files: count(o.max_files, 1, 100),
    lease_seconds: count(o.lease_seconds, 30, 900),
    max_attempts: count(o.max_attempts, 1, 10),
    created_by: id(o.created_by),
    created_at: when(o.created_at),
    state: oneOf(o.state, jobStates),
    operation: oneOf(o.operation, jobOperations),
    fence: count(o.fence, 0, Number.MAX_SAFE_INTEGER),
    attempt: count(o.attempt, 0, 10),
    lease_expires_at:
      o.lease_expires_at === null ? null : when(o.lease_expires_at),
    result: asResult(o.result, kind),
    error: note(o.error, 256),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    changed_event_id: id(o.changed_event_id),
    schedule_id: o.schedule_id === null ? null : id(o.schedule_id),
  };
  if (
    (expected !== undefined && j.id !== expected) ||
    j.attempt > j.max_attempts ||
    (j.state === "leased") !== (j.lease_expires_at !== null)
  )
    bad();
  if (j.kind === "update" && (j.folder !== "self" || j.max_files !== 1)) bad();
  if (j.kind === "update" && j.schedule_id !== null) bad();
  return j;
}

// Recurring jobs: a job template with an interval. The agent turns a due
// schedule into an ordinary job when it asks for work; a drain schedule
// (collect only) runs again at once after a run that took max_files files.
export const scheduleStates = ["active", "paused", "cancelled"] as const;
export const scheduleOperations = ["create", "pause", "resume", "cancel", "fire"] as const;
export interface AgentJobSchedule {
  id: string;
  agent_id: string;
  kind: "collect" | "deliver";
  folder: string;
  remote_path: string;
  max_files: number;
  lease_seconds: number;
  max_attempts: number;
  interval_seconds: number;
  drain: boolean;
  created_by: string;
  created_at: string;
  state: (typeof scheduleStates)[number];
  operation: (typeof scheduleOperations)[number];
  next_due_at: string;
  fired_job_id: string | null;
  fires: number;
  reason: "" | "cancelled" | "agent_revoked";
  revision: number;
  changed_event_id: string;
}
export interface AgentJobScheduleInput {
  agent_id: string;
  kind: "collect" | "deliver";
  folder: string;
  remote_path: string;
  lease_seconds: number;
  max_attempts: number;
  interval_seconds: number;
  drain: boolean;
}

export function validScheduleInput(s: AgentJobScheduleInput): boolean {
  const { interval_seconds, drain, ...job } = s;
  return (
    (s.kind === "collect" || s.kind === "deliver") &&
    validJobInput(job) &&
    Number.isSafeInteger(interval_seconds) &&
    interval_seconds >= 60 &&
    interval_seconds <= 86400 &&
    (!drain || s.kind === "collect")
  );
}

export function asAgentJobSchedule(value: unknown, expected?: string): AgentJobSchedule {
  const o = exact(value, [
    "id",
    "agent_id",
    "kind",
    "folder",
    "remote_path",
    "max_files",
    "lease_seconds",
    "max_attempts",
    "interval_seconds",
    "drain",
    "created_by",
    "created_at",
    "state",
    "operation",
    "next_due_at",
    "fired_job_id",
    "fires",
    "reason",
    "revision",
    "changed_event_id",
  ]);
  if (typeof o.drain !== "boolean") bad();
  const s: AgentJobSchedule = {
    id: id(o.id),
    agent_id: id(o.agent_id),
    kind: oneOf(o.kind, ["collect", "deliver"] as const),
    folder: pattern(o.folder, folderName),
    remote_path: folder(o.remote_path),
    max_files: count(o.max_files, 1, 100),
    lease_seconds: count(o.lease_seconds, 30, 900),
    max_attempts: count(o.max_attempts, 1, 10),
    interval_seconds: count(o.interval_seconds, 60, 86400),
    drain: o.drain,
    created_by: id(o.created_by),
    created_at: when(o.created_at),
    state: oneOf(o.state, scheduleStates),
    operation: oneOf(o.operation, scheduleOperations),
    next_due_at: when(o.next_due_at),
    fired_job_id: o.fired_job_id === null ? null : id(o.fired_job_id),
    fires: count(o.fires, 0, Number.MAX_SAFE_INTEGER),
    reason: oneOf(o.reason, ["", "cancelled", "agent_revoked"] as const),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    changed_event_id: id(o.changed_event_id),
  };
  if (
    (expected !== undefined && s.id !== expected) ||
    (s.state === "cancelled") !== (s.reason !== "") ||
    (s.fires === 0) !== (s.fired_job_id === null) ||
    (s.drain && s.kind !== "collect") ||
    (s.kind === "deliver" && s.max_files !== 1)
  )
    bad();
  return s;
}

export function asAgentJobSchedulePage(value: unknown): { schedules: AgentJobSchedule[]; next?: string } {
  const o = exact(value, ["schedules"], ["next"]);
  if (!Array.isArray(o.schedules) || o.schedules.length > 100) bad();
  const page: { schedules: AgentJobSchedule[]; next?: string } = { schedules: o.schedules.map((s) => asAgentJobSchedule(s)) };
  if (o.next !== undefined) page.next = id(o.next);
  return page;
}

export function asAgentJobScheduleResult(value: unknown, expected?: string): { schedule: AgentJobSchedule; replayed: boolean } {
  const o = exact(value, ["schedule", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { schedule: asAgentJobSchedule(o.schedule, expected), replayed: o.replayed };
}

export function scheduleSummary(s: AgentJobSchedule): string {
  const every = s.interval_seconds % 3600 === 0 ? `${s.interval_seconds / 3600} h` : s.interval_seconds % 60 === 0 ? `${s.interval_seconds / 60} min` : `${s.interval_seconds} s`;
  const runs = `${s.fires} run${s.fires === 1 ? "" : "s"} so far`;
  if (s.state === "cancelled") return `Cancelled${s.reason === "agent_revoked" ? " when the agent was revoked" : ""}; ${runs}`;
  if (s.state === "paused") return `Paused; every ${every}; ${runs}`;
  return `Every ${every}${s.drain ? ", draining full runs at once" : ""}; next due ${s.next_due_at}; ${runs}`;
}

export function asAgentJobPage(value: unknown): {
  jobs: AgentJob[];
  next?: string;
} {
  const o = exact(value, ["jobs"], ["next"]);
  if (!Array.isArray(o.jobs) || o.jobs.length > 100) bad();
  const page: { jobs: AgentJob[]; next?: string } = {
    jobs: o.jobs.map((j) => asAgentJob(j)),
  };
  if (o.next !== undefined) page.next = id(o.next);
  return page;
}

export function asAgentJobResult(
  value: unknown,
  expected?: string,
): { job: AgentJob; replayed: boolean } {
  const o = exact(value, ["job", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { job: asAgentJob(o.job, expected), replayed: o.replayed };
}

// What a job did, in a few words, for the list.
export function jobSummary(j: AgentJob): string {
  if (j.state === "queued") return "Waiting for the agent";
  if (j.state === "leased")
    return `Running (pickup ${j.fence}, attempt ${j.attempt} of ${j.max_attempts})`;
  if (j.state === "cancelled")
    return j.error === "agent_revoked"
      ? "Cancelled when the agent was revoked"
      : "Cancelled";
  if (j.state === "failed")
    return j.error === "attempts_exhausted"
      ? `Failed: no report after ${j.max_attempts} attempts`
      : `Failed: ${j.error}`;
  const counts = new Map<string, number>();
  for (const f of j.result?.files ?? [])
    counts.set(f.outcome, (counts.get(f.outcome) ?? 0) + 1);
  if (counts.size === 0) return "Done: nothing to do";
  return "Done: " + [...counts].map(([k, n]) => `${n} ${k}`).join(", ");
}

export const healthText: Record<Agent["health"], string> = {
  online: "Online",
  late: "Late: missed three check-ins",
  never_seen: "Never checked in",
  revoked: "Revoked",
  expired: "Expired",
};
