import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { asAgent, asAgentPage, asAgentJob, asAgentJobPage, asAgentJobResult, validJobInput, jobSummary, asAgentJobSchedule, asAgentJobSchedulePage, asAgentJobScheduleResult, validScheduleInput, scheduleSummary } =
  await load("src/agent-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const presence = (extra = {}) => ({
  sequence: 3, version: "release-2", platform: "linux/amd64", interval_seconds: 30, running_jobs: 1, next_credential_sha256: "c".repeat(64),
  last_error: "", started_at: "2026-12-04T10:00:00Z", reported_at: "2026-12-04T10:01:00.123456Z", ...extra,
});
const agent = (extra = {}) => ({
  id: id(1), enrollment_id: id(2), label: "Branch 7 server", namespace_root: "/branch7", permissions: ["list", "read", "write"], max_jobs: 2,
  account_revision: 1, state: "active", health: "online", presence: presence(), observed_at: "2026-12-04T10:01:05Z", ...extra,
});
const job = (extra = {}) => ({
  id: id(3), agent_id: id(1), kind: "collect", folder: "outbox", remote_path: "/in", max_files: 100, lease_seconds: 120, max_attempts: 3,
  created_by: id(4), created_at: "2026-12-04T10:02:00Z", state: "succeeded", operation: "complete", fence: 1, attempt: 1, lease_expires_at: null,
  result: { error: "", files: [{ name: "a.csv", size: 5, sha256: "a".repeat(64), file_id: id(5), outcome: "stored" }, { name: "b.csv", size: 0, sha256: "b".repeat(64), outcome: "conflict" }] },
  error: "", revision: 4, changed_event_id: id(6), schedule_id: null, ...extra,
});
const schedule = (extra = {}) => ({
  id: id(7), agent_id: id(1), kind: "collect", folder: "outbox", remote_path: "/in", max_files: 100, lease_seconds: 120, max_attempts: 3,
  interval_seconds: 3600, drain: true, created_by: id(4), created_at: "2026-12-04T10:00:00Z", state: "active", operation: "fire",
  next_due_at: "2026-12-04T11:00:00Z", fired_job_id: id(3), fires: 2, reason: "", revision: 3, changed_event_id: id(8), ...extra,
});

test("agent decoders accept the exact server shapes", () => {
  assert.equal(asAgent(agent()).presence.version, "release-2");
  assert.equal(asAgent(agent({ health: "never_seen", presence: null })).health, "never_seen");
  assert.equal(asAgent(agent({ state: "revoked", health: "revoked" })).state, "revoked");
  const { next_credential_sha256, ...withoutProposal } = presence();
  assert.equal(asAgent(agent({ presence: withoutProposal })).presence.next_credential_sha256, undefined);
  assert.equal(asAgentPage({ agents: [agent()], next: id(1) }).next, id(1));
  assert.equal(asAgentPage({ agents: [] }).agents.length, 0);
  assert.equal(jobSummary(asAgentJob(job())), "Done: 1 stored, 1 conflict");
  assert.equal(asAgentJobPage({ jobs: [job()] }).jobs.length, 1);
  const leased = asAgentJob(job({ state: "leased", operation: "lease", result: null, lease_expires_at: "2026-12-04T10:04:00Z", fence: 2, attempt: 2 }));
  assert.equal(jobSummary(leased), "Running (pickup 2, attempt 2 of 3)");
  const update = job({ kind: "update", folder: "self", remote_path: "/releases/2/release.json", max_files: 1, result: { error: "", files: [{ name: "freightctl", size: 9, sha256: "d".repeat(64), outcome: "installed" }] } });
  assert.equal(jobSummary(asAgentJob(update)), "Done: 1 installed");
  assert.equal(jobSummary(asAgentJob(job({ state: "failed", result: { error: "release_downgrade_refused: x", files: [] }, error: "release_downgrade_refused: x" }))), "Failed: release_downgrade_refused: x");
  assert.equal(asAgentJobResult({ job: job(), replayed: true }, id(3)).replayed, true);
});

test("agent decoders refuse inconsistent or unexpected shapes", () => {
  const refused = (f) => assert.throws(f, /invalid_server_response/);
  refused(() => asAgent({ ...agent(), extra: 1 }));
  refused(() => asAgent(agent({ health: "online", presence: null })));
  refused(() => asAgent(agent({ state: "revoked", health: "online" })));
  refused(() => asAgent(agent({ health: "revoked" })));
  refused(() => asAgent(agent({ permissions: ["admin"] })));
  refused(() => asAgent(agent({ permissions: ["read", "list"] })));
  refused(() => asAgent(agent({ presence: presence({ version: "bad version" }) })));
  refused(() => asAgent(agent({ presence: presence({ last_error: "line\nbreak" }) })));
  refused(() => asAgent(agent(), id(9)));
  refused(() => asAgentJob(job({ result: { error: "", files: [{ name: "a", size: 1, sha256: "a".repeat(64), outcome: "installed" }] } })));
  refused(() => asAgentJob(job({ state: "leased" })));
  refused(() => asAgentJob(job({ attempt: 4 })));
  refused(() => asAgentJob(job({ kind: "update", folder: "outbox", max_files: 1, result: null })));
  refused(() => asAgentJob(job({ remote_path: "/in/../x" })));
  refused(() => asAgentJobPage({ jobs: [], next: "x" }));
  refused(() => asAgentJobResult({ job: job() }));
});

test("job inputs follow the server's rules", () => {
  const base = { agent_id: id(1), kind: "collect", folder: "outbox", remote_path: "/in", lease_seconds: 120, max_attempts: 3 };
  assert.ok(validJobInput(base));
  assert.ok(validJobInput({ ...base, kind: "collect", remote_path: "/" }));
  assert.ok(validJobInput({ ...base, kind: "deliver", remote_path: "/out/a.csv" }));
  const { folder, ...update } = base;
  assert.ok(validJobInput({ ...update, kind: "update", remote_path: "/releases/2/release.json" }));
  for (const bad of [
    { ...base, folder: "Out" },
    { ...base, folder: "../etc" },
    { ...base, remote_path: "in" },
    { ...base, kind: "deliver", remote_path: "/" },
    { ...base, kind: "update", remote_path: "/r.json" },
    { ...update, kind: "update", remote_path: "/" },
    { ...base, lease_seconds: 29 },
    { ...base, max_attempts: 11 },
    { ...base, agent_id: "x" },
  ])
    assert.equal(validJobInput(bad), false, JSON.stringify(bad));
});

test("schedule decoders accept the exact server shapes and refuse the rest", () => {
  assert.equal(asAgentJob(job({ schedule_id: id(7) })).schedule_id, id(7));
  assert.equal(scheduleSummary(asAgentJobSchedule(schedule())), "Every 1 h, draining full runs at once; next due 2026-12-04T11:00:00Z; 2 runs so far");
  const fresh = schedule({ operation: "create", fired_job_id: null, fires: 0, drain: false, interval_seconds: 300, revision: 1 });
  assert.equal(scheduleSummary(asAgentJobSchedule(fresh)), "Every 5 min; next due 2026-12-04T11:00:00Z; 0 runs so far");
  assert.equal(scheduleSummary(asAgentJobSchedule(schedule({ state: "paused", operation: "pause", fires: 1 }))), "Paused; every 1 h; 1 run so far");
  assert.equal(scheduleSummary(asAgentJobSchedule(schedule({ state: "cancelled", operation: "cancel", reason: "agent_revoked" }))), "Cancelled when the agent was revoked; 2 runs so far");
  assert.equal(asAgentJobSchedulePage({ schedules: [schedule()], next: id(7) }).schedules.length, 1);
  assert.equal(asAgentJobScheduleResult({ schedule: schedule(), replayed: false }, id(7)).replayed, false);
  const refused = (f) => assert.throws(f, /invalid_server_response/);
  refused(() => asAgentJob(job({ kind: "update", folder: "self", max_files: 1, result: null, state: "queued", operation: "create", fence: 0, attempt: 0, schedule_id: id(7) })));
  refused(() => asAgentJob(job({ schedule_id: "x" })));
  refused(() => asAgentJob({ ...job(), schedule_id: undefined }));
  refused(() => asAgentJobSchedule({ ...schedule(), extra: 1 }));
  refused(() => asAgentJobSchedule(schedule({ kind: "update" })));
  refused(() => asAgentJobSchedule(schedule({ kind: "deliver", max_files: 1 })));
  refused(() => asAgentJobSchedule(schedule({ interval_seconds: 59 })));
  refused(() => asAgentJobSchedule(schedule({ state: "cancelled", reason: "" })));
  refused(() => asAgentJobSchedule(schedule({ reason: "cancelled" })));
  refused(() => asAgentJobSchedule(schedule({ fires: 0 })));
  refused(() => asAgentJobSchedule(schedule({ next_due_at: "2026-12-04T11:00:00+01:00" })));
  refused(() => asAgentJobSchedule(schedule(), id(9)));
  refused(() => asAgentJobScheduleResult({ schedule: schedule() }));
});

test("schedule inputs follow the server's rules", () => {
  const base = { agent_id: id(1), kind: "collect", folder: "outbox", remote_path: "/in", lease_seconds: 120, max_attempts: 3, interval_seconds: 60, drain: true };
  assert.ok(validScheduleInput(base));
  assert.ok(validScheduleInput({ ...base, kind: "deliver", remote_path: "/out/a.csv", drain: false, interval_seconds: 86400 }));
  for (const bad of [
    { ...base, interval_seconds: 59 },
    { ...base, interval_seconds: 86401 },
    { ...base, interval_seconds: 90.5 },
    { ...base, kind: "deliver", remote_path: "/out/a.csv" },
    { ...base, kind: "update", folder: undefined, remote_path: "/releases/2/release.json", drain: false },
    { ...base, folder: "Out" },
  ])
    assert.equal(validScheduleInput(bad), false, JSON.stringify(bad));
});
