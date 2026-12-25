import { bad, count, exact, oneOf, text } from "./package-types";

// Declarative partner configuration as the server reports it. The decoders
// accept only these shapes; from/to are shown as compact JSON text.
export interface ConfigChange {
  resource: "folder" | "account_group" | "account_template" | "retention" | "account_inactivity" | "account_group_inactivity" | "link_grace" | "branding" | "workflow" | "schedule";
  key: string;
  action: "create" | "update" | "retire" | "draft" | "unchanged";
  expected_revision: number;
  from?: string;
  to?: string;
}
export interface ConfigPlan {
  config_sha256: string;
  changes: ConfigChange[];
  pending: number;
  plan_sha256: string;
}
export interface ConfigOutcome {
  index: number;
  resource: string;
  key: string;
  action: string;
  result: "applied" | "replayed";
  revision?: number;
}
export interface ConfigApplied {
  outcomes: ConfigOutcome[];
  pending_after: number;
  plan_sha256_after: string;
}

const digest = /^[0-9a-f]{64}$/;
const resources = ["folder", "account_group", "account_template", "retention", "account_inactivity", "account_group_inactivity", "link_grace", "branding", "workflow", "schedule"] as const;
// The most changes a plan can hold (internal/partnerconfig): 200 folders,
// 100 templates, 100 groups and their 100 rules, the three partner
// settings, 50 workflows and 50 schedules.
const maxChanges = 200 + 100 + 100 + 100 + 3 + 50 + 50;
// draft: a workflow or schedule that differs gets a new draft version,
// which still needs an ordinary approval or activation.
const actions = ["create", "update", "retire", "draft", "unchanged"] as const;

function shown(v: unknown): string | undefined {
  if (v === undefined) return undefined;
  const s = JSON.stringify(v);
  if (s === undefined || s.length > 4096) bad();
  return s;
}

export function asConfigPlan(value: unknown): ConfigPlan {
  const o = exact(value, ["schema", "config_sha256", "changes", "pending", "plan_sha256"]);
  if (o.schema !== "freightctl-partner-config/v1" || typeof o.config_sha256 !== "string" || !digest.test(o.config_sha256) || typeof o.plan_sha256 !== "string" || !digest.test(o.plan_sha256) ||
    !Array.isArray(o.changes) || o.changes.length > maxChanges) bad();
  const changes = o.changes.map((c): ConfigChange => {
    const x = exact(c, ["resource", "key", "action", "expected_revision"], ["from", "to"]);
    const change: ConfigChange = { resource: oneOf(x.resource, resources), key: text(x.key, 1024), action: oneOf(x.action, actions), expected_revision: count(x.expected_revision, 0, Number.MAX_SAFE_INTEGER) };
    const from = shown(x.from), to = shown(x.to);
    if (from !== undefined) change.from = from;
    if (to !== undefined) change.to = to;
    return change;
  });
  const pending = count(o.pending, 0, maxChanges);
  if (pending !== changes.filter((c) => c.action !== "unchanged").length) bad();
  return { config_sha256: o.config_sha256, changes, pending, plan_sha256: o.plan_sha256 };
}

export function asConfigApplied(value: unknown, reviewed: string): ConfigApplied {
  const o = exact(value, ["report", "pending_after", "plan_sha256_after"]);
  const r = exact(o.report, ["plan_sha256", "outcomes"], ["stopped"]);
  if (r.plan_sha256 !== reviewed || !Array.isArray(r.outcomes) || r.outcomes.length > maxChanges || typeof o.plan_sha256_after !== "string" || !digest.test(o.plan_sha256_after)) bad();
  const outcomes = r.outcomes.map((c): ConfigOutcome => {
    const x = exact(c, ["index", "resource", "key", "action", "result"], ["revision"]);
    const out: ConfigOutcome = { index: count(x.index, 0, maxChanges), resource: oneOf(x.resource, resources), key: text(x.key, 1024), action: oneOf(x.action, actions), result: oneOf(x.result, ["applied", "replayed"] as const) };
    if (x.revision !== undefined) out.revision = count(x.revision, 1, Number.MAX_SAFE_INTEGER);
    return out;
  });
  return { outcomes, pending_after: count(o.pending_after, 0, maxChanges), plan_sha256_after: o.plan_sha256_after };
}
