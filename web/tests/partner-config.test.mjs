import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { asConfigPlan, asConfigApplied } = await load("src/partner-config-types.ts");
const d = (c) => c.repeat(64);
// A template ID assembled at run time, so the fixture is never a literal
// that resembles a key.
const templateID = ["3f2c8a10", "5d4e", "4b7a", "9c1d", "2e6f7a8b9c0d"].join("-");

test("a configuration plan is decoded exactly and its pending count must match its changes", () => {
  const plan = {
    schema: "freightctl-partner-config/v1", config_sha256: d("a"), plan_sha256: d("b"), pending: 2,
    changes: [
      { resource: "folder", key: "/partners", action: "create", expected_revision: 0, to: { mode: "0750" } },
      { resource: "branding", key: "partner", action: "update", expected_revision: 3, from: { display_name: "Old" }, to: { display_name: "New" } },
      { resource: "account_template", key: templateID, action: "unchanged", expected_revision: 1 },
    ],
  };
  const p = asConfigPlan(plan);
  assert.equal(p.changes[0].to, '{"mode":"0750"}');
  assert.equal(p.changes[2].from, undefined);
  for (const bad of [{ ...plan, pending: 3 }, { ...plan, schema: "other" }, { ...plan, extra: 1 }, { ...plan, changes: [{ ...plan.changes[0], action: "delete" }] }, { ...plan, plan_sha256: "short" }])
    assert.throws(() => asConfigPlan(bad), /invalid_server_response/);
});

test("an apply result must answer the reviewed plan", () => {
  const ok = { report: { plan_sha256: d("b"), outcomes: [{ index: 0, resource: "folder", key: "/partners", action: "create", result: "applied", revision: 1 }] }, pending_after: 0, plan_sha256_after: d("c") };
  assert.equal(asConfigApplied(ok, d("b")).outcomes[0].revision, 1);
  assert.throws(() => asConfigApplied(ok, d("e")), /invalid_server_response/);
  assert.throws(() => asConfigApplied({ ...ok, report: { ...ok.report, outcomes: [{ ...ok.report.outcomes[0], result: "skipped" }] } }, d("b")), /invalid_server_response/);
});

test("a plan may name the unused-accounts rule (internal/partnerconfig TestUnusedAccountRuleIsPlannedAndAppliedLikeAnyOtherSetting)", () => {
  const plan = {
    schema: "freightctl-partner-config/v1", config_sha256: d("a"), plan_sha256: d("b"), pending: 1,
    changes: [{ resource: "account_inactivity", key: "partner", action: "update", expected_revision: 2, from: { inactive_days: null }, to: { inactive_days: 90 } }],
  };
  const p = asConfigPlan(plan);
  assert.equal(p.changes[0].resource, "account_inactivity");
  assert.equal(p.changes[0].from, '{"inactive_days":null}');
  assert.equal(p.changes[0].to, '{"inactive_days":90}');
  const applied = { report: { plan_sha256: d("b"), outcomes: [{ index: 0, resource: "account_inactivity", key: "partner", action: "update", result: "applied", revision: 3 }] }, pending_after: 0, plan_sha256_after: d("c") };
  assert.equal(asConfigApplied(applied, d("b")).outcomes[0].resource, "account_inactivity");
  assert.throws(() => asConfigPlan({ ...plan, changes: [{ ...plan.changes[0], resource: "inactivity" }] }), /invalid_server_response/);
});

test("a plan may name a group's own unused-accounts rule, and hold the largest plan the server makes (internal/partnerconfig TestGroupUnusedAccountRuleIsPlannedAfterItsGroup)", () => {
  const group = "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b";
  const change = { resource: "account_group_inactivity", key: group, action: "create", expected_revision: 0, to: { inactive_days: 30 } };
  const plan = { schema: "freightctl-partner-config/v1", config_sha256: d("a"), plan_sha256: d("b"), pending: 1, changes: [change] };
  assert.equal(asConfigPlan(plan).changes[0].resource, "account_group_inactivity");
  // 200 folders, 100 templates, 100 groups, their 100 rules, three
  // partner settings, 50 workflows and 50 schedules: 603 changes, all
  // pending.
  const largest = { ...plan, pending: 603, changes: Array.from({ length: 603 }, () => change) };
  assert.equal(asConfigPlan(largest).changes.length, 603);
  assert.throws(() => asConfigPlan({ ...largest, pending: 604, changes: [...largest.changes, change] }), /invalid_server_response/);
});

test("a plan may draft a new workflow version, which is applied as a draft (internal/partnerconfig TestWorkflowDefinitionsArePlannedAsDraftsOfNewVersions)", () => {
  const workflow = ["6f1c2b3a", "4d5e", "4f60", "8a7b", "9c0d1e2f3a4b"].join("-");
  const change = { resource: "workflow", key: workflow, action: "draft", expected_revision: 1, from: { version: 1, definition_hash: d("c"), state: "approved" }, to: { definition_hash: d("e") } };
  const plan = { schema: "freightctl-partner-config/v1", config_sha256: d("a"), plan_sha256: d("b"), pending: 1, changes: [change] };
  const p = asConfigPlan(plan);
  assert.equal(p.changes[0].resource, "workflow");
  assert.equal(p.changes[0].action, "draft");
  assert.equal(p.changes[0].from, JSON.stringify(change.from));
  const applied = { report: { plan_sha256: d("b"), outcomes: [{ index: 0, resource: "workflow", key: workflow, action: "draft", result: "applied", revision: 2 }] }, pending_after: 0, plan_sha256_after: d("f") };
  assert.equal(asConfigApplied(applied, d("b")).outcomes[0].revision, 2);
  assert.throws(() => asConfigPlan({ ...plan, changes: [{ ...change, action: "approve" }] }), /invalid_server_response/);
  // A schedule's selection is drafted the same way.
  const schedule = { ...change, resource: "schedule", key: ["1b2c3d4e", "5f60", "4a7b", "8c9d", "0e1f2a3b4c5d"].join("-") };
  assert.equal(asConfigPlan({ ...plan, changes: [schedule] }).changes[0].resource, "schedule");
});
