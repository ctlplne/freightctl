import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const types = await load("src/types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-5555-4555-8555-555555555555";

test("an account the inactivity rule stops reads as inactive with its last use (internal/store TestAccountInactivityStopsUnusedAccountsUntilReactivated)", () => {
  const shape = { id: id(1), label: "Worker", permissions: ["list", "read"], namespace_root: "/", expires_at: null, revision: 2, authority_revision: 1, state: "inactive", changed_event_id: id(2), observed_at: "2026-12-18T12:00:00Z", last_used_at: "2026-11-08T09:30:00Z" };
  const a = types.asAccount(shape);
  assert.equal(a.state, "inactive");
  assert.equal(a.last_used_at, "2026-11-08T09:30:00Z");
  // Command results and accounts never stamped carry no last use.
  const { last_used_at, ...result } = { ...shape, state: "active" };
  assert.equal("last_used_at" in types.asAccount(result), false);
  for (const bad of [{ ...shape, last_used_at: null }, { ...shape, last_used_at: "yesterday" }, { ...shape, last_used_at: 5 }, { ...shape, state: "dormant" }])
    assert.throws(() => types.asAccount(bad), /invalid_server_response/, JSON.stringify(bad).slice(-60));
});

const r = await load("src/account-inactivity-types.ts");

test("the inactivity rule is decoded exactly and put in words (internal/api TestAccountInactivityOverHTTPS)", () => {
  const off = { inactive_days: null, enabled_at: null, revision: 0, changed_by: null, changed_event_id: null, stopped_accounts: 0, stopping_within_7_days: 0, observed_at: "2026-12-18T12:00:00Z" };
  const on = { ...off, inactive_days: 30, enabled_at: "2026-11-01T08:00:00Z", revision: 1, changed_by: id(7), changed_event_id: id(8), stopped_accounts: 2 };
  assert.equal(r.asInactivityRule(off).inactive_days, null);
  assert.equal(r.asInactivityRule(on).stopped_accounts, 2);
  for (const bad of [
    { ...on, inactive_days: 6 },
    { ...on, inactive_days: 3651 },
    { ...on, enabled_at: null },
    { ...off, enabled_at: "2026-11-01T08:00:00Z" },
    { ...off, stopped_accounts: 1 },
    { ...off, stopping_within_7_days: 1 },
    { ...on, stopping_within_7_days: -1 },
    { ...on, changed_event_id: null },
    { ...on, revision: 0 },
    { ...on, extra: true },
  ])
    assert.throws(() => r.asInactivityRule(bad), /invalid_server_response/, JSON.stringify(bad).slice(0, 90));
  assert.deepEqual(r.asInactivityView({ rule: on, preview: { inactive_days: 7, would_stop: 3 } }).preview, { inactive_days: 7, would_stop: 3 });
  assert.equal(r.asInactivityView({ rule: off }).preview, undefined);
  assert.throws(() => r.asInactivityView({ rule: on, preview: { inactive_days: 5, would_stop: 0 } }), /invalid_server_response/);
  assert.equal(r.asInactivityResult({ rule: on, replayed: true }).replayed, true);
  assert.equal(r.validInactiveDays(7) && r.validInactiveDays(3650) && !r.validInactiveDays(6) && !r.validInactiveDays(30.5), true);

  assert.equal(r.ruleWords(off), "Off: accounts are never stopped for being unused.");
  assert.match(r.ruleWords(on), /^On since 2026-11-01: an account unused for 30 days stops working until a manager reactivates it\. Account managers are never stopped\. 2 accounts are stopped now\.$/);
  assert.match(r.ruleWords({ ...on, stopped_accounts: 0 }), /No account is stopped now\.$/);
  assert.match(r.ruleWords({ ...on, stopping_within_7_days: 3 }), /2 accounts are stopped now\. 3 more stop within 7 days unless used\.$/);
  assert.match(r.ruleWords({ ...on, stopping_within_7_days: 1 }), /1 more stops within 7 days unless used\.$/);
  assert.equal(r.previewWords(off, { inactive_days: 30, would_stop: 0 }), "Turning the rule on stops no account at once: each gets 30 days from now.");
  assert.equal(r.previewWords(on, { inactive_days: 7, would_stop: 1 }), "Saving 7 days stops 1 account at once.");
  assert.equal(r.previewWords(on, { inactive_days: 60, would_stop: 0 }), "Saving 60 days stops no account at once.");
});

test("an account's last use is told in whole days", () => {
  const now = Date.parse("2026-12-18T12:00:00Z");
  const a = { id: id(1), label: "Worker", permissions: [], namespace_root: "/", expires_at: null, revision: 1, authority_revision: 1, state: "active", changed_event_id: null, observed_at: "2026-12-18T12:00:00Z" };
  assert.equal(r.lastUsedWords(a, now), "Not used since use was first recorded");
  assert.equal(r.lastUsedWords({ ...a, last_used_at: "2026-12-18T09:00:00Z" }, now), "Last used today");
  assert.equal(r.lastUsedWords({ ...a, last_used_at: "2026-12-17T09:00:00Z" }, now), "Last used yesterday");
  assert.equal(r.lastUsedWords({ ...a, last_used_at: "2026-11-08T12:00:00Z" }, now), "Last used 40 days ago");
});

test("an account shows when the rule stops it, unless the rule cannot (internal/store TestAccountInactivityStopsUnusedAccountsUntilReactivated)", () => {
  const a = { id: id(1), label: "Worker", permissions: [], namespace_root: "/", expires_at: null, revision: 1, authority_revision: 1, state: "active", changed_event_id: null, observed_at: "2026-12-18T12:00:00Z" };
  assert.equal(r.stopWords(a), "", "rule off or a manager");
  assert.equal(r.stopWords({ ...a, stops_at: "2027-01-17T12:00:00Z" }), "Stops on 2027-01-17 unless used");
  assert.equal(r.stopWords({ ...a, state: "inactive", stops_at: "2026-12-08T12:00:00Z" }), "Stopped on 2026-12-08");
  assert.equal(r.stopWords({ ...a, state: "revoked", stops_at: "2026-12-08T12:00:00Z" }), "");
  assert.equal(types.asAccount({ ...a, stops_at: "2027-01-17T12:00:00Z" }).stops_at, "2027-01-17T12:00:00Z");
  assert.throws(() => types.asAccount({ ...a, stops_at: "soon" }), /invalid_server_response/);
});

test("a group's own rule is decoded for exactly that group and put in words (internal/api TestAccountGroupInactivityOverHTTPS)", () => {
  const group = id(20);
  const off = { group_id: group, inactive_days: null, enabled_at: null, revision: 0, changed_by: null, changed_event_id: null, stopped_accounts: 0, stopping_within_7_days: 0, observed_at: "2026-12-18T12:00:00Z" };
  const on = { ...off, inactive_days: 30, enabled_at: "2026-11-01T08:00:00Z", revision: 1, changed_by: id(7), changed_event_id: id(8), stopped_accounts: 1, stopping_within_7_days: 2 };
  assert.equal(r.asGroupInactivityView({ rule: off }, group).rule.group_id, group);
  const view = r.asGroupInactivityView({ rule: on, preview: { inactive_days: 35, would_stop: 1 } }, group);
  assert.equal(view.preview.would_stop, 1);
  assert.equal(r.asGroupInactivityResult({ rule: on, replayed: true }, group).replayed, true);
  for (const [bad, name] of [
    [{ rule: { ...on, group_id: id(21) } }, "another group's rule"],
    [{ rule: (({ group_id, ...rest }) => rest)(on) }, "no group"],
    [{ rule: { ...on, inactive_days: 6 } }, "six days"],
    [{ rule: on, preview: { inactive_days: 35, would_stop: -1 } }, "a negative preview"],
    [{ rule: on, extra: 1 }, "an extra field"],
  ])
    assert.throws(() => r.asGroupInactivityView(bad, group), /invalid_server_response/, name);
  assert.equal(r.groupRuleWords(off), "Off: this group's members follow the partner's rule only.");
  assert.equal(
    r.groupRuleWords(on),
    "On since 2026-11-01: a member unused for 30 days stops working, even if the partner's rule allows longer. Account managers are never stopped. 1 member is stopped now. 2 more members stop within 7 days unless used.",
  );
});
