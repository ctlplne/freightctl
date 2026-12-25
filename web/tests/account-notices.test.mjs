import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const n = await load("src/account-notice-types.ts");
const id = "11111111-2222-4333-8444-555555555555";
const relay = { address: "127.0.0.1:2525", server_name: "relay.corp.example", ca_reference: "/etc/freightctl/relay-ca.pem", ca_sha256: "c".repeat(64), starttls: false,
  user: "", password_reference: "", password_sha256: "", from: "freightctl@corp.example", to: "" };

test("notice addresses and settings are decoded exactly (internal/api TestAccountNoticeAddressOverHTTPS)", () => {
  assert.equal(n.asAccountNotice({ account_id: id, revision: 0 }).address, undefined);
  assert.equal(n.asAccountNotice({ account_id: id, address: "ops@partner.example", revision: 2 }).address, "ops@partner.example");
  assert.equal(n.asAccountNoticeResult({ notice: { account_id: id, revision: 1, address: "a@b.example" }, replayed: true }).replayed, true);
  for (const bad of [{ account_id: id }, { account_id: "x", revision: 0 }, { account_id: id, revision: 0, address: "" }, { account_id: id, revision: 0, extra: 1 }])
    assert.throws(() => n.asAccountNotice(bad), /invalid_server_response/, JSON.stringify(bad));
  const on = n.asNoticeSettings({ lead_days: 7, mail: relay, mail_sha256: "d".repeat(64), revision: 1 });
  assert.equal(on.mail.from, "freightctl@corp.example");
  assert.equal(n.asNoticeSettings({ lead_days: null, revision: 2 }).mail, undefined);
  for (const bad of [{ lead_days: 7, revision: 1 }, { lead_days: null, mail: relay, mail_sha256: "d".repeat(64), revision: 1 }, { lead_days: 31, mail: relay, mail_sha256: "d".repeat(64), revision: 1 },
    { lead_days: 7, mail: { ...relay, extra: 1 }, mail_sha256: "d".repeat(64), revision: 1 }, { lead_days: 7, mail: relay, mail_sha256: "x", revision: 1 }])
    assert.throws(() => n.asNoticeSettings(bad), /invalid_server_response/, JSON.stringify(bad).slice(0, 80));
});

test("turning notices on sends the relay without a recipient; off sends nulls", () => {
  const form = { address: " 127.0.0.1:2525 ", serverName: "relay.corp.example", caReference: "/etc/freightctl/relay-ca.pem", caSHA256: "C".repeat(64), starttls: true,
    user: "", passwordReference: "/etc/ignored", passwordSHA256: "E".repeat(64), from: "freightctl@corp.example" };
  assert.deepEqual(n.noticeSettingsRequest(7, form, 0), { lead_days: 7, expected_revision: 0, mail: { address: "127.0.0.1:2525", server_name: "relay.corp.example",
    ca_reference: "/etc/freightctl/relay-ca.pem", ca_sha256: "c".repeat(64), starttls: true, user: "", password_reference: "", password_sha256: "", from: "freightctl@corp.example", to: "" } });
  const signedIn = n.noticeSettingsRequest(14, { ...form, user: "mailer" }, 3);
  assert.equal(signedIn.mail.password_reference, "/etc/ignored");
  assert.equal(signedIn.mail.password_sha256, "e".repeat(64));
  assert.deepEqual(n.noticeSettingsRequest(null, null, 4), { lead_days: null, mail: null, expected_revision: 4 });
});

test("stop notices are decoded exactly and said in words (internal/api TestStopNoticesNativeBrowserShowWhatBecameOfEach)", () => {
  const base = { notice_id: id, account_id: id, label: "Worker", stops_at: "2026-12-24T05:12:33.123456Z", queued_at: "2026-12-19T05:12:33Z", state: "sent", attempts: 1, last_status: 250 };
  const page = n.asStopNoticePage({ notices: [base], next: id });
  assert.equal(page.next, id);
  assert.equal(n.stopNoticeWords(page.notices[0]), "Sent: the relay accepted it (250).");
  assert.equal(n.stopNoticeWords({ ...base, state: "failed", last_status: 550, last_error: "relay_refused" }), "Not delivered: the relay refused it (550). Check the account's notice address.");
  assert.equal(n.stopNoticeWords({ ...base, state: "failed", last_status: undefined, last_error: "relay_unanswered", attempts: 8 }), "Not delivered: the relay did not answer after 8 tries. Check the relay with your operator.");
  assert.equal(n.stopNoticeWords({ ...base, state: "superseded", attempts: 0 }), "Not sent: the account was used since, its address changed, or it can no longer sign in.");
  assert.equal(n.stopNoticeWords({ ...base, state: "queued", attempts: 0, next_attempt_at: "2026-12-19T05:12:33Z" }), "Waiting to be mailed.");
  assert.equal(n.stopNoticeWords({ ...base, state: "queued", attempts: 2, next_attempt_at: "2026-12-19T05:40:00.5Z", last_error: "relay_unanswered" }),
    "Trying again at 2026-12-19 05:40 UTC: the relay did not answer (attempt 2 of 8).");
  // Nobody was asked: the operator's network rules, or a name without an address.
  const wait = { ...base, state: "queued", attempts: 1, next_attempt_at: "2026-12-19T05:40:00Z" };
  delete wait.last_status;
  for (const [last_error, words] of [["network_not_allowed", "this installation may not connect to the relay's address"], ["relay_name_unknown", "the relay's name has no address"]]) {
    assert.equal(n.stopNoticeWords(n.asStopNoticePage({ notices: [{ ...wait, last_error }] }).notices[0]), `Trying again at 2026-12-19 05:40 UTC: ${words} (attempt 1 of 8).`);
    assert.equal(n.stopNoticeWords({ ...wait, state: "failed", attempts: 8, last_error }), `Not delivered: ${words} after 8 tries. Check the relay with your operator.`);
  }
  assert.throws(() => n.asStopNoticePage({ notices: [{ ...wait, last_error: "relay_bored" }] }));
  assert.deepEqual(n.asStopNoticePage({ notices: [] }), { notices: [] });
  const queued = { ...base, state: "queued", attempts: 0, next_attempt_at: "2026-12-19T05:12:33Z" };
  delete queued.last_status;
  n.asStopNoticePage({ notices: [queued] });
  for (const bad of [{ ...base, state: "lost" }, { ...base, last_error: "550 5.1.1 <a@b.example> unknown" }, { ...base, attempts: 9 }, { ...base, stops_at: "2026-12-24" },
    { ...base, next_attempt_at: "2026-12-19T05:12:33Z" }, { ...queued, next_attempt_at: undefined }, { ...base, address: "a@b.example" }, { ...base, last_status: 99 }])
    assert.throws(() => n.asStopNoticePage({ notices: [JSON.parse(JSON.stringify(bad))] }), /invalid_server_response/, JSON.stringify(bad).slice(0, 120));
  assert.throws(() => n.asStopNoticePage({ notices: [], next: "x" }), /invalid_server_response/);
  assert.throws(() => n.asStopNoticePage({ notices: [], more: true }), /invalid_server_response/);
});
