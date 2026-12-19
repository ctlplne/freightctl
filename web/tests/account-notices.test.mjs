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
