import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const d = await load("src/attention-digest-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-6666-4666-8666-666666666666";

test("attention digests are decoded exactly and their runs put in words (internal/api TestAttentionDigestsOverHTTPS)", () => {
  const run = { run_id: id(2), window_at: "2026-12-18T22:00:00.000000Z", state: "sent", attempts: 1, last_status: 250, last_error: null, items: 3 };
  const digest = { digest_id: id(1), to: "ops@partner.example", mail_sha256: "a".repeat(64), horizon_seconds: 86400, every_seconds: 14400, next_due_at: "2026-12-19T02:00:00Z", state: "active", recent_runs: [run] };
  const list = d.asAttentionDigestList({ digests: [digest] });
  assert.equal(list[0].recent_runs[0].items, 3);
  for (const bad of [
    { digests: [{ ...digest, extra: 1 }] },
    { digests: [{ ...digest, every_seconds: 1800 }] },
    { digests: [{ ...digest, state: "paused" }] },
    { digests: [{ ...digest, recent_runs: [{ ...run, state: "delivered" }] }] },
    { digests: [{ ...digest, recent_runs: [{ ...run, attempts: 9 }] }] },
    { digests: [] , more: true },
  ])
    assert.throws(() => d.asAttentionDigestList(bad), /invalid_server_response/, JSON.stringify(bad).slice(0, 80));
  assert.equal(d.cadenceWords(3600), "every hour");
  assert.equal(d.cadenceWords(14400), "every 4 hours");
  assert.equal(d.cadenceWords(86400), "every day");
  assert.equal(d.cadenceWords(604800), "every week");
  assert.equal(d.durationWords(86400), "1 day");
  assert.equal(d.durationWords(14400), "4 hours");
  assert.equal(d.durationWords(3600), "1 hour");
  assert.equal(d.durationWords(1209600), "2 weeks");
  assert.equal(d.runWords(run), "mailed 3 things on 2026-12-18 22:00 UTC");
  assert.equal(d.runWords({ ...run, state: "nothing_to_report", items: 0, last_status: null }), "nothing to report on 2026-12-18 22:00 UTC");
  assert.equal(d.runWords({ ...run, state: "queued", attempts: 2, last_status: null, last_error: "relay_unanswered", items: null }), "retrying after 2 attempts (relay_unanswered)");
  assert.equal(d.runWords({ ...run, state: "failed", last_status: 550, items: null }), "not delivered: the relay answered 550");
  assert.match(d.runWords({ ...run, state: "superseded", attempts: 0, last_status: null, items: null }), /^skipped/);
});

test("a digest's chosen sections are known kinds, each once, and absent means every section (internal/store TestAttentionDigestNamesTheSectionsItMails)", () => {
  const digest = { digest_id: id(1), to: "ops@partner.example", mail_sha256: "a".repeat(64), horizon_seconds: 86400, every_seconds: 14400, next_due_at: "2026-12-19T02:00:00Z", state: "active", recent_runs: [] };
  assert.equal(d.asAttentionDigestList({ digests: [digest] })[0].sections, undefined);
  const chosen = d.asAttentionDigestList({ digests: [{ ...digest, sections: ["held_files", "partner_certificate_expiry"] }] })[0];
  assert.deepEqual(chosen.sections, ["held_files", "partner_certificate_expiry"]);
  for (const bad of [[], ["no_such_section"], ["held_files", "held_files"], "held_files", [1], null])
    assert.throws(() => d.asAttentionDigestList({ digests: [{ ...digest, sections: bad }] }), /invalid_server_response/, JSON.stringify(bad));
});

test("the browser asks for exactly the CLI's digest request (internal/api TestAttentionDigestsOverHTTPS)", () => {
  const form = {
    digestID: id(7), to: " ops@partner.example ", everySeconds: 3600, horizonSeconds: 43200, sections: ["partner_certificate_expiry", "held_files"],
    address: "10.0.0.25:465", serverName: "relay.corp.example", caReference: "/etc/freightctl/relay-ca.pem", caSHA256: "C".repeat(64),
    starttls: false, user: "", passwordReference: "/etc/freightctl/ignored", passwordSHA256: "d".repeat(64), from: "freightctl@corp.example",
  };
  assert.deepEqual(d.digestRequest(form), {
    digest_id: id(7), horizon_seconds: 43200, every_seconds: 3600, sections: ["held_files", "partner_certificate_expiry"],
    mail: { address: "10.0.0.25:465", server_name: "relay.corp.example", ca_reference: "/etc/freightctl/relay-ca.pem", ca_sha256: "c".repeat(64), starttls: false,
      user: "", password_reference: "", password_sha256: "", from: "freightctl@corp.example", to: "ops@partner.example" },
  });
  const signedIn = d.digestRequest({ ...form, user: "mailer", passwordSHA256: "D".repeat(64), sections: [] });
  assert.equal(signedIn.mail.password_reference, "/etc/freightctl/ignored");
  assert.equal(signedIn.mail.password_sha256, "d".repeat(64));
  assert.equal("sections" in signedIn, false);
  const made = { digest_id: id(7), to: "ops@partner.example", mail_sha256: "a".repeat(64), horizon_seconds: 43200, every_seconds: 3600, next_due_at: "2026-12-19T02:00:00Z", state: "active", recent_runs: [] };
  assert.equal(d.asAttentionDigest(made).digest_id, id(7));
  assert.throws(() => d.asAttentionDigest({ ...made, owner: "x" }), /invalid_server_response/);
});
