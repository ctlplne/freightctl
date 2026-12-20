import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const { asShare, asShareAdmission, asShareIssue, parseShareFragment, shareLink, validPasscode } = await load("src/share-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const tenant = id(1), partner = id(2), me = id(3), file = id(5), shareID = id(6);
const sha = "a".repeat(64), secret = "b".repeat(64);
const share = (extra = {}) => ({
  id: shareID, file_id: file, file_sha256: sha, file_size: 10, file_name: "report.csv", recipient: "Acme", max_downloads: 2, downloads: 0, passcode_failures: 0,
  created_at: "2026-12-03T10:00:00Z", expires_at: "2026-12-04T10:00:00.5Z", state: "active", status: "available", revision: 1, last_operation: "issue", completed_retrievals: 0, ...extra,
});
const input = { file_id: file, file_name: "report.csv", recipient: "Acme", expires_in_seconds: 86400, max_downloads: 2 };
function client(respond) {
  const api = new Api();
  api.session = {
    identity: { tenant_id: tenant, partner_id: partner, actor_id: me, authority_revision: 1, root_policy_digest: "x", permissions: ["read", "deliver"] },
    session: { id: id(4) },
    csrf_token: "csrf",
  };
  const calls = [];
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
    return decode(structuredClone(await respond(path, options, calls.length)));
  };
  return { api, calls };
}

test("share decoder accepts the exact shape and refuses inconsistent ones", () => {
  assert.equal(asShare(share()).status, "available");
  const finished = share({ downloads: 2, completed_retrievals: 1, status: "used_up", retrievals: [
    { id: id(7), ordinal: 1, state: "completed", bytes_sent: 10, admitted_at: "2026-12-03T10:01:00Z", started_at: "2026-12-03T10:01:01Z", finished_at: "2026-12-03T10:01:02Z" },
    { id: id(8), ordinal: 2, state: "interrupted", bytes_sent: 3, admitted_at: "2026-12-03T10:02:00Z", started_at: "2026-12-03T10:02:01Z", finished_at: "2026-12-03T10:02:02Z" },
  ] });
  assert.equal(asShare(finished).retrievals.length, 2);
  // A retrieval cut and resumed: the same download, with its resume count
  // and every byte streamed (at most the file plus half of it).
  const resumed = share({ downloads: 1, completed_retrievals: 1, retrievals: [
    { id: id(7), ordinal: 1, state: "completed", bytes_sent: 10, resumes: 2, bytes_total: 14, admitted_at: "2026-12-03T10:01:00Z", started_at: "2026-12-03T10:05:01Z", finished_at: "2026-12-03T10:05:02Z" },
  ] });
  assert.equal(asShare(resumed).retrievals[0].resumes, 2);
  assert.equal(asShare(share({ downloads: 1, retrievals: [{ id: id(7), ordinal: 1, state: "started", bytes_sent: 6, resumes: 1, bytes_total: 6, admitted_at: "2026-12-03T10:01:00Z", started_at: "2026-12-03T10:05:01Z" }] })).retrievals[0].state, "started");
  for (const bad of [
    { ...resumed.retrievals[0], bytes_total: undefined },
    { ...resumed.retrievals[0], resumes: undefined },
    { ...resumed.retrievals[0], resumes: 9 },
    { ...resumed.retrievals[0], bytes_total: 16 },
    { ...resumed.retrievals[0], bytes_total: 9 },
    { id: id(7), ordinal: 1, state: "started", bytes_sent: 6, admitted_at: "2026-12-03T10:01:00Z", started_at: "2026-12-03T10:05:01Z" },
  ]) assert.throws(() => asShare(JSON.parse(JSON.stringify(share({ downloads: 1, completed_retrievals: bad.state === "completed" ? 1 : 0, retrievals: [bad] })))), /invalid_server_response/, JSON.stringify(bad));
  for (const bad of [
    share({ extra: 1 }),
    share({ downloads: 3 }),
    share({ completed_retrievals: 1 }),
    share({ state: "locked", status: "locked", passcode_failures: 4 }),
    share({ state: "recalled", status: "available" }),
    share({ status: "recalled" }),
    share({ file_name: "../x" }),
    share({ recipient: "a\nb" }),
    share({ file_sha256: "A".repeat(64) }),
    { ...finished, retrievals: [{ ...finished.retrievals[0], state: "completed", bytes_sent: 9 }, finished.retrievals[1]] },
    { ...finished, retrievals: [{ ...finished.retrievals[0], started_at: undefined, state: "started", finished_at: undefined }, finished.retrievals[1]] },
  ]) assert.throws(() => asShare(JSON.parse(JSON.stringify(bad))), /invalid_server_response/);
});

test("an issue shows secrets only when new, and must match what was asked", () => {
  const issued = asShareIssue({ share: share(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }, input);
  assert.equal(issued.passcode, "K7M2Q-9XRTB");
  assert.equal(asShareIssue({ share: share(), replayed: true }, input).link_secret, undefined);
  for (const bad of [
    { share: share(), replayed: false },
    { share: share(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: true },
    { share: share(), link_secret: secret, passcode: "K7M2Q-9XRTU", replayed: false },
    { share: share({ recipient: "Other" }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false },
  ]) assert.throws(() => asShareIssue(bad, input), /invalid_server_response/);
});

test("the link lives in the fragment and the admission may only point at its own ticket", () => {
  const f = parseShareFragment(`#share=${tenant}/${partner}/${shareID}/${secret}`);
  assert.deepEqual(f, { tenant, partner, share: shareID, secret });
  assert.equal(shareLink("https://mft.example", f), `https://mft.example/#share=${tenant}/${partner}/${shareID}/${secret}`);
  for (const bad of ["", "#share=", `#share=${tenant}/${partner}/${shareID}/${secret.slice(1)}`, `#share=${tenant}/${partner}/${shareID}/${secret}/x`, `#share=${tenant}/${partner}/${shareID}/${"B".repeat(64)}`])
    assert.equal(parseShareFragment(bad), null);
  const admission = { retrieval_id: id(9), download: `/v1/shared/${tenant}/${partner}/${shareID}/retrievals/${id(9)}`, ticket_seconds: 60, file_name: "report.csv", file_size: 10, file_sha256: sha, downloads_remaining: 1 };
  assert.equal(asShareAdmission(admission, f).download, admission.download);
  for (const download of ["https://evil.example/x", `/v1/shared/${tenant}/${partner}/${id(7)}/retrievals/${id(9)}`, `/v1/shared/${tenant}/${partner}/${shareID}/retrievals/${id(8)}`])
    assert.throws(() => asShareAdmission({ ...admission, download }, f), /invalid_server_response/);
  assert.ok(validPasscode("k7m2q 9xrtb") && validPasscode("K7M2Q-9XRTB") && validPasscode("O0IL1-ABCDE"));
  assert.ok(!validPasscode("K7M2Q-9XRTU") && !validPasscode("K7M2Q-9XRT"));
});

test("create replays its key for the same form, recall keys follow the revision, and secrets stay in bodies", async () => {
  const { api, calls } = client((path, options) => {
    if (path.endsWith("/recall")) return { share: share({ state: "recalled", status: "recalled", revision: 2, last_operation: "recall" }), replayed: false };
    return { share: share(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false };
  });
  await api.createShare(input, "nonce-1");
  await api.createShare(input, "nonce-1");
  await api.createShare(input, "nonce-2");
  const keys = calls.map((c) => c.options.headers["Idempotency-Key"]);
  assert.equal(keys[0], keys[1]);
  assert.notEqual(keys[1], keys[2]);
  assert.equal(calls[0].path, `/v1/tenants/${tenant}/partners/${partner}/shares`);
  await api.recallShare(shareID, 1);
  await api.recallShare(shareID, 2);
  assert.notEqual(calls[3].options.headers["Idempotency-Key"], calls[4].options.headers["Idempotency-Key"]);
  await assert.rejects(api.createShare({ ...input, expires_in_seconds: 60 }, "n"), /invalid_share_command/);
  await assert.rejects(api.createShare({ ...input, file_name: "a/b" }, "n"), /invalid_share_command/);
  assert.equal(calls.length, 5);
});

test("the recipient admission sends secret and passcode only in the body", async () => {
  const f = { tenant, partner, share: shareID, secret };
  const { api, calls } = client(() => ({ retrieval_id: id(9), download: `/v1/shared/${tenant}/${partner}/${shareID}/retrievals/${id(9)}`, ticket_seconds: 60, file_name: "report.csv", file_size: 10, file_sha256: sha, downloads_remaining: 1 }));
  api.session = null;
  const a = await api.admitShare(f, "K7M2Q-9XRTB");
  assert.equal(a.downloads_remaining, 1);
  assert.equal(calls[0].path, `/v1/shared/${tenant}/${partner}/${shareID}/retrievals`);
  assert.ok(!calls[0].path.includes(secret));
  assert.deepEqual(JSON.parse(calls[0].options.body), { secret, passcode: "K7M2Q-9XRTB" });
  await assert.rejects(api.admitShare(f, "nope"), /invalid_share_passcode/);
});

test("a link freightctl emails carries its mail state, and the state must fit the link", async () => {
  const { asShareList, validMailAddress } = await load("src/share-types.ts");
  const sent = { address: "ana@partner.example", state: "sent", outcome: "250 accepted" };
  assert.deepEqual(asShare(share({ mail: sent })).mail, sent);
  assert.equal(asShare(share({ mail: { address: "ana@partner.example", state: "sending" } })).mail.state, "sending");
  assert.equal(asShare(share({ state: "recalled", status: "recalled", revision: 2, last_operation: "recall", mail: { address: "ana@partner.example", state: "recalled", outcome: "relay_refused" } })).mail.outcome, "relay_refused");
  for (const bad of [
    share({ mail: { address: "ana@partner.example", state: "recalled", outcome: "relay_refused" } }),
    share({ mail: { address: "ana@partner.example", state: "sending" }, downloads: 1 }),
    share({ mail: { address: "ana@partner.example", state: "sending", outcome: "250 accepted" } }),
    share({ mail: { address: "ana@partner.example", state: "sent", outcome: "550 no" } }),
    share({ mail: { address: "ana@partner.example", state: "lost" } }),
    share({ mail: { address: "Ana@Partner.Example", state: "sent", outcome: "250 accepted" } }),
    share({ mail: { ...sent, extra: 1 } }),
  ]) assert.throws(() => asShare(JSON.parse(JSON.stringify(bad))), /invalid_server_response/, JSON.stringify(bad.mail));
  // An issue for a mailed link must name the address asked for; an
  // ordinary one must carry no mail state.
  const asked = { ...input, mail_to: "ana@partner.example" };
  assert.equal(asShareIssue({ share: share({ mail: sent }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }, asked).share.mail.state, "sent");
  assert.throws(() => asShareIssue({ share: share({ mail: { ...sent, address: "eve@partner.example" } }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }, asked), /invalid_server_response/);
  assert.throws(() => asShareIssue({ share: share({ mail: sent }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }, input), /invalid_server_response/);
  assert.throws(() => asShareIssue({ share: share(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }, asked), /invalid_server_response/);
  // The list says which domains the server may email; absent means none.
  assert.deepEqual(asShareList({ shares: [share()], limit: 100 }).mail_domains, []);
  assert.deepEqual(asShareList({ shares: [], limit: 100, mail_domains: ["partner.example"] }).mail_domains, ["partner.example"]);
  for (const domains of [[], ["Partner.example"], ["partner.example", "partner.example"], ["-x.example"], ["nodot"]])
    assert.throws(() => asShareList({ shares: [], limit: 100, mail_domains: domains }), /invalid_server_response/, JSON.stringify(domains));
  assert.ok(validMailAddress("ana@partner.example") && !validMailAddress("ana@Partner.example") && !validMailAddress("ana") && !validMailAddress("<ana@partner.example>"));
});

test("the address to email is part of the request and its key, and a bad one never leaves the page", async () => {
  const { api, calls } = client(() => ({ share: share({ mail: { address: "ana@partner.example", state: "sent", outcome: "250 accepted" } }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }));
  await api.createShare({ ...input, mail_to: "ana@partner.example" }, "nonce-1");
  assert.equal(JSON.parse(calls[0].options.body).mail_to, "ana@partner.example");
  const plain = client(() => ({ share: share(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }));
  await plain.api.createShare(input, "nonce-1");
  assert.equal(JSON.parse(plain.calls[0].options.body).mail_to, undefined);
  assert.notEqual(calls[0].options.headers["Idempotency-Key"], plain.calls[0].options.headers["Idempotency-Key"]);
  await assert.rejects(api.createShare({ ...input, mail_to: "not an address" }, "n"), /invalid_share_command/);
  assert.equal(calls.length, 1);
});
