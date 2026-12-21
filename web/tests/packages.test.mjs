import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const { approvalWords, asPackage, asPackageAdmission, asPackageApprovalRule, asPackageApprovers, asPackageContents, asPackageIssue, parsePackageFragment, packageLink, validPackageInput } = await load("src/package-types.ts");
const { parseShareFragment } = await load("src/share-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const tenant = id(1), partner = id(2), me = id(3), approver = id(4), fileA = id(5), fileB = id(6), packageID = id(7);
const sha = "a".repeat(64), manifest = "c".repeat(64), secret = "b".repeat(64);
const member = (ordinal, extra = {}) => ({ ordinal, file_id: ordinal === 1 ? fileA : fileB, file_sha256: sha, file_size: 10, file_name: `f${ordinal}.csv`, downloads: 0, completed_retrievals: 0, ...extra });
const pkg = (extra = {}) => ({
  id: packageID, role: "sender", sender_id: me, reviewer_id: approver, approvals_required: 1, recipient: "Acme", manifest_sha256: manifest, member_count: 2, total_size: 20,
  max_downloads: 1, downloads: 0, passcode_failures: 0, created_at: "2026-12-04T10:00:00Z", expires_at: "2026-12-05T10:00:00Z",
  state: "pending", status: "awaiting_approval", revision: 1, last_operation: "propose", members: [member(1), member(2)], ...extra,
});
const input = { recipient: "Acme", reviewer_id: approver, expires_in_seconds: 86400, max_downloads: 1, files: [{ file_id: fileA, file_name: "f1.csv" }, { file_id: fileB, file_name: "f2.csv" }] };
function client(respond) {
  const api = new Api();
  api.session = {
    identity: { tenant_id: tenant, partner_id: partner, actor_id: me, authority_revision: 1, root_policy_digest: "x", permissions: ["read", "deliver"] },
    session: { id: id(9) },
    csrf_token: "csrf",
  };
  const calls = [];
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
    return decode(structuredClone(await respond(path, options, calls.length)));
  };
  return { api, calls };
}

test("package decoder accepts the exact shape and refuses inconsistent ones", () => {
  assert.equal(asPackage(pkg()).status, "awaiting_approval");
  const active = pkg({ state: "active", status: "available", decided_at: "2026-12-04T10:01:00Z", downloads: 1, revision: 3, last_operation: "retrieve",
    members: [member(1, { downloads: 1, completed_retrievals: 1 }), member(2)],
    retrievals: [{ id: id(10), member: 1, ordinal: 1, state: "completed", bytes_sent: 10, admitted_at: "2026-12-04T10:02:00Z", started_at: "2026-12-04T10:02:01Z", finished_at: "2026-12-04T10:02:02Z" }] });
  assert.equal(asPackage(active).retrievals.length, 1);
  for (const bad of [
    pkg({ extra: 1 }),
    pkg({ reviewer_id: me }),
    pkg({ decided_at: "2026-12-04T10:01:00Z" }),
    pkg({ status: "available" }),
    pkg({ state: "active", status: "available" }),
    pkg({ downloads: 1 }),
    pkg({ total_size: 21 }),
    pkg({ members: [member(1)] }),
    pkg({ members: [member(1), member(2, { file_name: "f1.csv" })] }),
    pkg({ members: [member(2), member(1)] }),
    pkg({ members: [member(1, { file_name: "../x" }), member(2)] }),
    pkg({ state: "locked", status: "locked", passcode_failures: 4, decided_at: "2026-12-04T10:01:00Z" }),
    pkg({ role: "owner" }),
    { ...active, retrievals: [{ ...active.retrievals[0], member: 3 }] },
    { ...active, retrievals: [{ ...active.retrievals[0], bytes_sent: 9 }] },
  ]) assert.throws(() => asPackage(JSON.parse(JSON.stringify(bad))), /invalid_server_response/);
});

test("an issue shows secrets only when new, and must match what was proposed", () => {
  assert.equal(asPackageIssue({ package: pkg(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }, input).passcode, "K7M2Q-9XRTB");
  assert.equal(asPackageIssue({ package: pkg(), replayed: true }, input).link_secret, undefined);
  for (const bad of [
    { package: pkg(), replayed: false },
    { package: pkg(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: true },
    { package: pkg({ reviewer_id: id(11) }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false },
    { package: pkg({ members: [member(1), member(2, { file_name: "other.csv" })] }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false },
  ]) assert.throws(() => asPackageIssue(bad, input), /invalid_server_response/);
});

test("the link lives in the fragment, is not a share link, and an admission may only point at its own ticket", () => {
  const f = parsePackageFragment(`#package=${tenant}/${partner}/${packageID}/${secret}`);
  assert.deepEqual(f, { tenant, partner, package: packageID, secret });
  assert.equal(packageLink("https://mft.example", f), `https://mft.example/#package=${tenant}/${partner}/${packageID}/${secret}`);
  assert.equal(parseShareFragment(`#package=${tenant}/${partner}/${packageID}/${secret}`), null);
  assert.equal(parsePackageFragment(`#share=${tenant}/${partner}/${packageID}/${secret}`), null);
  const admission = { retrieval_id: id(12), download: `/v1/shared/${tenant}/${partner}/packages/${packageID}/retrievals/${id(12)}`, ticket_seconds: 60,
    member: { ordinal: 2, file_name: "f2.csv", file_size: 10, file_sha256: sha, downloads_remaining: 0 } };
  assert.equal(asPackageAdmission(admission, f, 2).download, admission.download);
  assert.throws(() => asPackageAdmission(admission, f, 1), /invalid_server_response/);
  for (const download of ["https://evil.example/x", `/v1/shared/${tenant}/${partner}/packages/${id(13)}/retrievals/${id(12)}`, `/v1/shared/${tenant}/${partner}/${packageID}/retrievals/${id(12)}`])
    assert.throws(() => asPackageAdmission({ ...admission, download }, f, 2), /invalid_server_response/);
  const contents = { recipient: "Acme", expires_at: "2026-12-05T10:00:00Z", members: [admission.member] };
  assert.throws(() => asPackageContents(contents), /invalid_server_response/);
  assert.equal(asPackageContents({ ...contents, members: [{ ...admission.member, ordinal: 1 }] }).members.length, 1);
  assert.throws(() => asPackageContents({ ...contents, members: [{ ...admission.member, ordinal: 1 }], folders: [] }), /invalid_server_response/);
});

test("proposal input is checked before sending, decisions bind the manifest, and recipient secrets stay in bodies", async () => {
  assert.ok(validPackageInput(input));
  for (const bad of [{ ...input, files: [] }, { ...input, files: [input.files[0], input.files[0]] }, { ...input, files: [input.files[0], { ...input.files[1], file_name: "f1.csv" }] }, { ...input, reviewer_id: "x" }, { ...input, max_downloads: 21 }])
    assert.ok(!validPackageInput(bad));
  const { api, calls } = client((path) => {
    if (path.endsWith("/approve")) return { package: pkg({ role: "reviewer", state: "active", status: "available", decided_at: "2026-12-04T10:01:00Z", revision: 2, last_operation: "approve" }), replayed: false };
    if (path.endsWith("/contents")) return { recipient: "Acme", expires_at: "2026-12-05T10:00:00Z", members: [{ ordinal: 1, file_name: "f1.csv", file_size: 10, file_sha256: sha, downloads_remaining: 1 }] };
    return { package: pkg(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false };
  });
  await api.createPackage(input, "nonce-1");
  await api.createPackage(input, "nonce-1");
  assert.equal(calls[0].options.headers["Idempotency-Key"], calls[1].options.headers["Idempotency-Key"]);
  await assert.rejects(api.createPackage({ ...input, files: [] }, "n"), /invalid_package_command/);
  await api.decidePackage(packageID, true, manifest);
  assert.deepEqual(JSON.parse(calls[2].options.body), { manifest_sha256: manifest });
  await assert.rejects(api.decidePackage(packageID, true, "x"), /invalid_package_command/);
  api.session = null;
  await api.packageContents({ tenant, partner, package: packageID, secret }, "K7M2Q-9XRTB");
  assert.equal(calls[3].path, `/v1/shared/${tenant}/${partner}/packages/${packageID}/contents`);
  assert.ok(!calls[3].path.includes(secret));
  assert.deepEqual(JSON.parse(calls[3].options.body), { secret, passcode: "K7M2Q-9XRTB" });
  assert.equal(calls.length, 4);
});

test("a package freightctl emails carries its mail state for the sender, fitting the package", async () => {
  const { asPackageList } = await load("src/package-types.ts");
  const sent = { address: "ana@partner.example", state: "sent", outcome: "250 accepted" };
  assert.deepEqual(asPackage(pkg({ mail: sent })).mail, sent);
  for (const bad of [
    pkg({ role: "reviewer", mail: sent }),
    pkg({ mail: { address: "ana@partner.example", state: "recalled", outcome: "relay_refused" } }),
    pkg({ mail: { address: "ana@partner.example", state: "sending", outcome: "250 accepted" } }),
    pkg({ mail: { address: "ana@Partner.example", state: "sent", outcome: "250 accepted" } }),
  ]) assert.throws(() => asPackage(JSON.parse(JSON.stringify(bad))), /invalid_server_response/, JSON.stringify(bad.mail));
  assert.deepEqual(asPackageList({ packages: [], limit: 100 }).mail_domains, []);
  assert.deepEqual(asPackageList({ packages: [], limit: 100, mail_domains: ["partner.example"] }).mail_domains, ["partner.example"]);
  const asked = { ...input, mail_to: "ana@partner.example" };
  assert.ok(validPackageInput(asked) && !validPackageInput({ ...input, mail_to: "nope" }));
  assert.throws(() => asPackageIssue({ package: pkg(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }, asked), /invalid_server_response/);
});

test("the package's email address is part of the request and its key", async () => {
  const mailed = { address: "ana@partner.example", state: "sent", outcome: "250 accepted" };
  const { api, calls } = client(() => ({ package: pkg({ mail: mailed }), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }));
  await api.createPackage({ ...input, mail_to: "ana@partner.example" }, "nonce-1");
  assert.equal(JSON.parse(calls[0].options.body).mail_to, "ana@partner.example");
  const plain = client(() => ({ package: pkg(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }));
  await plain.api.createPackage(input, "nonce-1");
  assert.notEqual(calls[0].options.headers["Idempotency-Key"], plain.calls[0].options.headers["Idempotency-Key"]);
  await assert.rejects(api.createPackage({ ...input, mail_to: "bad" }, "n"), /invalid_package_command/);
  assert.equal(calls.length, 1);
});

test("the approver list is the exact shape, never the sender, and saves typing an ID", async () => {
  const list = { approvers: [{ account_id: approver, label: "Ana in finance" }, { account_id: id(8), label: "" }], truncated: false };
  assert.deepEqual(asPackageApprovers(list, me), list);
  for (const bad of [
    { ...list, approvers: [{ account_id: me, label: "me" }] },
    { ...list, approvers: [list.approvers[0], list.approvers[0]] },
    { ...list, approvers: [{ account_id: "x", label: "x" }] },
    { ...list, approvers: [{ account_id: approver, label: "line\nbreak" }] },
    { ...list, approvers: [{ account_id: approver, label: "Ana", email: "a@b" }] },
    { approvers: list.approvers },
    { ...list, truncated: "no" },
  ]) assert.throws(() => asPackageApprovers(JSON.parse(JSON.stringify(bad)), me), { code: "invalid_server_response" }, JSON.stringify(bad));
  const t = client(() => list);
  assert.equal((await t.api.packageApprovers()).approvers[0].label, "Ana in finance");
  assert.match(t.calls[0].path, new RegExp(`/v1/tenants/${tenant}/partners/${partner}/packages/approvers$`));
  assert.equal(t.calls[0].options.method, "GET");
});

test("two approvers: the decoder, the proposal, the rule and the words agree", async () => {
  const second = id(13);
  const pair = (extra = {}) => pkg({ approvals_required: 2, second_reviewer_id: second, ...extra });
  assert.equal(asPackage(pair()).second_reviewer_id, second);
  const signed = asPackage(pair({ first_approver_id: approver, first_approved_at: "2026-12-04T10:01:00Z" }));
  assert.equal(approvalWords(signed, approver), "you approved; waiting for the other approver");
  assert.equal(approvalWords(signed, second), "one of two approved; waiting for the other approver");
  assert.equal(approvalWords(asPackage(pair()), second), "needs both approvers");
  assert.equal(approvalWords(asPackage(pkg()), approver), "");
  for (const bad of [
    pkg({ approvals_required: 2 }),
    pkg({ second_reviewer_id: second }),
    pair({ second_reviewer_id: approver }),
    pair({ second_reviewer_id: me }),
    pair({ first_approver_id: approver }),
    pair({ first_approver_id: me, first_approved_at: "2026-12-04T10:01:00Z" }),
    pkg({ first_approver_id: approver, first_approved_at: "2026-12-04T10:01:00Z" }),
    pkg({ approvals_required: 3 }),
    (() => { const p = pkg(); delete p.approvals_required; return p; })(),
  ]) assert.throws(() => asPackage(JSON.parse(JSON.stringify(bad))), /invalid_server_response/);
  assert.equal(validPackageInput({ ...input, second_reviewer_id: second }), true);
  assert.equal(validPackageInput({ ...input, second_reviewer_id: approver.toUpperCase() }), false);
  assert.equal(validPackageInput({ ...input, second_reviewer_id: "" }), false);
  // The second approver is sent and must come back as proposed.
  const { api, calls } = client((path) => ({ package: pair(), link_secret: secret, passcode: "K7M2Q-9XRTB", replayed: false }));
  await api.createPackage({ ...input, second_reviewer_id: second }, "n1");
  assert.equal(JSON.parse(calls[0].options.body).second_reviewer_id, second);
  await assert.rejects(api.createPackage({ ...input, second_reviewer_id: id(14) }, "n2"), /invalid_server_response/);
  // The rule: read exactly, and a change must answer the next revision.
  assert.deepEqual(asPackageApprovalRule({ revision: 0, approvers: 1 }), { revision: 0, approvers: 1 });
  for (const bad of [{ revision: 0, approvers: 3 }, { revision: -1, approvers: 1 }, { revision: 0 }, { revision: 0, approvers: 1, extra: 1 }]) assert.throws(() => asPackageApprovalRule(bad), /invalid_server_response/);
  const rules = client((path, options) => ({ policy: { revision: 2, approvers: 2 }, replayed: false }));
  assert.deepEqual((await rules.api.setPackageApprovalRule(1, 2)).rule, { revision: 2, approvers: 2 });
  assert.deepEqual(JSON.parse(rules.calls[0].options.body), { expected_revision: 1, approvers: 2 });
  assert.match(rules.calls[0].options.headers["Idempotency-Key"], /^browser-share-package-approval-rule-/);
  await assert.rejects(rules.api.setPackageApprovalRule(0, 2), /invalid_server_response/);
  await assert.rejects(rules.api.setPackageApprovalRule(1, 3), /invalid_package_approval_rule/);
});

test("a resumed package download carries its resumes and total within the allowance", () => {
  const done = (extra) => ({ id: id(20), member: 1, ordinal: 1, state: "completed", bytes_sent: 10, admitted_at: "2026-12-04T10:02:00Z", started_at: "2026-12-04T10:02:01Z", finished_at: "2026-12-04T10:02:02Z", ...extra });
  const active = (retrievals) => pkg({ state: "active", status: "available", decided_at: "2026-12-04T10:01:00Z", downloads: 1, revision: 3, last_operation: "retrieve",
    members: [member(1, { downloads: 1, completed_retrievals: 1 }), member(2)], retrievals });
  const r = asPackage(active([done({ resumes: 2, bytes_total: 14 })])).retrievals[0];
  assert.equal(r.resumes, 2);
  assert.equal(r.bytes_total, 14);
  for (const bad of [
    [done({ resumes: 1 })],
    [done({ bytes_total: 12 })],
    [done({ resumes: 9, bytes_total: 12 })],
    [done({ resumes: 1, bytes_total: 16 })],
    [done({ resumes: 1, bytes_total: 9 })],
  ]) assert.throws(() => asPackage(JSON.parse(JSON.stringify(active(bad)))), /invalid_server_response/);
});
