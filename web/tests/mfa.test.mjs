import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const { asMFAStatus, validMFACode } = await load("src/mfa-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const tenant = id(1), partner = id(2), me = id(3);
// RFC 6238's public seed, the ASCII "1234567890" twice: each half encodes to
// the same 16 base32 characters.
const rfc6238Seed = "GEZDGNBVGY3TQOJQ".repeat(2);
const secret = rfc6238Seed;
const codes = Array.from({ length: 10 }, (_, i) => `AAAA-BBBB-CCCC-DDD${"ABCDEFGHIJ"[i]}`);
const keyID = "a".repeat(64);
const pending = { account_id: me, state: "pending", revision: 1, enrollment_id: id(7), recovery_codes_remaining: 10, failures: 0, last_operation: "enroll", changed_by: me, key_id: keyID };
const enrollment = (extra = {}) => ({ status: pending, secret, otpauth_uri: `otpauth://totp/freightctl:ops?algorithm=SHA1&digits=6&issuer=freightctl&period=30&secret=${secret}`, recovery_codes: codes, replayed: false, ...extra });
function client(respond, permissions = ["read"]) {
  const api = new Api();
  api.session = {
    identity: { tenant_id: tenant, partner_id: partner, actor_id: me, authority_revision: 1, root_policy_digest: "8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1", permissions },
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

test("status decoding refuses inconsistent or foreign MFA state", async () => {
  assert.equal(asMFAStatus({ account_id: me, state: "none", revision: 0, recovery_codes_remaining: 0, failures: 0 }, me).state, "none");
  const active = { account_id: me, state: "active", revision: 4, enrollment_id: id(7), recovery_codes_remaining: 9, failures: 5, locked_until: "2026-12-03T10:15:00.123456Z", last_operation: "fail", changed_by: me, key_id: keyID };
  assert.equal(asMFAStatus(active, me).locked_until, "2026-12-03T10:15:00.123456Z");
  // A key rotation moves an enrollment to another key, made by an administrator.
  const rekeyed = asMFAStatus({ ...active, revision: 5, last_operation: "rekey", changed_by: id(5), key_id: "b".repeat(64) }, me);
  assert.equal(rekeyed.key_id, "b".repeat(64));
  assert.equal(rekeyed.last_operation, "rekey");
  for (const bad of [
    { ...active, account_id: id(9) },
    { ...active, state: "on" },
    { ...active, failures: 4 },
    { ...active, recovery_codes_remaining: 11 },
    { ...active, enrollment_id: undefined },
    { ...active, last_operation: "guess" },
    { ...active, seed: "x" },
    { ...active, key_id: undefined },
    { ...active, key_id: "A".repeat(64) },
    { ...active, key_id: "a".repeat(63) },
    { account_id: me, state: "disabled", revision: 3, recovery_codes_remaining: 0, failures: 0, last_operation: "reset", changed_by: id(5), key_id: keyID },
    { account_id: me, state: "none", revision: 1, recovery_codes_remaining: 0, failures: 0 },
    { account_id: me, state: "disabled", revision: 3, enrollment_id: id(7), recovery_codes_remaining: 0, failures: 0, last_operation: "reset", changed_by: id(5) },
    { account_id: me, state: "disabled", revision: 3, recovery_codes_remaining: 2, failures: 0, last_operation: "reset", changed_by: id(5) },
  ]) assert.throws(() => asMFAStatus(JSON.parse(JSON.stringify(bad)), me), { code: "invalid_server_response" }, JSON.stringify(bad));
});

test("enrollment must carry one secret consistently and ten distinct recovery codes", async () => {
  const t = client(() => enrollment());
  const e = await t.api.beginMFAEnrollment();
  assert.equal(e.secret, secret);
  assert.match(t.calls[0].options.headers["Idempotency-Key"], /^browser-mfa-enroll-[0-9a-f-]{36}$/);
  assert.match(t.calls[0].path, /\/mfa\/enrollment$/);
  for (const bad of [
    enrollment({ otpauth_uri: enrollment().otpauth_uri.replace(secret, [...secret].reverse().join("")) }),
    enrollment({ otpauth_uri: enrollment().otpauth_uri.replace("digits=6", "digits=8") }),
    enrollment({ otpauth_uri: enrollment().otpauth_uri.replace("SHA1", "SHA256") }),
    enrollment({ otpauth_uri: "https://example.invalid/?secret=" + secret }),
    enrollment({ recovery_codes: [...codes.slice(0, 9), codes[0]] }),
    enrollment({ recovery_codes: codes.slice(0, 9) }),
    enrollment({ secret: secret.toLowerCase() }),
    enrollment({ status: { ...pending, state: "active" } }),
    enrollment({ extra: 1 }),
  ]) {
    const u = client(() => bad);
    await assert.rejects(() => u.api.beginMFAEnrollment(), { code: "invalid_server_response" });
  }
});

test("codes travel only in bodies and headers, never paths, and are checked first", async () => {
  const active = { ...pending, state: "active", revision: 2, last_operation: "confirm" };
  const t = client(() => ({ status: active, revoked_sessions: 2, replayed: false }));
  const r = await t.api.confirmMFAEnrollment(id(7), "123456");
  assert.equal(r.revoked_sessions, 2);
  assert.deepEqual(JSON.parse(t.calls[0].options.body), { code: "123456" });
  assert.match(t.calls[0].options.headers["Idempotency-Key"], /^browser-mfa-confirm-[0-9a-f]{64}$/);
  assert.ok(!t.calls[0].path.includes("123456"));
  await assert.rejects(() => t.api.confirmMFAEnrollment(id(7), "AAAA-BBBB-CCCC-DDDD"), { code: "invalid_mfa_code" }, "confirmation needs the app, not a recovery code");
  await assert.rejects(() => t.api.confirmMFAEnrollment(id(7), "12345"), { code: "invalid_mfa_code" });
  await assert.rejects(() => t.api.disableMFA("not a code"), { code: "invalid_mfa_code" });
  assert.equal(t.calls.length, 1);
  const off = client(() => ({ status: { account_id: me, state: "disabled", revision: 3, recovery_codes_remaining: 0, failures: 0, last_operation: "disable", changed_by: me }, revoked_sessions: 0, replayed: false }));
  await off.api.disableMFA("aaaa bbbb cccc dddd");
  assert.deepEqual(JSON.parse(off.calls[0].options.body), { code: "aaaa bbbb cccc dddd" });
  const wrong = client(() => ({ status: active, revoked_sessions: 0, replayed: false }));
  await assert.rejects(() => wrong.api.disableMFA("123456"), { code: "invalid_server_response" }, "a disable that reports active is refused");
  assert.equal(validMFACode("ABCD-EFGH-IJKL-MNOP", true), true);
  assert.equal(validMFACode("ABCD-EFGH-IJKL-MNO1", true), false);
});

test("administrator reset names the exact account and refuses a different one in reply", async () => {
  const other = id(9);
  const t = client(() => ({ status: { account_id: other, state: "disabled", revision: 5, recovery_codes_remaining: 0, failures: 0, last_operation: "reset", changed_by: me }, revoked_sessions: 0, replayed: false }), ["admin", "accounts_manage"]);
  await t.api.resetMFA(other, 4);
  assert.match(t.calls[0].path, new RegExp(`/accounts/${other}/mfa/reset$`));
  assert.match(t.calls[0].options.headers["Idempotency-Key"], /^browser-mfa-reset-[0-9a-f]{64}$/);
  const swapped = client(() => ({ status: { account_id: id(8), state: "disabled", revision: 5, recovery_codes_remaining: 0, failures: 0, last_operation: "reset", changed_by: me }, revoked_sessions: 0, replayed: false }));
  await assert.rejects(() => swapped.api.resetMFA(other, 4), { code: "invalid_server_response" });
  await assert.rejects(() => t.api.resetMFA("../x", 4), { code: "invalid_mfa_command" });
});

test("sign-in sends the second factor as a header only when given", async () => {
  const seen = [];
  const api = new Api();
  api.request = async (path, options) => {
    seen.push(options.headers);
    throw Object.assign(new Error("stop"), { code: "stop" });
  };
  const file = new File(["a".repeat(64)], "credential");
  await assert.rejects(() => api.login(tenant, partner, file, new AbortController().signal));
  await assert.rejects(() => api.login(tenant, partner, file, new AbortController().signal, "654321"));
  assert.equal(seen[0]["X-Freightctl-MFA-Code"], undefined);
  assert.equal(seen[1]["X-Freightctl-MFA-Code"], "654321");
  await assert.rejects(() => api.login(tenant, partner, file, new AbortController().signal, "65432"), { code: "invalid_mfa_code" });
  assert.equal(seen.length, 2);
});
