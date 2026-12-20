import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022", jsx: "automatic" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const { asSignInMethods, validDirectorySignIn } = await load("src/sign-in-choices.tsx");
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const session = {
  identity: { tenant_id: id(1), partner_id: id(2), actor_id: id(3), permissions: ["read"], authority_revision: 1, root_policy_digest: "a".repeat(64), ssh_username: "u" },
  session: { id: id(4), expires_at: "2026-12-20T10:00:00Z", state: "active" },
  csrf_token: "b".repeat(64),
  limits: { max_file_bytes: 1024, min_chunk_bytes: 8388608, max_chunk_bytes: 8388608, max_upload_chunks: 1 },
};
function client(respond) {
  const api = new Api();
  const calls = [];
  api.request = async (path, options, decode) => {
    calls.push({ path, options });
    return decode(structuredClone(await respond(path, options)));
  };
  return { api, calls };
}

test("the methods answer is exactly five booleans and nothing else", () => {
  assert.deepEqual(asSignInMethods({ oidc: true, saml: false, ldap: true, radius: false, passkeys: true }), { oidc: true, saml: false, ldap: true, radius: false, passkeys: true });
  for (const bad of [
    { oidc: true, saml: false, ldap: true, radius: false },
    { oidc: "yes", saml: false, ldap: true, radius: false, passkeys: false },
    { oidc: true, saml: false, ldap: true, radius: false, passkeys: "no" },
    { oidc: true, saml: false, ldap: true, radius: false, passkeys: false, issuer: "https://idp.example" },
    [],
    null,
  ]) assert.throws(() => asSignInMethods(bad), /invalid_server_response/, JSON.stringify(bad));
});

test("a directory sign-in follows the server's input rules", () => {
  assert.ok(validDirectorySignIn("ana", "correct horse"));
  assert.ok(validDirectorySignIn("ana.lee@corp", "x"));
  for (const [u, p] of [["", "x"], ["-ana", "x"], ["ana*)(", "x"], ["ana", ""], ["ana", "a\0b"], ["ana", "é".repeat(257)], ["a".repeat(129), "x"]])
    assert.equal(validDirectorySignIn(u, p), false, JSON.stringify([u, p.length]));
});

test("the password travels only in the body and a bad one never leaves the page", async () => {
  const { api, calls } = client((path) => (path === "/v1/sign-in/methods" ? { oidc: false, saml: false, ldap: true, radius: false, passkeys: false } : session));
  assert.equal((await api.signInMethods()).ldap, true);
  const s = await api.directorySignIn("ana", "correct horse");
  assert.equal(s.session.state, "active");
  assert.equal(api.session, s);
  const sent = calls.at(-1);
  assert.equal(sent.path, "/v1/ldap/sign-in");
  assert.equal(sent.options.method, "POST");
  assert.deepEqual(JSON.parse(sent.options.body), { username: "ana", password: "correct horse" });
  assert.ok(!sent.path.includes("horse") && !JSON.stringify(sent.options.headers).includes("horse"));
  const before = calls.length;
  await assert.rejects(api.directorySignIn("ana*)(", "x"), /invalid_ldap_sign_in_request/);
  await assert.rejects(api.directorySignIn("ana", ""), /invalid_ldap_sign_in_request/);
  assert.equal(calls.length, before);
  const revoked = client(() => ({ ...session, session: { ...session.session, state: "revoked" } }));
  await assert.rejects(revoked.api.directorySignIn("ana", "x"), /unauthorized/);
});

test("only a fixed refusal code comes back from a provider", async () => {
  const { parseSignInRefusal, signInMessages } = await load("src/sign-in-choices.tsx");
  assert.equal(parseSignInRefusal("#sign-in-refused=oidc_no_delegated_role"), "oidc_no_delegated_role");
  for (const bad of ["#sign-in-refused=", "#sign-in-refused=Bad", "#sign-in-refused=a%20b", "#sign-in-refused=oidc_no_delegated_role&x=1", "#sign-in=" + id(1) + "/" + id(2), "#sign-in-refused=" + "a".repeat(65)])
    assert.equal(parseSignInRefusal(bad), null, bad);
  for (const code of ["oidc_no_delegated_role", "saml_no_delegated_role", "oidc_state_invalid", "saml_state_invalid", "oidc_token_rejected", "saml_response_rejected", "oidc_provider_unavailable", "account_revoked", "ldap_credentials_invalid"])
    assert.ok(signInMessages[code], code);
});

test("a RADIUS answer is either exactly a question or a session", async () => {
  const { asRadiusStep } = await load("src/sign-in-choices.tsx");
  const question = { challenge: "c".repeat(64), prompt: "Enter the 6-digit code from your authenticator app", expires_at: "2026-12-20T10:02:00Z" };
  assert.deepEqual(asRadiusStep(question), { kind: "challenge", ...question });
  assert.equal(asRadiusStep({ ...question, prompt: "" }).prompt, "");
  assert.equal(asRadiusStep(session).kind, "session");
  for (const bad of [
    { ...question, challenge: "C".repeat(64) },
    { ...question, challenge: "c".repeat(63) },
    { ...question, prompt: "<b>code</b>\n" },
    { ...question, prompt: "x".repeat(257) },
    { ...question, expires_at: "soon" },
    { ...question, extra: 1 },
    { challenge: "c".repeat(64), prompt: "code" },
  ]) assert.throws(() => asRadiusStep(bad), /invalid_server_response/, JSON.stringify(bad).slice(0, 80));
});

test("RADIUS secrets travel only in bodies and the session is kept only on success", async () => {
  const token = "d".repeat(64);
  const { api, calls } = client((path) => (path === "/v1/radius/sign-in" ? { challenge: token, prompt: "Code?", expires_at: "2026-12-20T10:02:00Z" } : session));
  const first = await api.radiusSignIn("ana", "correct horse");
  assert.equal(first.kind, "challenge");
  assert.equal(api.session, null, "a question is not a session");
  assert.deepEqual(JSON.parse(calls[0].options.body), { username: "ana", password: "correct horse" });
  const second = await api.radiusAnswer(first.challenge, "123456");
  assert.equal(second.kind, "session");
  assert.equal(api.session, second.session);
  assert.equal(calls[1].path, "/v1/radius/sign-in/challenge");
  assert.deepEqual(JSON.parse(calls[1].options.body), { challenge: token, response: "123456" });
  for (const c of calls) assert.ok(!c.path.includes("horse") && !c.path.includes("123456"));
  const before = calls.length;
  await assert.rejects(api.radiusSignIn("ana*", "x"), /invalid_radius_sign_in_request/);
  await assert.rejects(api.radiusSignIn("ana", "x".repeat(129)), /invalid_radius_sign_in_request/);
  await assert.rejects(api.radiusAnswer("e".repeat(63), "1"), /invalid_radius_sign_in_request/);
  await assert.rejects(api.radiusAnswer(token, ""), /invalid_radius_sign_in_request/);
  assert.equal(calls.length, before);
});
