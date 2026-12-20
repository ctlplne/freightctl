import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022", jsx: "automatic" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const { Api } = await load("src/api.ts");
const { asPasskeyCeremony, asPasskeyList, asPasskeyResult, fromBase64url, toBase64url, validPasskeyLabel } = await load("src/passkey-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-1111-4111-8111-111111111111";
const tenant = id(1), partner = id(2), me = id(3);
const challenge = "A".repeat(43);
const key = { id: id(7), label: "Desk key", rp_id: "files.example.test", algorithm: -7, backup_eligible: false, created_at: "2026-12-20T10:00:00.123456Z", state: "active", revision: 1, last_operation: "register" };
function client(respond) {
  const api = new Api();
  api.session = {
    identity: { tenant_id: tenant, partner_id: partner, actor_id: me, authority_revision: 1, root_policy_digest: "a".repeat(64), permissions: ["read"] },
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

test("base64url round-trips bytes without padding", () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
  const text = toBase64url(bytes);
  assert.equal(text, "AAEC-vv8_f7_");
  assert.deepEqual([...fromBase64url(text)], [...bytes]);
  assert.throws(() => fromBase64url("a+b/"), { code: "invalid_server_response" });
});

test("a passkey name follows the server's rule", () => {
  assert.ok(validPasskeyLabel("Office security key"));
  assert.ok(validPasskeyLabel("x".repeat(64)));
  for (const bad of ["", " padded", "padded ", "x".repeat(65), "tab\there", "bell\u0007"]) assert.equal(validPasskeyLabel(bad), false, JSON.stringify(bad));
});

test("lists, ceremonies and results must have the exact server shape", () => {
  assert.deepEqual(asPasskeyList({ passkeys: [key] }), [key]);
  for (const bad of [
    { passkeys: [{ ...key, state: "removed", last_operation: "remove", revision: 2 }] },
    { passkeys: [key, key] },
    { passkeys: [{ ...key, algorithm: -35 }] },
    { passkeys: [{ ...key, rp_id: "10.0.0.1:443" }] },
    { passkeys: [{ ...key, public_key: "x" }] },
    { passkeys: [{ ...key, revision: 2 }] },
    { passkeys: Array.from({ length: 11 }, (_, i) => ({ ...key, id: id(20 + i) })) },
    { passkeys: null },
  ]) assert.throws(() => asPasskeyList(JSON.parse(JSON.stringify(bad))), { code: "invalid_server_response" }, JSON.stringify(bad));
  const registration = { challenge, rp_id: "files.example.test", user_id: "B".repeat(43), user_name: me, credential_ids: [], timeout_ms: 240000 };
  assert.equal(asPasskeyCeremony(registration, true, me).user_name, me);
  const signIn = { challenge, rp_id: "files.example.test", credential_ids: ["Y3JlZA"], timeout_ms: 240000 };
  assert.deepEqual(asPasskeyCeremony(signIn, false).credential_ids, ["Y3JlZA"]);
  for (const [bad, registering] of [
    [{ ...registration, user_name: id(9) }, true],
    [{ ...registration, challenge: "A".repeat(42) }, true],
    [{ ...registration, timeout_ms: 600000 }, true],
    [{ ...signIn, credential_ids: [] }, false],
    [{ ...signIn, user_id: "B".repeat(43) }, false],
    [{ ...signIn, rp_id: "Files.Example.Test" }, false],
    [{ ...signIn, credential_ids: ["not base64url!"] }, false],
  ]) assert.throws(() => asPasskeyCeremony(bad, registering, me), { code: "invalid_server_response" }, JSON.stringify(bad));
  assert.equal(asPasskeyResult({ passkey: key, replayed: false }, "active").passkey.id, key.id);
  assert.throws(() => asPasskeyResult({ passkey: key, replayed: false }, "removed"), { code: "invalid_server_response" });
});

test("adding and removing send keyed commands for the caller's own keys", async () => {
  const t = client((path, options) => (options.method === "DELETE" ? { passkey: { ...key, state: "removed", last_operation: "remove", revision: 2 }, replayed: false } : { passkey: key, replayed: false }));
  await t.api.addPasskey("Desk key", { client_data_json: "Y2Q", attestation_object: "YW8" });
  assert.match(t.calls[0].path, new RegExp(`/v1/tenants/${tenant}/partners/${partner}/mfa/passkeys$`));
  assert.match(t.calls[0].options.headers["Idempotency-Key"], /^browser-mfa-passkey-add-[0-9a-f]{64}$/);
  assert.deepEqual(JSON.parse(t.calls[0].options.body), { label: "Desk key", client_data_json: "Y2Q", attestation_object: "YW8" });
  await assert.rejects(() => t.api.addPasskey(" Desk key", { client_data_json: "Y2Q", attestation_object: "YW8" }), { code: "invalid_passkey_label" });
  await t.api.removePasskey(key.id);
  assert.equal(t.calls[1].options.method, "DELETE");
  assert.match(t.calls[1].path, new RegExp(`/mfa/passkeys/${key.id}$`));
  assert.match(t.calls[1].options.headers["Idempotency-Key"], /^browser-mfa-passkey-remove-[0-9a-f]{64}$/);
  await assert.rejects(() => t.api.removePasskey("../x"), { code: "invalid_passkey_command" });
  assert.equal(t.calls.length, 2);
});

test("a manager's view and removal name the exact account and key", async () => {
  const other = id(9);
  const t = client((path, options) => (options.method === "DELETE" ? { passkey: { ...key, state: "removed", last_operation: "remove", revision: 2 }, replayed: false } : { passkeys: [key] }));
  assert.deepEqual(await t.api.accountPasskeys(other), [key]);
  assert.match(t.calls[0].path, new RegExp(`/accounts/${other}/mfa/passkeys$`));
  await t.api.removeAccountPasskey(other, key.id);
  assert.equal(t.calls[1].options.method, "DELETE");
  assert.match(t.calls[1].path, new RegExp(`/accounts/${other}/mfa/passkeys/${key.id}$`));
  assert.match(t.calls[1].options.headers["Idempotency-Key"], /^browser-mfa-passkey-remove-account-[0-9a-f]{64}$/);
  await assert.rejects(() => t.api.removeAccountPasskey("../x", key.id), { code: "invalid_mfa_command" });
  await assert.rejects(() => t.api.removeAccountPasskey(other, "../x"), { code: "invalid_passkey_command" });
  assert.equal(t.calls.length, 2);
});

test("passkey sign-in asks for a challenge with the credential, then sends only the answer", async () => {
  const seen = [];
  const api = new Api();
  api.request = async (path, options, decode) => {
    seen.push({ path, headers: options.headers });
    if (path.endsWith("/mfa/passkeys/sign-in")) return decode({ challenge, rp_id: "files.example.test", credential_ids: ["Y3JlZA"], timeout_ms: 240000 });
    throw Object.assign(new Error("stop"), { code: "stop" });
  };
  const file = new File(["a".repeat(64)], "credential");
  let asked = null;
  await assert.rejects(() => api.login(tenant, partner, file, new AbortController().signal, "", async (c) => {
    asked = c;
    return "Y3JlZA.YWQ.Y2Q.c2ln";
  }));
  assert.equal(asked.rp_id, "files.example.test");
  assert.equal(seen.length, 2);
  assert.match(seen[0].path, /\/mfa\/passkeys\/sign-in$/);
  assert.equal(seen[0].headers.Authorization, "Bearer " + "a".repeat(64));
  assert.equal(seen[1].headers["X-Freightctl-MFA-Passkey"], "Y3JlZA.YWQ.Y2Q.c2ln");
  assert.equal(seen[1].headers["X-Freightctl-MFA-Code"], undefined);
  // Never a code and a passkey together.
  await assert.rejects(() => api.login(tenant, partner, file, new AbortController().signal, "654321", async () => "x.y.z.w"), { code: "invalid_mfa_code" });
  assert.equal(seen.length, 2);
});
