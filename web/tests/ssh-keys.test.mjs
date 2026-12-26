import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";
async function load(entry) {
  const bundle = await build({ entryPoints: [entry], absWorkingDir: new URL("..", import.meta.url).pathname, bundle: true, write: false, format: "esm", target: "es2022" });
  return import("data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].contents).toString("base64"));
}
const m = await load("src/ssh-key-types.ts");
const id = (n) => n.toString(16).padStart(8, "0") + "-5555-4555-8555-555555555555";
const key = { key_id: id(1), account_id: id(2), label: "Laptop", algorithm: "ssh-ed25519", fingerprint: "SHA256:" + "A".repeat(43), added_by: id(2), added_at: "2026-12-26T12:00:00Z", last_used_at: null, removed: false, changed_event_id: id(3) };
const access = { account_id: id(2), ssh_username: "t.p.a", login_name: null, keys: [key], most_keys: 50, observed_at: "2026-12-26T12:00:00Z" };

test("keys are decoded exactly, and only those of the account that was asked for", () => {
  assert.equal(m.asSSHAccess(access, id(2)).keys[0].label, "Laptop");
  assert.throws(() => m.asSSHAccess(access, id(3)), /invalid_server_response/);
  assert.equal(m.asSSHAccess({ ...access, keys: [{ ...key, added_by: null, added_at: null }] }, id(2)).keys[0].added_at, null);
  assert.equal(m.asSSHKeyResult({ key: { ...key, removed: true }, replayed: true }).replayed, true);
  for (const bad of [{ ...access, extra: 1 }, { ...access, keys: [{ ...key, account_id: id(9) }] }, { ...access, keys: [{ ...key, removed: true }] }, { ...access, keys: [{ ...key, fingerprint: "MD5:00" }] }, { ...access, most_keys: 0 }])
    assert.throws(() => m.asSSHAccess(bad, id(2)), /invalid_server_response/);
});

test("a private key is recognized before anything is sent", () => {
  const line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPNsm6ORFteKygtmVt6ER7ol3vooq3eJinDmFlZz1/OI anna@laptop\n";
  assert.deepEqual(m.readKeyText(line), { problem: null, text: line.trim(), name: "anna@laptop" });
  assert.equal(m.readKeyText(line.replace(" anna@laptop", "")).name, "");
  const putty = '---- BEGIN SSH2 PUBLIC KEY ----\r\nComment: "rsa-key-20261226"\r\nAAAAB3NzaC1yc2E=\r\n---- END SSH2 PUBLIC KEY ----\r\n';
  assert.equal(m.readKeyText(putty).name, "rsa-key-20261226");
  for (const secret of ["-----BEGIN " + "OPENSSH PRIVATE KEY-----\nxyz", "PuTTY-User-Key-File-3: ssh-ed25519\nPublic-Lines: 2", line + "-----BEGIN " + "RSA PRIVATE KEY-----"])
    assert.equal(m.readKeyText(secret).problem, "private");
  for (const other of ["", "my key", 'command="rm" ' + line, "ssh-ed25519", "ssh-ed25519 " + "A".repeat(17000)]) assert.equal(m.readKeyText(other).problem, "none");
});
