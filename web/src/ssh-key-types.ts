import { bad, exact, id, when } from "./package-types";

// The SSH keys of an account as the server reports them, decoded exactly.
export interface SSHKey {
  key_id: string;
  account_id: string;
  label: string;
  algorithm: string;
  fingerprint: string;
  // Empty for a key from before the server noted who added it and when.
  added_by: string | null;
  added_at: string | null;
  last_used_at: string | null;
  removed: boolean;
}
export interface SSHAccess {
  account_id: string;
  ssh_username: string;
  login_name: string | null;
  keys: SSHKey[];
  most_keys: number;
}

const text = (v: unknown, most: number): string => (typeof v === "string" && v.length <= most ? v : bad());
const maybe = <T>(v: unknown, read: (v: unknown) => T): T | null => (v === null ? null : read(v));

function asSSHKey(value: unknown): SSHKey {
  const o = exact(value, ["key_id", "account_id", "label", "algorithm", "fingerprint", "added_by", "added_at", "last_used_at", "removed", "changed_event_id"]);
  if (typeof o.removed !== "boolean" || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(text(o.fingerprint, 64))) bad();
  id(o.changed_event_id);
  return {
    key_id: id(o.key_id), account_id: id(o.account_id), label: text(o.label, 128), algorithm: text(o.algorithm, 64), fingerprint: o.fingerprint as string,
    added_by: maybe(o.added_by, id), added_at: maybe(o.added_at, when), last_used_at: maybe(o.last_used_at, when), removed: o.removed as boolean,
  };
}

export function asSSHAccess(value: unknown, expectedAccount: string): SSHAccess {
  const o = exact(value, ["account_id", "ssh_username", "login_name", "keys", "most_keys", "observed_at"]);
  when(o.observed_at);
  if (!Array.isArray(o.keys) || !Number.isInteger(o.most_keys) || o.keys.length > (o.most_keys as number)) bad();
  const account = id(o.account_id),
    keys = (o.keys as unknown[]).map(asSSHKey);
  if (account !== expectedAccount || keys.some((k) => k.account_id !== account || k.removed)) bad();
  return { account_id: account, ssh_username: text(o.ssh_username, 128), login_name: maybe(o.login_name, (v) => text(v, 64)), keys, most_keys: o.most_keys as number };
}

export function asSSHKeyResult(value: unknown): { key: SSHKey; replayed: boolean } {
  const o = exact(value, ["key", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { key: asSSHKey(o.key), replayed: o.replayed as boolean };
}

// What somebody chose or pasted, before anything leaves the browser. A private key
// never does. The server reads the public one, in the form of OpenSSH (one line) or
// that of PuTTY; here only the name in it is of use, as a suggestion.
export type KeyText = { problem: "private" | "none" } | { problem: null; text: string; name: string };
export function readKeyText(raw: string): KeyText {
  const all = raw.trim();
  if (/PRIVATE KEY|PuTTY-User-Key-File/.test(all)) return { problem: "private" };
  const putty = /^---- BEGIN SSH2 PUBLIC KEY ----\r?\n[\s\S]*---- END SSH2 PUBLIC KEY ----$/.test(all);
  const line = /^(?:ssh-|ecdsa-|sk-)[a-z0-9@.-]+ +[A-Za-z0-9+/=]+(?: +(.*))?$/.exec(all);
  if (all.length > 16384 || (!putty && !line)) return { problem: "none" };
  const name = putty ? (/^Comment: *"?(.*?)"?\r?$/m.exec(all)?.[1] ?? "") : (line?.[1] ?? "");
  return { problem: null, text: all, name: name.trim().slice(0, 64) };
}
