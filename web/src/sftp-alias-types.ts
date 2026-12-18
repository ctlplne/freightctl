import { bad, exact, id, when } from "./package-types";

// SFTP login names as the server reports them, decoded exactly.
export interface SFTPLoginName {
  account_id: string;
  alias: string;
  set_at: string;
}

const aliasPattern = /^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$/;
const uuidStart = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// The server's rule: letters, digits, _ . @ -, starting with a letter,
// digit or _, up to 64 characters, and never shaped like a tenant id.
export function validLoginName(name: string): boolean {
  return aliasPattern.test(name) && !uuidStart.test(name.split(".")[0]!);
}

export function asLoginNamePage(value: unknown): { aliases: SFTPLoginName[]; next?: string } {
  const o = exact(value, ["aliases"], ["next"]);
  if (!Array.isArray(o.aliases) || o.aliases.length > 200) bad();
  const aliases = o.aliases.map((a): SFTPLoginName => {
    const x = exact(a, ["account_id", "alias", "set_at"]);
    if (typeof x.alias !== "string" || !validLoginName(x.alias)) bad();
    return { account_id: id(x.account_id), alias: x.alias, set_at: when(x.set_at) };
  });
  if (o.next !== undefined && (typeof o.next !== "string" || !validLoginName(o.next))) bad();
  return o.next === undefined ? { aliases } : { aliases, next: o.next as string };
}
