import { bad, count, exact, id, oneOf, text, when } from "./package-types";

// Account groups as the server reports them, decoded exactly.
export interface AccountGroupInput {
  label: string;
  members: string[];
}
export interface AccountGroup extends AccountGroupInput {
  id: string;
  state: "active" | "retired";
  revision: number;
  changed_by: string;
  changed_at: string;
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function validGroupInput(g: AccountGroupInput): boolean {
  return g.label !== "" && g.label === g.label.trim() && [...g.label].length <= 64 && !/[\u0000-\u001f\u007f-\u009f]/.test(g.label) &&
    g.members.length <= 1000 && g.members.every((m) => uuidPattern.test(m)) && new Set(g.members).size === g.members.length;
}

export function asAccountGroup(value: unknown, expected?: string): AccountGroup {
  const o = exact(value, ["id", "label", "members", "state", "revision", "changed_by", "changed_at"]);
  if (!Array.isArray(o.members) || o.members.length > 1000 || o.members.some((m, i) => typeof m !== "string" || !uuidPattern.test(m) || (i > 0 && (o.members as string[])[i - 1]! >= m))) bad();
  const g: AccountGroup = {
    id: id(o.id),
    label: text(o.label, 64),
    members: o.members as string[],
    state: oneOf(o.state, ["active", "retired"] as const),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    changed_by: id(o.changed_by),
    changed_at: when(o.changed_at),
  };
  if (expected !== undefined && g.id !== expected) bad();
  return g;
}

export function asAccountGroupList(value: unknown): AccountGroup[] {
  const o = exact(value, ["groups", "limit"]);
  if (o.limit !== 200 || !Array.isArray(o.groups) || o.groups.length > 200) bad();
  return o.groups.map((g) => asAccountGroup(g));
}

export function asAccountGroupResult(value: unknown, expected: string): { group: AccountGroup; replayed: boolean } {
  const o = exact(value, ["group", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { group: asAccountGroup(o.group, expected), replayed: o.replayed };
}
