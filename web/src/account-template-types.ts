import { asAccount, uuid } from "./types";
import { bad, count, exact, id, oneOf, text, when } from "./package-types";
import { validFolder } from "./guest-types";

// Account templates: an account manager's approved shapes for new accounts.
// Decoders accept only the exact server shapes.
export interface AccountTemplateInput {
  label: string;
  namespace_root: string;
  home_folders: boolean;
  permissions: string[];
  lifetime_days: number | null;
  // The account group every account made from the template joins.
  group_id?: string;
}
export interface AccountTemplate extends AccountTemplateInput {
  id: string;
  state: "active" | "retired";
  revision: number;
  changed_by: string;
  changed_at: string;
}
export interface TemplateAccount {
  account_id: string;
  label: string;
  namespace_root: string;
  home_folder: string | null;
  replayed: boolean;
}

const permissionName = /^[a-z][a-z_]{1,31}$/;
function permissions(value: unknown): string[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 64 || value.some((p, i) => typeof p !== "string" || !permissionName.test(p) || (i > 0 && value[i - 1] >= p))) bad();
  return value as string[];
}
function folder(value: unknown): string {
  if (typeof value !== "string" || !validFolder(value)) bad();
  return value;
}

export function validTemplateInput(t: AccountTemplateInput): boolean {
  return t.label !== "" && t.label === t.label.trim() && [...t.label].length <= 64 && !/[\u0000-\u001f\u007f-\u009f]/.test(t.label) && validFolder(t.namespace_root) && t.namespace_root.length <= 768
    && t.permissions.length >= 1 && t.permissions.every((p) => permissionName.test(p)) && new Set(t.permissions).size === t.permissions.length
    && (t.lifetime_days === null || (Number.isSafeInteger(t.lifetime_days) && t.lifetime_days >= 1 && t.lifetime_days <= 3650))
    && (t.group_id === undefined || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(t.group_id));
}

// The folder a home-folder template makes for a label, as the server does:
// lower-case letters, digits and single dashes, at most 64 characters.
export function homeFolderName(label: string): string {
  const ascii = label.toLowerCase().normalize("NFKD").replace(/\p{Mn}/gu, "");
  const name = ascii.replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 64).replace(/-+$/, "");
  return name === "freightctl" ? "" : name;
}

export function asAccountTemplate(value: unknown, expected?: string): AccountTemplate {
  const o = exact(value, ["id", "label", "namespace_root", "home_folders", "permissions", "lifetime_days", "state", "revision", "changed_by", "changed_at"], ["group_id"]);
  if (typeof o.home_folders !== "boolean") bad();
  const t: AccountTemplate = {
    id: id(o.id),
    label: text(o.label, 64),
    namespace_root: folder(o.namespace_root),
    home_folders: o.home_folders,
    permissions: permissions(o.permissions),
    lifetime_days: o.lifetime_days === null ? null : count(o.lifetime_days, 1, 3650),
    state: oneOf(o.state, ["active", "retired"] as const),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    changed_by: id(o.changed_by),
    changed_at: when(o.changed_at),
  };
  if (o.group_id !== undefined) t.group_id = id(o.group_id);
  if (expected !== undefined && t.id !== expected) bad();
  return t;
}

export function asAccountTemplateList(value: unknown): AccountTemplate[] {
  const o = exact(value, ["templates", "limit"]);
  if (o.limit !== 200 || !Array.isArray(o.templates) || o.templates.length > 200) bad();
  return o.templates.map((t) => asAccountTemplate(t));
}

export function asAccountTemplateResult(value: unknown, expected: string): { template: AccountTemplate; replayed: boolean } {
  const o = exact(value, ["template", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { template: asAccountTemplate(o.template, expected), replayed: o.replayed };
}

// The account a template made, decoded with the same exact account decoder
// the Accounts tab uses.
export function asTemplateAccount(value: unknown, expectedID: string, templateID: string): TemplateAccount {
  const o = exact(value, ["account", "replayed", "template_id", "template_revision"], ["home_folder", "group_id"]);
  if (typeof o.replayed !== "boolean" || id(o.template_id) !== templateID) bad();
  count(o.template_revision, 1, Number.MAX_SAFE_INTEGER);
  const a = asAccount(o.account);
  if (a.id !== expectedID) bad();
  const home = o.home_folder === undefined ? null : folder(o.home_folder);
  if (home !== null && home !== a.namespace_root) bad();
  return { account_id: a.id, label: a.label, namespace_root: a.namespace_root, home_folder: home, replayed: o.replayed };
}

export const templateIDValid = uuid;
