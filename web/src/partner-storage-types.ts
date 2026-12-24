import { ApiError, object } from "./types";
import { byteSize } from "./upload-limits";

// What a tenant and its partners store and may store (docs/storage-full.md).
// The partners share the tenant's part of the storage like people who share
// one flat's cellar, so whoever administers the tenant can give one of them
// a limit of its own, and make one rule for all that have none.
export interface StorageUse {
  stored_bytes?: number;
  stored_objects?: number;
}
export interface PartnerStorageLimit {
  revision: number;
  max_bytes?: number;
  max_objects?: number;
  set_by: string;
  set_at: string;
  replayed?: boolean;
}
export interface PartnerStorage {
  partner_id: string;
  label: string;
  use: StorageUse;
  limit?: PartnerStorageLimit;
}
export interface PartnerStoragePage {
  tenant: StorageUse;
  tenant_max_bytes?: number;
  tenant_max_objects?: number;
  every_partner?: PartnerStorageLimit;
  partners: PartnerStorage[];
  next?: string;
}
export interface PartnerStorageCommand {
  expected_revision: number;
  max_bytes?: number;
  max_objects?: number;
}

const bad = (): never => {
  throw new ApiError("invalid_server_response", 502);
};
const uuid = (v: unknown) => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const time = (v: unknown) => typeof v === "string" && v.length <= 64 && /Z$/.test(v) && Number.isFinite(Date.parse(v));
const count = (v: unknown, least: number) => typeof v === "number" && Number.isSafeInteger(v) && v >= least;
const only = (o: Record<string, unknown>, keys: string[]) => Object.keys(o).every((k) => keys.includes(k));
const most = (o: Record<string, unknown>, keys: string[]) => keys.every((k) => !(k in o) || count(o[k], 1));

export function asPartnerStorageLimit(v: unknown): PartnerStorageLimit {
  const o = object(v);
  if (
    !only(o, ["revision", "max_bytes", "max_objects", "set_by", "set_at", "replayed"]) || !count(o.revision, 1) || !most(o, ["max_bytes", "max_objects"]) ||
    !uuid(o.set_by) || !time(o.set_at) || ("replayed" in o && o.replayed !== true)
  )
    bad();
  return o as unknown as PartnerStorageLimit;
}

function asUse(v: unknown): StorageUse {
  const o = object(v);
  // Both numbers come from one count, or neither is there yet.
  if (!only(o, ["stored_bytes", "stored_objects"]) || Object.keys(o).length === 1 || !Object.values(o).every((n) => count(n, 0))) bad();
  return o as unknown as StorageUse;
}

export function asPartnerStoragePage(v: unknown): PartnerStoragePage {
  const o = object(v);
  if (
    !only(o, ["tenant", "tenant_max_bytes", "tenant_max_objects", "every_partner", "partners", "next"]) || !most(o, ["tenant_max_bytes", "tenant_max_objects"]) ||
    !Array.isArray(o.partners) || o.partners.length > 100 || ("next" in o && !uuid(o.next))
  )
    bad();
  const partners = (o.partners as unknown[]).map((raw): PartnerStorage => {
    const p = object(raw);
    if (!only(p, ["partner_id", "label", "use", "limit"]) || !uuid(p.partner_id) || typeof p.label !== "string" || p.label.length > 128) bad();
    return { partner_id: p.partner_id as string, label: p.label as string, use: asUse(p.use), ...("limit" in p ? { limit: asPartnerStorageLimit(p.limit) } : {}) };
  });
  // By ID, each once, and the next page begins after the last of them.
  if (partners.slice(1).some((p, i) => p.partner_id <= (partners[i]?.partner_id ?? "")) || ("next" in o && o.next !== partners.at(-1)?.partner_id)) bad();
  return { ...(o as unknown as PartnerStoragePage), tenant: asUse(o.tenant), ...("every_partner" in o ? { every_partner: asPartnerStorageLimit(o.every_partner) } : {}), partners };
}

const files = (n: number) => `${n.toLocaleString("en-US")} ${n === 1 ? "file" : "files"}`;

export const useWords = (u: StorageUse): string =>
  u.stored_bytes === undefined || u.stored_objects === undefined ? "Not counted yet" : `${byteSize(u.stored_bytes)} in ${files(u.stored_objects)}`;

export function limitWords(l?: { max_bytes?: number | undefined; max_objects?: number | undefined }): string {
  const parts = [l?.max_bytes !== undefined && byteSize(l.max_bytes), l?.max_objects !== undefined && files(l.max_objects)].filter(Boolean);
  return parts.length ? `At most ${parts.join(" and ")}` : "No limit of its own";
}

// What holds for a partner: its own numbers, and where it has none the rule's.
export function partnerLimitWords(own?: PartnerStorageLimit, rule?: PartnerStorageLimit): string {
  const rest = {
    max_bytes: own?.max_bytes === undefined ? rule?.max_bytes : undefined,
    max_objects: own?.max_objects === undefined ? rule?.max_objects : undefined,
  };
  if (rest.max_bytes === undefined && rest.max_objects === undefined) return limitWords(own);
  const words = limitWords(rest);
  if (own?.max_bytes === undefined && own?.max_objects === undefined) return `${words}, by the rule for every partner`;
  return `${limitWords(own)}, and by the rule for every partner ${words.replace("At most", "at most")}`;
}

export function ruleWords(rule?: PartnerStorageLimit): string {
  return rule?.max_bytes === undefined && rule?.max_objects === undefined ? "No limit" : limitWords(rule);
}

export function tenantWords(p: PartnerStoragePage): string {
  const stored = p.tenant.stored_bytes === undefined ? "The server has not counted yet what your organization stores." : `Your organization stores ${useWords(p.tenant)}.`;
  const limit = { max_bytes: p.tenant_max_bytes, max_objects: p.tenant_max_objects };
  return `${stored} ${limit.max_bytes === undefined && limit.max_objects === undefined ? "The server sets it no limit of its own." : `${limitWords(limit)}, as the server’s operator decided.`}`;
}

export const units: [string, number][] = [["GiB", 2 ** 30], ["MiB", 2 ** 20], ["TiB", 2 ** 40], ["bytes", 1]];

// A limit as somebody would type it: in the largest unit that keeps it exact.
export function sizeInput(n?: number): { amount: string; unit: string } {
  if (n === undefined) return { amount: "", unit: "GiB" };
  const [name, size] = [...units].sort((a, b) => b[1] - a[1]).find(([, size]) => n % size === 0) as [string, number];
  return { amount: String(n / size), unit: name };
}

// What the form asks for, or null if it cannot be read. An empty field takes
// that limit away.
export function limitCommand(revision: number, amount: string, unit: string, objects: string): PartnerStorageCommand | null {
  const command: PartnerStorageCommand = { expected_revision: revision },
    size = units.find(([name]) => name === unit)?.[1];
  if (amount.trim()) {
    const n = /^\d+(\.\d+)?$/.test(amount.trim()) && size ? Math.floor(Number(amount.trim()) * size) : 0;
    if (!count(n, 1)) return null;
    command.max_bytes = n;
  }
  if (objects.trim()) {
    const n = /^\d+$/.test(objects.trim()) ? Number(objects.trim()) : 0;
    if (!count(n, 1)) return null;
    command.max_objects = n;
  }
  return command;
}
