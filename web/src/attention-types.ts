import { ApiError, object, uuid } from "./types";
import { instant } from "./audit-history-types";

export const attentionKinds = [
  "credential_expiry",
  "report_schedule_overdue",
  "report_windows_missed",
  "delivery_attention",
  "held_files",
  "collection_missing",
  "arrival_missing",
  "partner_certificate_expiry",
  "guest_registration_requests",
  "accounts_stopping",
  "stop_notices_failed",
  "storage_near_limit",
] as const;
export type AttentionKind = (typeof attentionKinds)[number];
export interface AttentionItem {
  resource_id: string;
  label?: string;
  at: string;
  detail: string;
}
export interface AttentionSection {
  kind: AttentionKind;
  visible: boolean;
  items: AttentionItem[];
  truncated: boolean;
}
export interface Attention {
  observed_at: string;
  horizon_seconds: number;
  sections: AttentionSection[];
}
function bad(): never {
  throw new ApiError("invalid_server_response", 502);
}
function exact(value: unknown, required: string[], optional: string[] = []) {
  let o: Record<string, unknown>;
  try {
    o = object(value);
  } catch {
    bad();
  }
  if (required.some((k) => !Object.hasOwn(o, k)) || Object.keys(o).some((k) => !required.includes(k) && !optional.includes(k))) bad();
  return o;
}
function at(value: unknown): string {
  try {
    return instant(value);
  } catch {
    return bad();
  }
}
// Each kind appears exactly once and in server order; a hidden section must
// carry no items, so "not shown to you" can never look like "nothing to do".
export function asAttention(value: unknown, horizon: number): Attention {
  const o = exact(value, ["observed_at", "horizon_seconds", "sections"]);
  if (o.horizon_seconds !== horizon || !Array.isArray(o.sections) || o.sections.length !== attentionKinds.length) bad();
  const sections = o.sections.map((raw, i) => {
    const s = exact(raw, ["kind", "visible", "items", "truncated"]);
    if (s.kind !== attentionKinds[i] || typeof s.visible !== "boolean" || typeof s.truncated !== "boolean" ||
      !Array.isArray(s.items) || s.items.length > 20 || (!s.visible && (s.items.length > 0 || s.truncated))) bad();
    const items = s.items.map((rawItem) => {
      const item = exact(rawItem, ["resource_id", "at", "detail"], ["label"]);
      if (typeof item.resource_id !== "string" || !uuid(item.resource_id) || typeof item.detail !== "string" ||
        !/^[a-z_]{1,32}(:[a-z_]{1,64}| after [0-9]{1,10} (?:attempt|probe)\(s\)(?:: [a-z0-9_]{1,80})?|)$|^missed [0-9]{1,10} window\(s\)$|^(?:near_limit: [0-9]{2} percent|full: all) of the (?:bytes|files) the (?:tenant|partner) may store$/.test(item.detail) || (item.label !== undefined && (typeof item.label !== "string" || item.label === "" || new TextEncoder().encode(item.label).length > 128 || /\p{Cc}/u.test(item.label)))) bad();
      return { resource_id: item.resource_id, at: at(item.at), detail: item.detail, ...(item.label ? { label: item.label as string } : {}) };
    });
    return { kind: attentionKinds[i]!, visible: s.visible, items, truncated: s.truncated };
  });
  return { observed_at: at(o.observed_at), horizon_seconds: horizon, sections };
}
