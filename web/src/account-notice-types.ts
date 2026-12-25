import { ApiError, object } from "./types";

// Stop notices (docs/account-inactivity.md): where an account's notice goes,
// and whether the partner mails notices before the unused-accounts rule
// stops an account.
export interface AccountNotice {
  account_id: string;
  address?: string;
  revision: number;
}
export interface NoticeRelay {
  address: string;
  server_name: string;
  ca_reference: string;
  ca_sha256: string;
  starttls: boolean;
  user: string;
  password_reference: string;
  password_sha256: string;
  from: string;
  to: string;
}
export interface NoticeSettings {
  lead_days: number | null;
  mail?: NoticeRelay;
  mail_sha256?: string;
  revision: number;
}

const bad = (): never => {
  throw new ApiError("invalid_server_response", 502);
};
const uuid = (v: unknown) => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const count = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
function exact(v: unknown, keys: string[], optional: string[] = []): Record<string, unknown> {
  const o = object(v);
  if (keys.some((k) => !(k in o)) || Object.keys(o).some((k) => !keys.includes(k) && !optional.includes(k))) bad();
  return o;
}

export function asAccountNotice(v: unknown): AccountNotice {
  const o = exact(v, ["account_id", "revision"], ["address"]);
  if (!uuid(o.account_id) || !count(o.revision) || ("address" in o && (typeof o.address !== "string" || o.address.length > 254 || o.address === ""))) bad();
  return o as unknown as AccountNotice;
}
export function asAccountNoticeResult(v: unknown): { notice: AccountNotice; replayed: boolean } {
  const o = exact(v, ["notice", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { notice: asAccountNotice(o.notice), replayed: o.replayed as boolean };
}

function asRelay(v: unknown): NoticeRelay {
  const keys = ["address", "server_name", "ca_reference", "ca_sha256", "starttls", "user", "password_reference", "password_sha256", "from", "to"];
  const o = exact(v, keys);
  if (keys.some((k) => (k === "starttls" ? typeof o[k] !== "boolean" : typeof o[k] !== "string" || (o[k] as string).length > 1024))) bad();
  return o as unknown as NoticeRelay;
}
export function asNoticeSettings(v: unknown): NoticeSettings {
  const o = exact(v, ["lead_days", "revision"], ["mail", "mail_sha256"]);
  const on = o.lead_days !== null;
  if (!count(o.revision) || (on && (!Number.isSafeInteger(o.lead_days) || (o.lead_days as number) < 1 || (o.lead_days as number) > 30)) || on !== "mail" in o || on !== "mail_sha256" in o ||
    ("mail_sha256" in o && !/^[0-9a-f]{64}$/.test(String(o.mail_sha256))))
    bad();
  return { ...(o as unknown as NoticeSettings), ...(on ? { mail: asRelay(o.mail) } : {}) };
}
export function asNoticeSettingsResult(v: unknown): { settings: NoticeSettings; replayed: boolean } {
  const o = exact(v, ["settings", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { settings: asNoticeSettings(o.settings), replayed: o.replayed as boolean };
}

// The relay as the form holds it, before it is sent.
export interface RelayForm {
  address: string;
  serverName: string;
  caReference: string;
  caSHA256: string;
  starttls: boolean;
  user: string;
  passwordReference: string;
  passwordSHA256: string;
  from: string;
}
export const emptyRelay: RelayForm = { address: "", serverName: "", caReference: "", caSHA256: "", starttls: false, user: "", passwordReference: "", passwordSHA256: "", from: "" };

// The request POST …/account-notice-settings takes: lead days and the relay
// (pins in lower case, password fields only with a user, no recipient) to
// turn notices on, or both null to turn them off.
export function noticeSettingsRequest(leadDays: number | null, relay: RelayForm | null, expectedRevision: number): Record<string, unknown> {
  if (leadDays === null || relay === null) return { lead_days: null, mail: null, expected_revision: expectedRevision };
  const user = relay.user.trim();
  return {
    lead_days: leadDays,
    expected_revision: expectedRevision,
    mail: {
      address: relay.address.trim(),
      server_name: relay.serverName.trim(),
      ca_reference: relay.caReference.trim(),
      ca_sha256: relay.caSHA256.trim().toLowerCase(),
      starttls: relay.starttls,
      user,
      password_reference: user ? relay.passwordReference.trim() : "",
      password_sha256: user ? relay.passwordSHA256.trim().toLowerCase() : "",
      from: relay.from.trim(),
      to: "",
    },
  };
}

// One stop notice as account managers see it (GET …/account-stop-notices).
export interface StopNotice {
  notice_id: string;
  account_id: string;
  label: string;
  stops_at: string;
  queued_at: string;
  state: "queued" | "sent" | "failed" | "superseded";
  attempts: number;
  next_attempt_at?: string;
  last_status?: number;
  last_error?: (typeof noticeErrors)[number];
}
// internal/store StopNoticeErrors
const noticeErrors = ["relay_refused", "relay_unanswered", "network_not_allowed", "relay_name_unknown"] as const;
const instant = (v: unknown) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(v) && !Number.isNaN(Date.parse(v));
function asStopNotice(v: unknown): StopNotice {
  const o = exact(v, ["notice_id", "account_id", "label", "stops_at", "queued_at", "state", "attempts"], ["next_attempt_at", "last_status", "last_error"]);
  if (
    !uuid(o.notice_id) ||
    !uuid(o.account_id) ||
    typeof o.label !== "string" ||
    o.label.length > 128 ||
    !instant(o.stops_at) ||
    !instant(o.queued_at) ||
    !["queued", "sent", "failed", "superseded"].includes(o.state as string) ||
    !count(o.attempts) ||
    (o.attempts as number) > 8 ||
    ("next_attempt_at" in o) !== (o.state === "queued") ||
    ("next_attempt_at" in o && !instant(o.next_attempt_at)) ||
    ("last_status" in o && (!Number.isSafeInteger(o.last_status) || (o.last_status as number) < 100 || (o.last_status as number) > 599)) ||
    ("last_error" in o && !(noticeErrors as readonly unknown[]).includes(o.last_error))
  )
    bad();
  return o as unknown as StopNotice;
}
export function asStopNoticePage(v: unknown): { notices: StopNotice[]; next?: string } {
  const o = exact(v, ["notices"], ["next"]);
  if (!Array.isArray(o.notices) || o.notices.length > 100 || ("next" in o && !uuid(o.next))) bad();
  return { notices: (o.notices as unknown[]).map(asStopNotice), ...("next" in o ? { next: o.next as string } : {}) };
}

// To the minute in UTC, whatever offset the answer used.
const minute = (iso: string) => new Date(iso).toISOString().slice(0, 16).replace("T", " ") + " UTC";

const unanswered = (n: StopNotice) =>
  n.last_error === "network_not_allowed"
    ? "this installation may not connect to the relay's address"
    : n.last_error === "relay_name_unknown"
      ? "the relay's name has no address"
      : "the relay did not answer";

// What happened to one notice, in words a manager can act on.
export function stopNoticeWords(n: StopNotice): string {
  switch (n.state) {
    case "sent":
      return `Sent: the relay accepted it${n.last_status ? ` (${n.last_status})` : ""}.`;
    case "failed":
      return n.last_error === "relay_refused"
        ? `Not delivered: the relay refused it${n.last_status ? ` (${n.last_status})` : ""}. Check the account's notice address.`
        : `Not delivered: ${unanswered(n)} after 8 tries. Check the relay with your operator.`;
    case "superseded":
      return "Not sent: the account was used since, its address changed, or it can no longer sign in.";
    default:
      return n.attempts === 0
        ? "Waiting to be mailed."
        : `Trying again at ${minute(n.next_attempt_at ?? "")}: ${unanswered(n)} (attempt ${n.attempts} of 8).`;
  }
}
