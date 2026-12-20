import { ApiError, object, uuid } from "./types";
import { instant } from "./audit-history-types";

// Share links. A link is a locker key for someone without an account: one
// exact file revision, a download limit, an expiry, and a passcode sent by
// another channel. Decoders accept only the exact server shapes.
export const shareStatuses = ["available", "expired", "used_up", "locked", "recalled"] as const;
export type ShareStatus = (typeof shareStatuses)[number];
export const retrievalStates = ["admitted", "started", "completed", "interrupted"] as const;
export interface ShareRetrieval {
  id: string;
  ordinal: number;
  state: (typeof retrievalStates)[number];
  bytes_sent: number;
  // An interrupted attempt continued from where it stopped: how often, and
  // every byte streamed by every attempt (bytes resent after a break count
  // again). Both are present only once a retrieval was resumed.
  resumes?: number;
  bytes_total?: number;
  admitted_at: string;
  started_at?: string;
  finished_at?: string;
}
export interface Share {
  id: string;
  file_id: string;
  file_sha256: string;
  file_size: number;
  file_name: string;
  recipient: string;
  max_downloads: number;
  downloads: number;
  passcode_failures: number;
  created_at: string;
  expires_at: string;
  state: "active" | "locked" | "recalled";
  status: ShareStatus;
  revision: number;
  last_operation: "issue" | "retrieve" | "fail" | "recall";
  completed_retrievals: number;
  retrievals?: ShareRetrieval[];
  mail?: ShareMail;
}
// freightctl's own email of the link: "sending" until the relay takes it
// (the link stays shut until then), "sent", or "recalled" when the relay
// refused it or did not answer and the link was recalled.
export interface ShareMail {
  address: string;
  state: "sending" | "sent" | "recalled";
  outcome?: string;
}
export interface ShareListAnswer {
  shares: Share[];
  // The domains this server may email a link to; empty when it does not.
  mail_domains: string[];
}
export interface ShareIssue {
  share: Share;
  link_secret?: string;
  passcode?: string;
  replayed: boolean;
}
export interface ShareResult {
  share: Share;
  replayed: boolean;
}
export interface ShareAdmission {
  retrieval_id: string;
  download: string;
  ticket_seconds: number;
  file_name: string;
  file_size: number;
  file_sha256: string;
  downloads_remaining: number;
}
export interface ShareInput {
  file_id: string;
  file_name: string;
  recipient: string;
  expires_in_seconds: number;
  max_downloads: number;
  mail_to?: string;
}
// The server's own rule for an address freightctl may email a link to: a
// plain address with a lower-case domain, at most 200 characters.
const mailAddress = /^[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+)*@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const mailDomainPattern = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
export function validMailAddress(v: string): boolean {
  return v.length >= 3 && v.length <= 200 && mailAddress.test(v);
}
export function mailDomain(v: string): string {
  return v.slice(v.lastIndexOf("@") + 1);
}
export interface ShareFragment {
  tenant: string;
  partner: string;
  share: string;
  secret: string;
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
function id(value: unknown): string {
  if (typeof value !== "string" || !uuid(value)) bad();
  return value;
}
function count(value: unknown, minimum: number, maximum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum || value > maximum) bad();
  return value;
}
function text(value: unknown, maximum: number): string {
  if (typeof value !== "string" || value === "" || [...value].length > maximum || /[\u0000-\u001f\u007f]/.test(value)) bad();
  return value;
}
function when(value: unknown): string {
  try {
    return instant(value);
  } catch {
    bad();
  }
}
function oneOf<T extends string>(value: unknown, allowed: readonly T[]): T {
  if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) bad();
  return value as T;
}
const digest = /^[0-9a-f]{64}$/;

export function validShareFileName(name: string): boolean {
  return name !== "" && name !== "." && name !== ".." && [...name].length <= 255 && !/[/\\\u0000-\u001f\u007f]/.test(name);
}
export function validRecipient(name: string): boolean {
  return name !== "" && name.trim() === name && [...name].length <= 200 && !/[\u0000-\u001f\u007f]/.test(name);
}
// Ten Crockford base32 characters; case, spaces and the dash do not matter.
export function validPasscode(code: string): boolean {
  return /^[0-9A-HJKMNP-TV-Z]{10}$/i.test(code.replace(/[- ]/g, "").replace(/[oO]/g, "0").replace(/[iIlL]/g, "1"));
}

function asRetrieval(value: unknown, size: number): ShareRetrieval {
  const o = exact(value, ["id", "ordinal", "state", "bytes_sent", "admitted_at"], ["started_at", "finished_at", "resumes", "bytes_total"]);
  const r: ShareRetrieval = { id: id(o.id), ordinal: count(o.ordinal, 1, 20), state: oneOf(o.state, retrievalStates), bytes_sent: count(o.bytes_sent, 0, size), admitted_at: when(o.admitted_at) };
  // A resumed retrieval streams at most the file plus half of it (at most
  // 256 MiB) across its attempts, and never fewer bytes than it has sent.
  if ((o.resumes === undefined) !== (o.bytes_total === undefined)) bad();
  if (o.resumes !== undefined) {
    r.resumes = count(o.resumes, 1, 8);
    r.bytes_total = count(o.bytes_total, r.bytes_sent, size + Math.min(256 * 1024 * 1024, Math.floor(size / 2)));
  }
  if (o.started_at !== undefined) r.started_at = when(o.started_at);
  if (o.finished_at !== undefined) r.finished_at = when(o.finished_at);
  const finished = r.state === "completed" || r.state === "interrupted";
  if ((r.state === "admitted") !== (r.started_at === undefined) || finished !== (r.finished_at !== undefined)) bad();
  if ((r.state === "completed") !== (finished && r.bytes_sent === size)) bad();
  if (r.resumes === undefined && r.state === "started" && r.bytes_sent !== 0) bad();
  return r;
}

export function asShare(value: unknown, expected?: string): Share {
  const o = exact(value, ["id", "file_id", "file_sha256", "file_size", "file_name", "recipient", "max_downloads", "downloads", "passcode_failures", "created_at", "expires_at", "state", "status", "revision", "last_operation", "completed_retrievals"], ["retrievals", "mail"]);
  if (typeof o.file_sha256 !== "string" || !digest.test(o.file_sha256)) bad();
  const s: Share = {
    id: id(o.id),
    file_id: id(o.file_id),
    file_sha256: o.file_sha256,
    file_size: count(o.file_size, 0, Number.MAX_SAFE_INTEGER),
    file_name: text(o.file_name, 255),
    recipient: text(o.recipient, 200),
    max_downloads: count(o.max_downloads, 1, 20),
    downloads: 0,
    passcode_failures: count(o.passcode_failures, 0, 5),
    created_at: when(o.created_at),
    expires_at: when(o.expires_at),
    state: oneOf(o.state, ["active", "locked", "recalled"] as const),
    status: oneOf(o.status, shareStatuses),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    last_operation: oneOf(o.last_operation, ["issue", "retrieve", "fail", "recall"] as const),
    completed_retrievals: 0,
  };
  s.downloads = count(o.downloads, 0, s.max_downloads);
  s.completed_retrievals = count(o.completed_retrievals, 0, s.downloads);
  if (!validShareFileName(s.file_name) || (expected !== undefined && s.id !== expected)) bad();
  if ((s.state === "locked") !== (s.passcode_failures === 5)) bad();
  if (s.state !== "active" ? s.status !== s.state : s.status === "locked" || s.status === "recalled") bad();
  if (o.retrievals !== undefined) {
    if (!Array.isArray(o.retrievals) || o.retrievals.length > s.downloads) bad();
    s.retrievals = o.retrievals.map((r) => asRetrieval(r, s.file_size));
    if (s.retrievals.some((r, i) => r.ordinal !== i + 1)) bad();
  }
  if (o.mail !== undefined) {
    s.mail = asShareMail(o.mail);
    // A link whose email failed was recalled first; one not sent was never used.
    if ((s.mail.state === "recalled" && s.state !== "recalled") || (s.mail.state !== "sent" && s.downloads !== 0)) bad();
  }
  return s;
}

export function asShareMail(value: unknown): ShareMail {
  const o = exact(value, ["address", "state"], ["outcome"]);
  if (typeof o.address !== "string" || !validMailAddress(o.address)) bad();
  const m: ShareMail = { address: o.address, state: oneOf(o.state, ["sending", "sent", "recalled"] as const) };
  if (o.outcome !== undefined) m.outcome = text(o.outcome, 512);
  const fits = m.state === "sending" ? m.outcome === undefined : m.state === "sent" ? /^250[ -]/.test(m.outcome ?? "") : ["relay_refused", "relay_unavailable", "relay_ambiguous"].includes(m.outcome ?? "");
  if (!fits) bad();
  return m;
}

export function asShareIssue(value: unknown, input?: ShareInput): ShareIssue {
  const o = exact(value, ["share", "replayed"], ["link_secret", "passcode"]);
  if (typeof o.replayed !== "boolean") bad();
  const issue: ShareIssue = { share: asShare(o.share), replayed: o.replayed };
  if (o.replayed !== (o.link_secret === undefined) || (o.link_secret === undefined) !== (o.passcode === undefined)) bad();
  if (o.link_secret !== undefined) {
    if (typeof o.link_secret !== "string" || !digest.test(o.link_secret) || typeof o.passcode !== "string" || !/^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/.test(o.passcode)) bad();
    issue.link_secret = o.link_secret;
    issue.passcode = o.passcode;
  }
  if (input && (input.mail_to === undefined ? issue.share.mail !== undefined : issue.share.mail?.address !== input.mail_to)) bad();
  if (input && (issue.share.file_id !== input.file_id || issue.share.file_name !== input.file_name || issue.share.recipient !== input.recipient || issue.share.max_downloads !== input.max_downloads)) bad();
  return issue;
}

export function asShareResult(value: unknown, expected: string): ShareResult {
  const o = exact(value, ["share", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { share: asShare(o.share, expected), replayed: o.replayed };
}

export function asShareList(value: unknown): ShareListAnswer {
  const o = exact(value, ["shares", "limit"], ["mail_domains"]);
  if (o.limit !== 100 || !Array.isArray(o.shares) || o.shares.length > 100) bad();
  return { shares: o.shares.map((s) => asShare(s)), mail_domains: asMailDomains(o.mail_domains) };
}

// The domains a server may email links to: absent means none; present means
// one to 64 distinct lower-case domains.
export function asMailDomains(value: unknown): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length === 0 || value.length > 64
    || value.some((d, i) => typeof d !== "string" || d.length > 253 || !mailDomainPattern.test(d) || value.indexOf(d) !== i)) bad();
  return value as string[];
}

export function asShareAdmission(value: unknown, f: ShareFragment): ShareAdmission {
  const o = exact(value, ["retrieval_id", "download", "ticket_seconds", "file_name", "file_size", "file_sha256", "downloads_remaining"]);
  if (typeof o.file_sha256 !== "string" || !digest.test(o.file_sha256)) bad();
  const a: ShareAdmission = {
    retrieval_id: id(o.retrieval_id),
    download: "",
    ticket_seconds: count(o.ticket_seconds, 1, 300),
    file_name: text(o.file_name, 255),
    file_size: count(o.file_size, 0, Number.MAX_SAFE_INTEGER),
    file_sha256: o.file_sha256,
    downloads_remaining: count(o.downloads_remaining, 0, 19),
  };
  // The download path must be exactly this link's ticket, never elsewhere.
  if (o.download !== `/v1/shared/${f.tenant}/${f.partner}/${f.share}/retrievals/${a.retrieval_id}`) bad();
  a.download = o.download;
  return a;
}

// The link lives in the URL fragment, which browsers never send to a server
// or put in a Referer header: #share=<tenant>/<partner>/<share>/<secret>.
export function parseShareFragment(hash: string): ShareFragment | null {
  const m = /^#share=([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f]{64})$/.exec(hash);
  if (!m || !uuid(m[1]!) || !uuid(m[2]!) || !uuid(m[3]!)) return null;
  return { tenant: m[1]!, partner: m[2]!, share: m[3]!, secret: m[4]! };
}
export function shareLink(origin: string, f: ShareFragment): string {
  return `${origin}/#share=${f.tenant}/${f.partner}/${f.share}/${f.secret}`;
}
