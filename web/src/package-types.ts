import { ApiError, object, uuid } from "./types";
import { instant } from "./audit-history-types";
import { asMailDomains, asShareMail, retrievalStates, validMailAddress, validRecipient, validShareFileName, type ShareMail, type ShareRetrieval } from "./share-types";

// Guest packages. A package is a sealed box for someone without an account:
// 1 to 32 exact file revisions, a named approver who must approve the exact
// list before the link works, an expiry, a per-file download limit and a
// passcode sent by another channel. Decoders accept only the exact server
// shapes.
export const packageStatuses = ["awaiting_approval", "available", "expired", "used_up", "rejected", "locked", "recalled"] as const;
export type PackageStatus = (typeof packageStatuses)[number];
export const packageStates = ["pending", "active", "rejected", "locked", "recalled"] as const;
export const packageOperations = ["propose", "approve", "reject", "retrieve", "fail", "recall"] as const;
export const maxPackageMembers = 32;

export interface PackageFile {
  file_id: string;
  file_name: string;
}
export interface PackageInput {
  recipient: string;
  reviewer_id: string;
  // A second, different approver: required when the partner's rule needs
  // two approvers, and then both must approve.
  second_reviewer_id?: string;
  expires_in_seconds: number;
  max_downloads: number;
  files: PackageFile[];
  mail_to?: string;
}
export interface PackageListAnswer {
  packages: GuestPackage[];
  // The domains this server may email a package link to; empty when none.
  mail_domains: string[];
}
export interface PackageMember {
  ordinal: number;
  file_id: string;
  file_sha256: string;
  file_size: number;
  file_name: string;
  downloads: number;
  completed_retrievals: number;
}
export interface PackageRetrieval extends ShareRetrieval {
  member: number;
}
export interface GuestPackage {
  id: string;
  role: "sender" | "reviewer";
  sender_id: string;
  reviewer_id: string;
  // A two-approver package names a second approver; the first of the two
  // to approve is recorded, and the package opens when the other approves.
  second_reviewer_id?: string;
  approvals_required: 1 | 2;
  first_approver_id?: string;
  first_approved_at?: string;
  recipient: string;
  manifest_sha256: string;
  member_count: number;
  total_size: number;
  max_downloads: number;
  downloads: number;
  passcode_failures: number;
  created_at: string;
  expires_at: string;
  decided_at?: string;
  state: (typeof packageStates)[number];
  status: PackageStatus;
  revision: number;
  last_operation: (typeof packageOperations)[number];
  members?: PackageMember[];
  retrievals?: PackageRetrieval[];
  // freightctl's own email of the link, shown to the sender.
  mail?: ShareMail;
}
export interface PackageIssue {
  package: GuestPackage;
  link_secret?: string;
  passcode?: string;
  replayed: boolean;
}
export interface PackageResult {
  package: GuestPackage;
  replayed: boolean;
}
export interface PackageContentsMember {
  ordinal: number;
  file_name: string;
  file_size: number;
  file_sha256: string;
  downloads_remaining: number;
}
export interface PackageContents {
  recipient: string;
  expires_at: string;
  members: PackageContentsMember[];
}
export interface PackageAdmission {
  retrieval_id: string;
  download: string;
  ticket_seconds: number;
  member: PackageContentsMember;
}
export interface PackageFragment {
  tenant: string;
  partner: string;
  package: string;
  secret: string;
}

export function bad(): never {
  throw new ApiError("invalid_server_response", 502);
}
export function exact(value: unknown, required: string[], optional: string[] = []) {
  let o: Record<string, unknown>;
  try {
    o = object(value);
  } catch {
    bad();
  }
  if (required.some((k) => !Object.hasOwn(o, k)) || Object.keys(o).some((k) => !required.includes(k) && !optional.includes(k))) bad();
  return o;
}
export function id(value: unknown): string {
  if (typeof value !== "string" || !uuid(value)) bad();
  return value;
}
export function count(value: unknown, minimum: number, maximum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum || value > maximum) bad();
  return value;
}
export function text(value: unknown, maximum: number): string {
  if (typeof value !== "string" || value === "" || [...value].length > maximum || /[\u0000-\u001f\u007f]/.test(value)) bad();
  return value;
}
export function when(value: unknown): string {
  try {
    return instant(value);
  } catch {
    bad();
  }
}
export function oneOf<T extends string>(value: unknown, allowed: readonly T[]): T {
  if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) bad();
  return value as T;
}
function sha(value: unknown): string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) bad();
  return value;
}

export function validPackageInput(input: PackageInput): boolean {
  const names = new Set(input.files.map((f) => f.file_name)),
    files = new Set(input.files.map((f) => f.file_id.toLowerCase()));
  return validRecipient(input.recipient) && uuid(input.reviewer_id) && Number.isSafeInteger(input.max_downloads) && input.max_downloads >= 1 && input.max_downloads <= 20
    && Number.isSafeInteger(input.expires_in_seconds) && input.expires_in_seconds >= 300 && input.expires_in_seconds <= 30 * 86400
    && input.files.length >= 1 && input.files.length <= maxPackageMembers && names.size === input.files.length && files.size === input.files.length
    && input.files.every((f) => uuid(f.file_id) && validShareFileName(f.file_name))
    && (input.mail_to === undefined || validMailAddress(input.mail_to))
    && (input.second_reviewer_id === undefined || (uuid(input.second_reviewer_id) && input.second_reviewer_id.toLowerCase() !== input.reviewer_id.toLowerCase()));
}

function asMember(value: unknown, max: number): PackageMember {
  const o = exact(value, ["ordinal", "file_id", "file_sha256", "file_size", "file_name", "downloads", "completed_retrievals"]);
  const m: PackageMember = {
    ordinal: count(o.ordinal, 1, maxPackageMembers),
    file_id: id(o.file_id),
    file_sha256: sha(o.file_sha256),
    file_size: count(o.file_size, 0, Number.MAX_SAFE_INTEGER),
    file_name: text(o.file_name, 255),
    downloads: count(o.downloads, 0, max),
    completed_retrievals: 0,
  };
  m.completed_retrievals = count(o.completed_retrievals, 0, m.downloads);
  if (!validShareFileName(m.file_name)) bad();
  return m;
}

function asRetrieval(value: unknown, members: PackageMember[] | undefined, count_: number): PackageRetrieval {
  const o = exact(value, ["id", "member", "ordinal", "state", "bytes_sent", "admitted_at"], ["started_at", "finished_at", "resumes", "bytes_total"]);
  const member = count(o.member, 1, count_);
  const size = members?.find((m) => m.ordinal === member)?.file_size;
  if (size === undefined) bad();
  const r: PackageRetrieval = { id: id(o.id), member, ordinal: count(o.ordinal, 1, 20), state: oneOf(o.state, retrievalStates), bytes_sent: count(o.bytes_sent, 0, size), admitted_at: when(o.admitted_at) };
  // Like a share link's, a resumed member download streams at most the
  // member plus half of it (at most 256 MiB) across its attempts, and never
  // fewer bytes than it has sent.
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

export function asPackage(value: unknown, expected?: string): GuestPackage {
  const o = exact(value, ["id", "role", "sender_id", "reviewer_id", "approvals_required", "recipient", "manifest_sha256", "member_count", "total_size", "max_downloads", "downloads", "passcode_failures", "created_at", "expires_at", "state", "status", "revision", "last_operation"],
    ["decided_at", "members", "retrievals", "mail", "second_reviewer_id", "first_approver_id", "first_approved_at"]);
  const p: GuestPackage = {
    id: id(o.id),
    role: oneOf(o.role, ["sender", "reviewer"] as const),
    sender_id: id(o.sender_id),
    reviewer_id: id(o.reviewer_id),
    approvals_required: count(o.approvals_required, 1, 2) as 1 | 2,
    recipient: text(o.recipient, 200),
    manifest_sha256: sha(o.manifest_sha256),
    member_count: count(o.member_count, 1, maxPackageMembers),
    total_size: count(o.total_size, 0, Number.MAX_SAFE_INTEGER),
    max_downloads: count(o.max_downloads, 1, 20),
    downloads: 0,
    passcode_failures: count(o.passcode_failures, 0, 5),
    created_at: when(o.created_at),
    expires_at: when(o.expires_at),
    state: oneOf(o.state, packageStates),
    status: oneOf(o.status, packageStatuses),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    last_operation: oneOf(o.last_operation, packageOperations),
  };
  p.downloads = count(o.downloads, 0, p.max_downloads * p.member_count);
  if (o.decided_at !== undefined) p.decided_at = when(o.decided_at);
  if ((expected !== undefined && p.id !== expected) || p.sender_id === p.reviewer_id) bad();
  // Two approvers: the second is named, differs from the sender and the
  // first, and only one of the two can have signed first.
  if (o.second_reviewer_id !== undefined) p.second_reviewer_id = id(o.second_reviewer_id);
  if (o.first_approver_id !== undefined) p.first_approver_id = id(o.first_approver_id);
  if (o.first_approved_at !== undefined) p.first_approved_at = when(o.first_approved_at);
  if ((p.approvals_required === 2) !== (p.second_reviewer_id !== undefined) || [p.sender_id, p.reviewer_id].includes(p.second_reviewer_id ?? "")) bad();
  if ((p.first_approver_id === undefined) !== (p.first_approved_at === undefined)
    || (p.first_approver_id !== undefined && (p.approvals_required !== 2 || ![p.reviewer_id, p.second_reviewer_id].includes(p.first_approver_id)))) bad();
  if ((p.state === "locked") !== (p.passcode_failures === 5)) bad();
  if (p.state === "pending" ? p.decided_at !== undefined || p.downloads !== 0 : ["active", "rejected", "locked"].includes(p.state) && p.decided_at === undefined) bad();
  const derived: Record<(typeof packageStates)[number], PackageStatus[]> = {
    pending: ["awaiting_approval", "expired"],
    active: ["available", "expired", "used_up"],
    rejected: ["rejected"],
    locked: ["locked"],
    recalled: ["recalled"],
  };
  if (!derived[p.state].includes(p.status)) bad();
  if (o.members !== undefined) {
    if (!Array.isArray(o.members) || o.members.length !== p.member_count) bad();
    p.members = o.members.map((m) => asMember(m, p.max_downloads));
    if (p.members.some((m, i) => m.ordinal !== i + 1) || new Set(p.members.map((m) => m.file_name)).size !== p.members.length) bad();
    if (p.members.reduce((sum, m) => sum + m.file_size, 0) !== p.total_size) bad();
  }
  if (o.retrievals !== undefined) {
    if (!Array.isArray(o.retrievals) || o.retrievals.length > p.downloads) bad();
    p.retrievals = o.retrievals.map((r) => asRetrieval(r, p.members, p.member_count));
  }
  if (o.mail !== undefined) {
    p.mail = asShareMail(o.mail);
    // A failed email recalled the package; one not sent was never opened.
    if (p.role !== "sender" || (p.mail.state === "recalled" && p.state !== "recalled") || (p.mail.state !== "sent" && p.downloads !== 0)) bad();
  }
  return p;
}

export function asPackageIssue(value: unknown, input?: PackageInput): PackageIssue {
  const o = exact(value, ["package", "replayed"], ["link_secret", "passcode"]);
  if (typeof o.replayed !== "boolean") bad();
  const issue: PackageIssue = { package: asPackage(o.package), replayed: o.replayed };
  if (o.replayed !== (o.link_secret === undefined) || (o.link_secret === undefined) !== (o.passcode === undefined)) bad();
  if (o.link_secret !== undefined) {
    if (typeof o.link_secret !== "string" || !/^[0-9a-f]{64}$/.test(o.link_secret) || typeof o.passcode !== "string" || !/^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/.test(o.passcode)) bad();
    issue.link_secret = o.link_secret;
    issue.passcode = o.passcode;
  }
  if (input && (input.mail_to === undefined ? issue.package.mail !== undefined : issue.package.mail?.address !== input.mail_to)) bad();
  if (input) {
    const p = issue.package;
    if (p.role !== "sender" || p.recipient !== input.recipient || p.reviewer_id !== input.reviewer_id.toLowerCase() || p.max_downloads !== input.max_downloads || p.member_count !== input.files.length
      || p.second_reviewer_id !== input.second_reviewer_id?.toLowerCase()) bad();
    if (p.members && p.members.some((m, i) => m.file_name !== input.files[i]!.file_name || m.file_id !== input.files[i]!.file_id.toLowerCase())) bad();
  }
  return issue;
}

export function asPackageResult(value: unknown, expected: string): PackageResult {
  const o = exact(value, ["package", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { package: asPackage(o.package, expected), replayed: o.replayed };
}

// The partner's approval rule: how many different approvers each package
// needs, set by an account manager. Revision 0 means it was never set and
// one approver is needed.
export interface PackageApprovalRule {
  revision: number;
  approvers: 1 | 2;
}
export function asPackageApprovalRule(value: unknown): PackageApprovalRule {
  const o = exact(value, ["revision", "approvers"]);
  return { revision: count(o.revision, 0, Number.MAX_SAFE_INTEGER), approvers: count(o.approvers, 1, 2) as 1 | 2 };
}
export function asPackageApprovalRuleResult(value: unknown, expected: number, approvers: number): { rule: PackageApprovalRule; replayed: boolean } {
  const o = exact(value, ["policy", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  const rule = asPackageApprovalRule(o.policy);
  if (rule.revision !== expected + 1 || rule.approvers !== approvers) bad();
  return { rule, replayed: o.replayed };
}

// Where a package stands with its approvers, in words, for the person
// looking at it (me is their account ID).
export function approvalWords(p: GuestPackage, me: string): string {
  if (p.approvals_required === 1 || p.state !== "pending") return "";
  if (p.first_approver_id === undefined) return "needs both approvers";
  return p.first_approver_id === me ? "you approved; waiting for the other approver" : "one of two approved; waiting for the other approver";
}

// The colleagues a sender could name as approver, by account label (an
// account without a label is shown by its ID). The server applies the same
// rule when the package is proposed; this list only saves typing an ID.
export interface PackageApprover {
  account_id: string;
  label: string;
}
export interface PackageApproverList {
  approvers: PackageApprover[];
  truncated: boolean;
}
export function asPackageApprovers(value: unknown, self: string): PackageApproverList {
  const o = exact(value, ["approvers", "truncated"]);
  if (!Array.isArray(o.approvers) || o.approvers.length > 200 || typeof o.truncated !== "boolean") bad();
  const approvers = o.approvers.map((v): PackageApprover => {
    const a = exact(v, ["account_id", "label"]);
    if (typeof a.label !== "string" || [...a.label].length > 128 || /[\u0000-\u001f\u007f]/.test(a.label)) bad();
    return { account_id: id(a.account_id), label: a.label };
  });
  if (approvers.some((a) => a.account_id === self) || new Set(approvers.map((a) => a.account_id)).size !== approvers.length) bad();
  return { approvers, truncated: o.truncated };
}

export function asPackageList(value: unknown): PackageListAnswer {
  const o = exact(value, ["packages", "limit"], ["mail_domains"]);
  if (o.limit !== 100 || !Array.isArray(o.packages) || o.packages.length > 100) bad();
  return { packages: o.packages.map((p) => asPackage(p)), mail_domains: asMailDomains(o.mail_domains) };
}

function asContentsMember(value: unknown): PackageContentsMember {
  const o = exact(value, ["ordinal", "file_name", "file_size", "file_sha256", "downloads_remaining"]);
  const m: PackageContentsMember = {
    ordinal: count(o.ordinal, 1, maxPackageMembers),
    file_name: text(o.file_name, 255),
    file_size: count(o.file_size, 0, Number.MAX_SAFE_INTEGER),
    file_sha256: sha(o.file_sha256),
    downloads_remaining: count(o.downloads_remaining, 0, 20),
  };
  if (!validShareFileName(m.file_name)) bad();
  return m;
}

export function asPackageContents(value: unknown): PackageContents {
  const o = exact(value, ["recipient", "expires_at", "members"]);
  if (!Array.isArray(o.members) || o.members.length < 1 || o.members.length > maxPackageMembers) bad();
  const c: PackageContents = { recipient: text(o.recipient, 200), expires_at: when(o.expires_at), members: o.members.map(asContentsMember) };
  if (c.members.some((m, i) => m.ordinal !== i + 1) || new Set(c.members.map((m) => m.file_name)).size !== c.members.length) bad();
  return c;
}

export function asPackageAdmission(value: unknown, f: PackageFragment, member: number): PackageAdmission {
  const o = exact(value, ["retrieval_id", "download", "ticket_seconds", "member"]);
  const a: PackageAdmission = { retrieval_id: id(o.retrieval_id), download: "", ticket_seconds: count(o.ticket_seconds, 1, 300), member: asContentsMember(o.member) };
  if (a.member.ordinal !== member) bad();
  // The download path must be exactly this package's ticket, never elsewhere.
  if (o.download !== `/v1/shared/${f.tenant}/${f.partner}/packages/${f.package}/retrievals/${a.retrieval_id}`) bad();
  a.download = o.download;
  return a;
}

// The link lives in the URL fragment, which browsers never send to a server
// or put in a Referer header: #package=<tenant>/<partner>/<package>/<secret>.
export function parsePackageFragment(hash: string): PackageFragment | null {
  const m = /^#package=([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f]{64})$/.exec(hash);
  if (!m || !uuid(m[1]!) || !uuid(m[2]!) || !uuid(m[3]!)) return null;
  return { tenant: m[1]!, partner: m[2]!, package: m[3]!, secret: m[4]! };
}
export function packageLink(origin: string, f: PackageFragment): string {
  return `${origin}/#package=${f.tenant}/${f.partner}/${f.package}/${f.secret}`;
}
