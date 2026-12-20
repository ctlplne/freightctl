import { uuid } from "./types";
import { bad, count, exact, id, oneOf, text, when } from "./package-types";
import { asMailDomains, asShareMail, type ShareMail } from "./share-types";

// Temporary guest accounts. An account manager delegates folders to a
// regular account, the inviter. The inviter invites a guest into one of those
// folders with list, read and/or write and an expiry. The guest redeems a
// single-use invitation (link secret plus passcode) and receives its own
// credential once. Decoders accept only the exact server shapes.
export const guestPermissions = ["list", "read", "write"] as const;
export type GuestPermission = (typeof guestPermissions)[number];
export const guestStatuses = ["invited", "active", "expired", "suspended", "revoked"] as const;
export const guestStates = ["invited", "active", "revoked"] as const;
export const guestOperations = ["invite", "redeem", "revoke"] as const;
export const invitationStatuses = ["pending", "expired", "redeemed", "locked", "withdrawn"] as const;
export const invitationStates = ["pending", "redeemed", "locked", "withdrawn"] as const;
export const maxGuestFolders = 8;
export const maxGuestDays = 30;
export const maxGuestsPerInviter = 50;

export interface GuestDelegationInput {
  inviter_id: string;
  folders: string[];
  permissions: GuestPermission[];
  max_days: number;
  max_guests: number;
}
export interface GuestDelegation extends GuestDelegationInput {
  state: "active" | "withdrawn";
  granted_by: string;
  revision: number;
  open_guests: number;
}
export interface GuestInput {
  label: string;
  namespace_root: string;
  permissions: GuestPermission[];
  expires_in_seconds: number;
  invitation_expires_in_seconds: number;
  mail_to?: string;
}
export interface GuestInvitation {
  id: string;
  purpose: "invite" | "recover";
  state: (typeof invitationStates)[number];
  status: (typeof invitationStatuses)[number];
  passcode_failures: number;
  created_at: string;
  expires_at: string;
  // freightctl's own email of the link, shown to the inviter.
  mail?: ShareMail;
}
export interface Guest {
  id: string;
  inviter_id: string;
  label: string;
  namespace_root: string;
  permissions: GuestPermission[];
  created_at: string;
  expires_at: string;
  state: (typeof guestStates)[number];
  status: (typeof guestStatuses)[number];
  revision: number;
  last_operation: (typeof guestOperations)[number];
  invitations: GuestInvitation[];
}
export interface GuestIssue {
  guest: Guest;
  invitation: GuestInvitation;
  link_secret?: string;
  passcode?: string;
  replayed: boolean;
}
export interface GuestOverview {
  delegation: GuestDelegation | null;
  account_manager: boolean;
  guests: Guest[];
  // The domains this server may email an invitation to; empty when none.
  mail_domains: string[];
}
export interface GuestCredential {
  account_id: string;
  tenant_id: string;
  partner_id: string;
  label: string;
  namespace_root: string;
  permissions: GuestPermission[];
  expires_at: string;
  purpose: "invite" | "recover";
  credential: string;
}
export interface InvitationFragment {
  tenant: string;
  partner: string;
  invitation: string;
  secret: string;
}

// A canonical virtual folder: absolute, no empty, "." or ".." segments, no
// trailing slash, no control characters. The server's rule is authoritative.
export function validFolder(path: string): boolean {
  if (path === "/") return true;
  if (!path.startsWith("/") || path.endsWith("/") || new TextEncoder().encode(path).length > 1024 || /[\u0000-\u001f\u007f\\]/.test(path)) return false;
  return path.slice(1).split("/").every((s) => s !== "" && s !== "." && s !== ".." && s !== ".freightctl");
}
export function folderWithin(path: string, root: string): boolean {
  return root === "/" || path === root || path.startsWith(root + "/");
}
function sortedPermissions(p: readonly string[]): boolean {
  return p.length >= 1 && p.length <= 3 && p.every((v, i) => (guestPermissions as readonly string[]).includes(v) && (i === 0 || p[i - 1]! < v));
}
export function validLabel(label: string): boolean {
  return label !== "" && label === label.trim() && [...label].length <= 128 && new TextEncoder().encode(label).length <= 128 && label.normalize("NFC") === label && !/[\u0000-\u001f\u007f-\u009f]/.test(label);
}
export function validDelegationInput(d: GuestDelegationInput): boolean {
  return uuid(d.inviter_id) && d.folders.length >= 1 && d.folders.length <= maxGuestFolders && new Set(d.folders).size === d.folders.length && d.folders.every(validFolder)
    && sortedPermissions(d.permissions) && Number.isSafeInteger(d.max_days) && d.max_days >= 1 && d.max_days <= maxGuestDays
    && Number.isSafeInteger(d.max_guests) && d.max_guests >= 1 && d.max_guests <= maxGuestsPerInviter;
}
export function validGuestInput(g: GuestInput, delegation?: GuestDelegation | null): boolean {
  const ok = validLabel(g.label) && validFolder(g.namespace_root) && sortedPermissions(g.permissions)
    && Number.isSafeInteger(g.expires_in_seconds) && g.expires_in_seconds >= 3600 && g.expires_in_seconds <= maxGuestDays * 86400
    && Number.isSafeInteger(g.invitation_expires_in_seconds) && g.invitation_expires_in_seconds >= 300 && g.invitation_expires_in_seconds <= 7 * 86400
    && g.invitation_expires_in_seconds <= g.expires_in_seconds;
  if (!ok || !delegation) return ok;
  return delegation.state === "active" && g.expires_in_seconds <= delegation.max_days * 86400 && g.permissions.every((p) => delegation.permissions.includes(p))
    && delegation.folders.some((f) => folderWithin(g.namespace_root, f));
}

function permissions(value: unknown): GuestPermission[] {
  if (!Array.isArray(value) || !sortedPermissions(value as string[])) bad();
  return value as GuestPermission[];
}
function folder(value: unknown): string {
  if (typeof value !== "string" || !validFolder(value)) bad();
  return value;
}

export function asDelegation(value: unknown, expected?: string): GuestDelegation {
  const o = exact(value, ["inviter_id", "folders", "permissions", "max_days", "max_guests", "state", "granted_by", "revision", "open_guests"]);
  if (!Array.isArray(o.folders) || o.folders.length < 1 || o.folders.length > maxGuestFolders) bad();
  const d: GuestDelegation = {
    inviter_id: id(o.inviter_id),
    folders: o.folders.map(folder),
    permissions: permissions(o.permissions),
    max_days: count(o.max_days, 1, maxGuestDays),
    max_guests: count(o.max_guests, 1, maxGuestsPerInviter),
    state: oneOf(o.state, ["active", "withdrawn"] as const),
    granted_by: id(o.granted_by),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    open_guests: count(o.open_guests, 0, 10000),
  };
  if (new Set(d.folders).size !== d.folders.length || (expected !== undefined && d.inviter_id !== expected)) bad();
  return d;
}

export function asInvitation(value: unknown): GuestInvitation {
  const o = exact(value, ["id", "purpose", "state", "status", "passcode_failures", "created_at", "expires_at"], ["mail"]);
  const i: GuestInvitation = {
    id: id(o.id),
    purpose: oneOf(o.purpose, ["invite", "recover"] as const),
    state: oneOf(o.state, invitationStates),
    status: oneOf(o.status, invitationStatuses),
    passcode_failures: count(o.passcode_failures, 0, 5),
    created_at: when(o.created_at),
    expires_at: when(o.expires_at),
  };
  if ((i.state === "locked") !== (i.passcode_failures === 5)) bad();
  if (i.status !== i.state && !(i.state === "pending" && i.status === "expired")) bad();
  if (o.mail !== undefined) {
    i.mail = asShareMail(o.mail);
    // A failed email withdrew the invitation; one not sent was never redeemed.
    if ((i.mail.state === "recalled" && i.state !== "withdrawn") || (i.mail.state !== "sent" && (i.state === "redeemed" || i.passcode_failures !== 0))) bad();
  }
  return i;
}

export function asGuest(value: unknown, expected?: string): Guest {
  const o = exact(value, ["id", "inviter_id", "label", "namespace_root", "permissions", "created_at", "expires_at", "state", "status", "revision", "last_operation", "invitations"]);
  if (!Array.isArray(o.invitations) || o.invitations.length > 20) bad();
  const g: Guest = {
    id: id(o.id),
    inviter_id: id(o.inviter_id),
    label: text(o.label, 128),
    namespace_root: folder(o.namespace_root),
    permissions: permissions(o.permissions),
    created_at: when(o.created_at),
    expires_at: when(o.expires_at),
    state: oneOf(o.state, guestStates),
    status: oneOf(o.status, guestStatuses),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    last_operation: oneOf(o.last_operation, guestOperations),
    invitations: o.invitations.map(asInvitation),
  };
  if ((expected !== undefined && g.id !== expected) || g.id === g.inviter_id) bad();
  const derived: Record<Guest["state"], Guest["status"][]> = { invited: ["invited", "expired", "suspended"], active: ["active", "expired", "suspended"], revoked: ["revoked"] };
  if (!derived[g.state].includes(g.status)) bad();
  if (g.invitations.filter((i) => i.state === "pending").length > 1) bad();
  return g;
}

export function asGuestIssue(value: unknown, guestID?: string): GuestIssue {
  const o = exact(value, ["guest", "invitation", "replayed"], ["link_secret", "passcode"]);
  if (typeof o.replayed !== "boolean") bad();
  const issue: GuestIssue = { guest: asGuest(o.guest, guestID), invitation: asInvitation(o.invitation), replayed: o.replayed };
  if (o.replayed !== (o.link_secret === undefined) || (o.link_secret === undefined) !== (o.passcode === undefined)) bad();
  if (o.link_secret !== undefined) {
    if (typeof o.link_secret !== "string" || !/^[0-9a-f]{64}$/.test(o.link_secret) || typeof o.passcode !== "string" || !/^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/.test(o.passcode)) bad();
    issue.link_secret = o.link_secret;
    issue.passcode = o.passcode;
  }
  return issue;
}

export function asGuestResult(value: unknown, expected: string): { guest: Guest; replayed: boolean } {
  const o = exact(value, ["guest", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { guest: asGuest(o.guest, expected), replayed: o.replayed };
}

export function asGuestOverview(value: unknown): GuestOverview {
  const o = exact(value, ["delegation", "account_manager", "guests"], ["mail_domains"]);
  if (typeof o.account_manager !== "boolean" || !Array.isArray(o.guests) || o.guests.length > 200) bad();
  return { delegation: o.delegation === null ? null : asDelegation(o.delegation), account_manager: o.account_manager, guests: o.guests.map((g) => asGuest(g)),
    mail_domains: asMailDomains(o.mail_domains) };
}

export function asDelegationResult(value: unknown, expected: string): { delegation: GuestDelegation; replayed: boolean } {
  const o = exact(value, ["delegation", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { delegation: asDelegation(o.delegation, expected), replayed: o.replayed };
}

export function asDelegationList(value: unknown): GuestDelegation[] {
  const o = exact(value, ["delegations", "limit"]);
  if (o.limit !== 200 || !Array.isArray(o.delegations) || o.delegations.length > 200) bad();
  return o.delegations.map((d) => asDelegation(d));
}

export function asGuestCredential(value: unknown, f: InvitationFragment): GuestCredential {
  const o = exact(value, ["account_id", "tenant_id", "partner_id", "label", "namespace_root", "permissions", "expires_at", "purpose", "credential"]);
  const c: GuestCredential = {
    account_id: id(o.account_id),
    tenant_id: id(o.tenant_id),
    partner_id: id(o.partner_id),
    label: text(o.label, 128),
    namespace_root: folder(o.namespace_root),
    permissions: permissions(o.permissions),
    expires_at: when(o.expires_at),
    purpose: oneOf(o.purpose, ["invite", "recover"] as const),
    credential: "",
  };
  if (typeof o.credential !== "string" || !/^[0-9a-f]{64}$/.test(o.credential)) bad();
  if (c.tenant_id !== f.tenant || c.partner_id !== f.partner) bad();
  c.credential = o.credential;
  return c;
}

// The invitation lives in the URL fragment, which browsers never send to a
// server: #invite=<tenant>/<partner>/<invitation>/<secret>.
export function parseInvitationFragment(hash: string): InvitationFragment | null {
  const m = /^#invite=([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f]{64})$/.exec(hash);
  if (!m || !uuid(m[1]!) || !uuid(m[2]!) || !uuid(m[3]!)) return null;
  return { tenant: m[1]!, partner: m[2]!, invitation: m[3]!, secret: m[4]! };
}
export function invitationLink(origin: string, f: InvitationFragment): string {
  return `${origin}/#invite=${f.tenant}/${f.partner}/${f.invitation}/${f.secret}`;
}
