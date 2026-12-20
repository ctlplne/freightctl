import { uuid } from "./types";
import { bad, count, exact, id, oneOf, text, when } from "./package-types";
import { plausibleEmail, validFormText } from "./form-types";
import { asGuest, asInvitation, folderWithin, guestPermissions, maxGuestDays, validFolder, validLabel, type Guest, type GuestDelegation, type GuestInvitation, type GuestPermission } from "./guest-types";

// Self-service guest sign-up. An inviter with a guest delegation publishes a
// sign-up form for one delegated folder. Anyone with its link asks for access
// and keeps a claim. The inviter approves (inviting exactly that person as a
// guest whose invitation link secret is the claim, and getting a passcode to
// send another way) or declines. Decoders accept only the exact server shapes.
export const registrationFormStates = ["open", "closed"] as const;
export const registrationFormStatuses = ["open", "full", "expired", "unavailable", "closed"] as const;
export const registrationRequestStates = ["pending", "approved", "declined"] as const;
export const registrationRequestStatuses = ["pending", "expired", "approved", "declined"] as const;
export const maxRegistrationRequests = 200;
export const maxRegistrationFormDays = 30;
export const registrationMessageMax = 2000;

export interface RegistrationFormInput {
  label: string;
  namespace_root: string;
  permissions: GuestPermission[];
  guest_expires_in_seconds: number;
  expires_in_seconds: number;
  max_requests: number;
}
export interface RegistrationForm {
  id: string;
  inviter_id: string;
  label: string;
  namespace_root: string;
  permissions: GuestPermission[];
  guest_expires_in_seconds: number;
  created_at: string;
  expires_at: string;
  max_requests: number;
  requests: number;
  pending_requests: number;
  state: (typeof registrationFormStates)[number];
  status: (typeof registrationFormStatuses)[number];
  revision: number;
  last_operation: "publish" | "request" | "close";
}
export interface RegistrationFormIssue {
  form: RegistrationForm;
  link_secret?: string;
  replayed: boolean;
}
export interface RegistrationRequest {
  id: string;
  form_id: string;
  form_label: string;
  inviter_id: string;
  ordinal: number;
  name: string;
  email: string;
  organization: string;
  message: string;
  created_at: string;
  expires_at: string;
  state: (typeof registrationRequestStates)[number];
  status: (typeof registrationRequestStatuses)[number];
  decided_by: string | null;
  decided_at: string | null;
  guest_id: string | null;
  invitation_id: string | null;
  revision: number;
}
export interface RegistrationOverview {
  account_manager: boolean;
  inviter: boolean;
  forms: RegistrationForm[];
  requests: RegistrationRequest[];
}
export interface RegistrationApproval {
  request: RegistrationRequest;
  guest: Guest;
  invitation: GuestInvitation;
  passcode?: string;
  replayed: boolean;
}
export interface PublicRegistrationForm {
  id: string;
  label: string;
  permissions: GuestPermission[];
  guest_expires_in_seconds: number;
  expires_at: string;
  // The proof of work's leading zero bits the form asks for now: 16, more
  // under load, at most 22 (internal/store SignupProofBits).
  proof_bits: number;
}
export interface RegistrationInput {
  name: string;
  email: string;
  organization: string;
  message: string;
}
export interface RegistrationClaim {
  request_id: string;
  form_id: string;
  created_at: string;
  expires_at: string;
  replayed: boolean;
  claim?: string;
}
export interface RegistrationStatus {
  request_id: string;
  state: (typeof registrationRequestStates)[number];
  status: (typeof registrationRequestStatuses)[number];
  created_at: string;
  expires_at: string;
  invitation: { id: string; status: "pending" | "expired" | "redeemed" | "locked" | "withdrawn"; expires_at: string } | null;
}
export interface RegistrationFragment {
  tenant: string;
  partner: string;
  form: string;
  secret: string;
}
export interface RequestFragment {
  tenant: string;
  partner: string;
  request: string;
  claim: string;
}

const hex64 = /^[0-9a-f]{64}$/;
const passcodePattern = /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/;
function sortedPermissions(p: readonly string[]): boolean {
  return p.length >= 1 && p.length <= 3 && p.every((v, i) => (guestPermissions as readonly string[]).includes(v) && (i === 0 || p[i - 1]! < v));
}
function permissions(value: unknown): GuestPermission[] {
  if (!Array.isArray(value) || !sortedPermissions(value as string[])) bad();
  return value as GuestPermission[];
}
function folder(value: unknown): string {
  if (typeof value !== "string" || !validFolder(value)) bad();
  return value;
}
function seconds(value: unknown): number {
  return count(value, 3600, maxGuestDays * 86400);
}
// Text a stranger typed: decoded exactly, and refused if it could read
// differently from what it is.
function typed(value: unknown, max: number, lines = false, empty = false): string {
  if (typeof value !== "string" || (!empty && value === "") || !validFormText(value, max, lines)) bad();
  return value;
}
function optionalID(value: unknown): string | null {
  return value === null ? null : id(value);
}

// The person's own details, checked the way the server checks them; the
// server's rule is authoritative.
export function validRegistrationInput(r: RegistrationInput): boolean {
  return validLabel(r.name) && validFormText(r.name, 128) && plausibleEmail(r.email) && validFormText(r.email, 254)
    && r.organization.trim() === r.organization && validFormText(r.organization, 128) && validFormText(r.message, registrationMessageMax, true);
}
export function validRegistrationFormInput(f: RegistrationFormInput, delegation?: GuestDelegation | null): boolean {
  const ok = validLabel(f.label) && validFormText(f.label, 128) && validFolder(f.namespace_root) && sortedPermissions(f.permissions)
    && Number.isSafeInteger(f.guest_expires_in_seconds) && f.guest_expires_in_seconds >= 3600 && f.guest_expires_in_seconds <= maxGuestDays * 86400
    && Number.isSafeInteger(f.expires_in_seconds) && f.expires_in_seconds >= 3600 && f.expires_in_seconds <= maxRegistrationFormDays * 86400
    && Number.isSafeInteger(f.max_requests) && f.max_requests >= 1 && f.max_requests <= maxRegistrationRequests;
  if (!ok || !delegation) return ok;
  return delegation.state === "active" && f.guest_expires_in_seconds <= delegation.max_days * 86400 && f.permissions.every((p) => delegation.permissions.includes(p))
    && delegation.folders.some((d) => folderWithin(f.namespace_root, d));
}

export function asRegistrationForm(value: unknown, expected?: string): RegistrationForm {
  const o = exact(value, ["id", "inviter_id", "label", "namespace_root", "permissions", "guest_expires_in_seconds", "created_at", "expires_at", "max_requests", "requests",
    "pending_requests", "state", "status", "revision", "last_operation"]);
  const f: RegistrationForm = {
    id: id(o.id),
    inviter_id: id(o.inviter_id),
    label: text(o.label, 128),
    namespace_root: folder(o.namespace_root),
    permissions: permissions(o.permissions),
    guest_expires_in_seconds: seconds(o.guest_expires_in_seconds),
    created_at: when(o.created_at),
    expires_at: when(o.expires_at),
    max_requests: count(o.max_requests, 1, maxRegistrationRequests),
    requests: count(o.requests, 0, maxRegistrationRequests),
    pending_requests: count(o.pending_requests, 0, maxRegistrationRequests),
    state: oneOf(o.state, registrationFormStates),
    status: oneOf(o.status, registrationFormStatuses),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    last_operation: oneOf(o.last_operation, ["publish", "request", "close"] as const),
  };
  if (f.requests > f.max_requests || f.pending_requests > f.requests || (f.state === "closed") !== (f.status === "closed") || (expected !== undefined && f.id !== expected)) bad();
  return f;
}

export function asRegistrationFormIssue(value: unknown): RegistrationFormIssue {
  const o = exact(value, ["form", "replayed"], ["link_secret"]);
  if (typeof o.replayed !== "boolean" || o.replayed !== (o.link_secret === undefined)) bad();
  const issue: RegistrationFormIssue = { form: asRegistrationForm(o.form), replayed: o.replayed };
  if (o.link_secret !== undefined) {
    if (typeof o.link_secret !== "string" || !hex64.test(o.link_secret)) bad();
    issue.link_secret = o.link_secret;
  }
  return issue;
}

export function asRegistrationFormResult(value: unknown, expected: string): { form: RegistrationForm; replayed: boolean } {
  const o = exact(value, ["form", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { form: asRegistrationForm(o.form, expected), replayed: o.replayed };
}

export function asRegistrationRequest(value: unknown, expected?: string): RegistrationRequest {
  const o = exact(value, ["id", "form_id", "form_label", "inviter_id", "ordinal", "name", "email", "organization", "message", "created_at", "expires_at", "state", "status",
    "decided_by", "decided_at", "guest_id", "invitation_id", "revision"]);
  const r: RegistrationRequest = {
    id: id(o.id),
    form_id: id(o.form_id),
    form_label: text(o.form_label, 128),
    inviter_id: id(o.inviter_id),
    ordinal: count(o.ordinal, 1, maxRegistrationRequests),
    name: typed(o.name, 128),
    email: typed(o.email, 254),
    organization: typed(o.organization, 128, false, true),
    message: typed(o.message, registrationMessageMax, true, true),
    created_at: when(o.created_at),
    expires_at: when(o.expires_at),
    state: oneOf(o.state, registrationRequestStates),
    status: oneOf(o.status, registrationRequestStatuses),
    decided_by: optionalID(o.decided_by),
    decided_at: o.decided_at === null ? null : when(o.decided_at),
    guest_id: optionalID(o.guest_id),
    invitation_id: optionalID(o.invitation_id),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
  };
  if ((r.state === "pending") !== (r.decided_by === null) || (r.decided_by === null) !== (r.decided_at === null)
    || (r.state === "approved") !== (r.guest_id !== null) || (r.guest_id === null) !== (r.invitation_id === null)
    || (r.status !== r.state && !(r.state === "pending" && r.status === "expired")) || (expected !== undefined && r.id !== expected)) bad();
  return r;
}

export function asRegistrationOverview(value: unknown): RegistrationOverview {
  const o = exact(value, ["account_manager", "inviter", "forms", "requests"]);
  if (typeof o.account_manager !== "boolean" || typeof o.inviter !== "boolean" || !Array.isArray(o.forms) || o.forms.length > 100 || !Array.isArray(o.requests) || o.requests.length > 200) bad();
  return { account_manager: o.account_manager, inviter: o.inviter, forms: o.forms.map((f) => asRegistrationForm(f)), requests: o.requests.map((r) => asRegistrationRequest(r)) };
}

export function asRegistrationApproval(value: unknown, expected: string): RegistrationApproval {
  const o = exact(value, ["request", "guest", "invitation", "replayed"], ["passcode"]);
  if (typeof o.replayed !== "boolean" || o.replayed !== (o.passcode === undefined)) bad();
  const a: RegistrationApproval = { request: asRegistrationRequest(o.request, expected), guest: asGuest(o.guest), invitation: asInvitation(o.invitation), replayed: o.replayed };
  if (a.request.state !== "approved" || a.request.guest_id !== a.guest.id || a.request.invitation_id !== a.invitation.id || a.guest.label !== a.request.name) bad();
  if (o.passcode !== undefined) {
    if (typeof o.passcode !== "string" || !passcodePattern.test(o.passcode)) bad();
    a.passcode = o.passcode;
  }
  return a;
}

export function asRegistrationRequestResult(value: unknown, expected: string): { request: RegistrationRequest; replayed: boolean } {
  const o = exact(value, ["request", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { request: asRegistrationRequest(o.request, expected), replayed: o.replayed };
}

export function asPublicRegistrationForm(value: unknown, expected: string): PublicRegistrationForm {
  const o = exact(value, ["id", "label", "permissions", "guest_expires_in_seconds", "expires_at", "proof_bits"]);
  const f: PublicRegistrationForm = {
    id: id(o.id),
    label: text(o.label, 128),
    permissions: permissions(o.permissions),
    guest_expires_in_seconds: seconds(o.guest_expires_in_seconds),
    expires_at: when(o.expires_at),
    proof_bits: count(o.proof_bits, 16, 22),
  };
  if (f.id !== expected) bad();
  return f;
}

export function asRegistrationClaim(value: unknown, form: string): RegistrationClaim {
  const o = exact(value, ["request_id", "form_id", "created_at", "expires_at", "replayed"], ["claim"]);
  if (typeof o.replayed !== "boolean" || o.replayed !== (o.claim === undefined)) bad();
  const c: RegistrationClaim = { request_id: id(o.request_id), form_id: id(o.form_id), created_at: when(o.created_at), expires_at: when(o.expires_at), replayed: o.replayed };
  if (c.form_id !== form) bad();
  if (o.claim !== undefined) {
    if (typeof o.claim !== "string" || !hex64.test(o.claim)) bad();
    c.claim = o.claim;
  }
  return c;
}

export function asRegistrationStatus(value: unknown, expected: string): RegistrationStatus {
  const o = exact(value, ["request_id", "state", "status", "created_at", "expires_at", "invitation"]);
  const s: RegistrationStatus = {
    request_id: id(o.request_id),
    state: oneOf(o.state, registrationRequestStates),
    status: oneOf(o.status, registrationRequestStatuses),
    created_at: when(o.created_at),
    expires_at: when(o.expires_at),
    invitation: null,
  };
  if (o.invitation !== null) {
    const i = exact(o.invitation, ["id", "status", "expires_at"]);
    s.invitation = { id: id(i.id), status: oneOf(i.status, ["pending", "expired", "redeemed", "locked", "withdrawn"] as const), expires_at: when(i.expires_at) };
  }
  if (s.request_id !== expected || (s.state === "approved") !== (s.invitation !== null) || (s.status !== s.state && !(s.state === "pending" && s.status === "expired"))) bad();
  return s;
}

// The form and the request live in the URL fragment, which browsers never
// send to a server: #register=<tenant>/<partner>/<form>/<secret> and
// #request=<tenant>/<partner>/<request>/<claim>.
export function parseRegistrationFragment(hash: string): RegistrationFragment | null {
  const m = /^#register=([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f]{64})$/.exec(hash);
  if (!m || !uuid(m[1]!) || !uuid(m[2]!) || !uuid(m[3]!)) return null;
  return { tenant: m[1]!, partner: m[2]!, form: m[3]!, secret: m[4]! };
}
export function registrationLink(origin: string, f: RegistrationFragment): string {
  return `${origin}/#register=${f.tenant}/${f.partner}/${f.form}/${f.secret}`;
}
export function parseRequestFragment(hash: string): RequestFragment | null {
  const m = /^#request=([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f]{64})$/.exec(hash);
  if (!m || !uuid(m[1]!) || !uuid(m[2]!) || !uuid(m[3]!)) return null;
  return { tenant: m[1]!, partner: m[2]!, request: m[3]!, claim: m[4]! };
}
export function requestLink(origin: string, f: RequestFragment): string {
  return `${origin}/#request=${f.tenant}/${f.partner}/${f.request}/${f.claim}`;
}
