import { ApiError, uuid } from "./types";
import { bad, count, exact, id, oneOf, when } from "./package-types";
import { validFolder } from "./guest-types";
import { asMailDomains, asShareMail, validMailAddress, type ShareMail } from "./share-types";

// Secure forms. An owner publishes questions, an inbox folder, file limits
// and an approved workflow version; someone without an account answers
// through a link and sends one file. Each submission goes received (answers
// checked, file declared) -> accepted (exact bytes stored, in the inbox or
// held by intake checks until released to it) -> started (one run of the
// approved workflow). The server is authoritative;
// these checks only stop a request that would certainly be refused, and the
// decoders accept only the exact server shapes.
export const formKinds = ["text", "paragraph", "email", "number", "date", "choice", "checkbox"] as const;
export type FormKind = (typeof formKinds)[number];
export const formStatuses = ["open", "full", "expired", "closed"] as const;
export const submissionStates = ["received", "accepted", "started"] as const;
// Why an accepted submission's file is not in the inbox yet: the state of the
// intake check that holds it. A release ends that and starts the workflow.
export const submissionChecks = ["held", "running", "passed", "rejected", "failed"] as const;
export type SubmissionCheck = (typeof submissionChecks)[number];
export const maxFormFields = 24;
export const maxFormOptions = 32;
export const maxFormSubmissions = 10000;
export const maxFormDays = 90;
export const maxFormBytes = 10 * 1024 * 1024 * 1024;
// The browser hashes files in a worker that reads at most 1 GiB.
export const maxBrowserFormBytes = 1073741824;

export interface FormField {
  id: string;
  label: string;
  kind: FormKind;
  required: boolean;
  max_length?: number;
  options?: string[];
}
export interface FormWorkflow {
  id: string;
  version: number;
  hash: string;
}
export interface FormInput {
  title: string;
  instructions: string;
  fields: FormField[];
  inbox: string;
  max_bytes: number;
  extensions: string[];
  workflow: FormWorkflow;
  max_submissions: number;
  expires_in_seconds: number;
  passcode_required?: boolean;
  // freightctl emails the link to this address; the form opens once the
  // mail server has taken the email.
  mail_to?: string;
}
export interface FormListAnswer {
  forms: Form[];
  // The domains this server may email a form link to; empty when none.
  mail_domains: string[];
}
export interface Submission {
  id: string;
  form_id: string;
  ordinal: number;
  answers: Record<string, string | boolean>;
  file_name: string;
  file_size: number;
  file_sha256: string;
  file_id?: string;
  run_id?: string;
  state: (typeof submissionStates)[number];
  received_at: string;
  accepted_at?: string;
  started_at?: string;
  file_check?: SubmissionCheck;
}
export interface Form {
  id: string;
  title: string;
  instructions: string;
  fields: FormField[];
  inbox: string;
  max_bytes: number;
  extensions: string[];
  workflow: FormWorkflow;
  max_submissions: number;
  submissions: number;
  created_at: string;
  expires_at: string;
  state: "active" | "closed";
  status: (typeof formStatuses)[number];
  revision: number;
  last_operation: "publish" | "submit" | "close" | "fail";
  recent_submissions?: Submission[];
  // A passcode form: wrong passcodes in a row, and when a lock ends.
  passcode_required?: boolean;
  passcode_failures?: number;
  locked_until?: string;
  // freightctl's own email of the link, shown only to the owner.
  mail?: ShareMail;
}
export interface FormIssue {
  form: Form;
  link_secret?: string;
  passcode?: string;
  replayed: boolean;
}
export interface FormResult {
  form: Form;
  replayed: boolean;
}
export interface FormSubmissionPage {
  form: Form;
  submissions: Submission[];
  next_after: number;
}
export interface PublicForm {
  id: string;
  title: string;
  instructions: string;
  fields: FormField[];
  max_bytes: number;
  extensions: string[];
  expires_at: string;
  passcode_required?: boolean;
}
export interface SubmissionReceipt {
  id: string;
  ordinal: number;
  state: "received" | "accepted" | "started";
  file_name: string;
  file_size: number;
  file_sha256: string;
  received_at: string;
  replayed: boolean;
}
export interface FormSubmissionResult {
  id: string;
  ordinal: number;
  state: "accepted" | "started";
  file_name: string;
  file_size: number;
  file_sha256: string;
}
export interface FormWorkflowChoice extends FormWorkflow {
  name: string;
}
export interface FormFragment {
  tenant: string;
  partner: string;
  form: string;
  secret: string;
}

const fieldID = /^[a-z][a-z0-9_]{0,31}$/;
const extensionPattern = /^\.[a-z0-9]{1,10}$/;
const numberPattern = /^-?(0|[1-9][0-9]{0,14})(\.[0-9]{1,6})?$/;
const sha = /^[0-9a-f]{64}$/;

// Text a person reads must look like what it is: no control characters (a
// newline only where lines are allowed), no bidirectional overrides or
// isolates that reorder what you see, no byte-order mark, and NFC form.
export function validFormText(s: string, max: number, lines = false): boolean {
  if ([...s].length > max || s.normalize("NFC") !== s) return false;
  if (/[‪-‮⁦-⁩﻿]/.test(s)) return false;
  return !(lines ? /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/ : /[\u0000-\u001f\u007f-\u009f]/).test(s);
}
const trimmed = (s: string) => s !== "" && s.trim() === s;

export function validFormField(f: FormField): boolean {
  if (!fieldID.test(f.id) || !trimmed(f.label) || !validFormText(f.label, 120) || !(formKinds as readonly string[]).includes(f.kind)) return false;
  switch (f.kind) {
    case "text":
      return f.options === undefined && (f.max_length === undefined || (Number.isSafeInteger(f.max_length) && f.max_length >= 1 && f.max_length <= 500));
    case "paragraph":
      return f.options === undefined && (f.max_length === undefined || (Number.isSafeInteger(f.max_length) && f.max_length >= 1 && f.max_length <= 5000));
    case "choice":
      return f.max_length === undefined && Array.isArray(f.options) && f.options.length >= 2 && f.options.length <= maxFormOptions
        && new Set(f.options).size === f.options.length && f.options.every((o) => trimmed(o) && validFormText(o, 120));
    default:
      return f.max_length === undefined && f.options === undefined;
  }
}

// A question's ID comes from its label: lowercase letters, digits and
// underscores, starting with a letter, unique within the form.
export function fieldIDFor(label: string, taken: readonly string[]): string {
  let base = label.normalize("NFKD").replace(/\p{M}+/gu, "").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 28);
  if (!/^[a-z]/.test(base)) base = ("q_" + base).slice(0, 28).replace(/_+$/, "");
  if (base === "q" || base === "") base = "question";
  let candidate = base;
  for (let n = 2; taken.includes(candidate); n++) candidate = `${base}_${n}`;
  return candidate;
}

export function normalizeExtensions(list: string): string[] | null {
  const out = [...new Set(list.split(/[\s,]+/).filter((e) => e !== "").map((e) => (e.startsWith(".") ? e : "." + e).toLowerCase()))].sort();
  return out.length >= 1 && out.length <= 16 && out.every((e) => extensionPattern.test(e)) ? out : null;
}

export function validFormInput(i: FormInput): boolean {
  return trimmed(i.title) && validFormText(i.title, 120) && validFormText(i.instructions, 2000, true)
    && i.fields.length <= maxFormFields && new Set(i.fields.map((f) => f.id)).size === i.fields.length && i.fields.every(validFormField)
    && validFolder(i.inbox) && i.inbox !== "/"
    && Number.isSafeInteger(i.max_bytes) && i.max_bytes >= 1 && i.max_bytes <= maxFormBytes
    && i.extensions.length >= 1 && i.extensions.length <= 16 && i.extensions.every((e, n) => extensionPattern.test(e) && (n === 0 || i.extensions[n - 1]! < e))
    && uuid(i.workflow.id) && Number.isSafeInteger(i.workflow.version) && i.workflow.version >= 1 && sha.test(i.workflow.hash)
    && Number.isSafeInteger(i.max_submissions) && i.max_submissions >= 1 && i.max_submissions <= maxFormSubmissions
    && Number.isSafeInteger(i.expires_in_seconds) && i.expires_in_seconds >= 3600 && i.expires_in_seconds <= maxFormDays * 86400
    && (i.mail_to === undefined || validMailAddress(i.mail_to));
}

function realDate(s: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(s + "T00:00:00Z");
  return Number.isFinite(d.getTime()) && d.toISOString().slice(0, 10) === s;
}
export function plausibleEmail(s: string): boolean {
  const at = s.indexOf("@");
  return s.length <= 254 && at > 0 && at === s.lastIndexOf("@") && s.slice(at).includes(".") && !/[\s"(),:;<>[\]\\]/.test(s) && !s.endsWith(".");
}

// The answer to one question, or undefined when it is left empty. A value
// that would certainly be refused returns null.
export function answerFor(f: FormField, value: string | boolean): string | boolean | undefined | null {
  if (f.kind === "checkbox") {
    if (typeof value !== "boolean") return null;
    return value ? true : f.required ? null : false;
  }
  if (typeof value !== "string") return null;
  if (value === "") return f.required ? null : undefined;
  switch (f.kind) {
    case "text":
      return value.trim() === value && validFormText(value, f.max_length ?? 200) ? value : null;
    case "paragraph":
      return validFormText(value, f.max_length ?? 2000, true) ? value : null;
    case "email":
      return plausibleEmail(value) && validFormText(value, 254) ? value : null;
    case "number":
      return numberPattern.test(value) && value !== "-0" ? value : null;
    case "date":
      return realDate(value) ? value : null;
    case "choice":
      return (f.options ?? []).includes(value) ? value : null;
  }
  return null;
}

// Every answer at once: the object to send, or the IDs of questions that
// need attention.
export function collectAnswers(fields: readonly FormField[], values: Record<string, string | boolean>): { answers: Record<string, string | boolean> } | { problems: string[] } {
  const answers: Record<string, string | boolean> = {};
  const problems: string[] = [];
  for (const f of fields) {
    const v = answerFor(f, values[f.id] ?? (f.kind === "checkbox" ? false : ""));
    if (v === null) problems.push(f.id);
    else if (v !== undefined) answers[f.id] = v;
  }
  return problems.length ? { problems } : { answers };
}

export function validFormFileName(name: string, extensions: readonly string[]): boolean {
  if (name === "" || name === "." || name === ".." || [...name].length > 255 || /[/\\]/.test(name) || !validFormText(name, 255) || name.trim() !== name) return false;
  const lower = name.toLowerCase();
  return extensions.some((e) => lower.endsWith(e) && lower.length > e.length);
}

function shaValue(value: unknown): string {
  if (typeof value !== "string" || !sha.test(value)) bad();
  return value;
}
function formText(value: unknown, max: number, lines = false, empty = false): string {
  if (typeof value !== "string" || (!empty && value === "") || !validFormText(value, max, lines)) bad();
  return value;
}
function asField(value: unknown): FormField {
  const o = exact(value, ["id", "label", "kind", "required"], ["max_length", "options"]);
  if (typeof o.required !== "boolean") bad();
  const f: FormField = { id: typeof o.id === "string" ? o.id : bad(), label: formText(o.label, 120), kind: oneOf(o.kind, formKinds), required: o.required };
  if (o.max_length !== undefined) f.max_length = count(o.max_length, 1, 5000);
  if (o.options !== undefined) {
    if (!Array.isArray(o.options) || !o.options.every((x) => typeof x === "string")) bad();
    f.options = o.options as string[];
  }
  // The server fills in text and paragraph limits when it stores a form.
  if (!validFormField(f) || ((f.kind === "text" || f.kind === "paragraph") && f.max_length === undefined)) bad();
  return f;
}
function fields(value: unknown): FormField[] {
  if (!Array.isArray(value) || value.length > maxFormFields) bad();
  const out = value.map(asField);
  if (new Set(out.map((f) => f.id)).size !== out.length) bad();
  return out;
}
function extensions(value: unknown): string[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 16) bad();
  const out = value.map((e) => (typeof e === "string" && extensionPattern.test(e) ? e : bad()));
  if (!out.every((e, n) => n === 0 || out[n - 1]! < e)) bad();
  return out;
}
function size(value: unknown, max = maxFormBytes): number {
  return count(value, 0, max);
}

export function asSubmission(value: unknown, form?: string): Submission {
  const o = exact(value, ["id", "form_id", "ordinal", "answers", "file_name", "file_size", "file_sha256", "state", "received_at"], ["file_id", "run_id", "accepted_at", "started_at", "file_check"]);
  if (typeof o.answers !== "object" || o.answers === null || Array.isArray(o.answers)) bad();
  const answers: Record<string, string | boolean> = {};
  for (const [k, v] of Object.entries(o.answers as Record<string, unknown>)) {
    if (!fieldID.test(k) || (typeof v !== "string" && typeof v !== "boolean")) bad();
    answers[k] = v;
  }
  const s: Submission = {
    id: id(o.id),
    form_id: id(o.form_id),
    ordinal: count(o.ordinal, 1, maxFormSubmissions),
    answers,
    file_name: formText(o.file_name, 255),
    file_size: size(o.file_size),
    file_sha256: shaValue(o.file_sha256),
    state: oneOf(o.state, submissionStates),
    received_at: when(o.received_at),
  };
  if (o.file_id !== undefined) s.file_id = id(o.file_id);
  if (o.run_id !== undefined) s.run_id = id(o.run_id);
  if (o.accepted_at !== undefined) s.accepted_at = when(o.accepted_at);
  if (o.started_at !== undefined) s.started_at = when(o.started_at);
  if (o.file_check !== undefined) s.file_check = oneOf(o.file_check, submissionChecks);
  const accepted = s.state !== "received", started = s.state === "started";
  if ((s.file_id !== undefined) !== accepted || (s.accepted_at !== undefined) !== accepted || (s.run_id !== undefined) !== started || (s.started_at !== undefined) !== started) bad();
  if (s.file_check !== undefined && s.state !== "accepted") bad();
  if (form !== undefined && s.form_id !== form) bad();
  return s;
}

export function asForm(value: unknown, expected?: string): Form {
  const o = exact(value, ["id", "title", "instructions", "fields", "inbox", "max_bytes", "extensions", "workflow", "max_submissions", "submissions", "created_at", "expires_at", "state", "status", "revision", "last_operation"], ["recent_submissions", "passcode_required", "passcode_failures", "locked_until", "mail"]);
  const w = exact(o.workflow, ["id", "version", "hash"]);
  if (typeof o.inbox !== "string" || !validFolder(o.inbox) || o.inbox === "/") bad();
  const f: Form = {
    id: id(o.id),
    title: formText(o.title, 120),
    instructions: formText(o.instructions, 2000, true, true),
    fields: fields(o.fields),
    inbox: o.inbox,
    max_bytes: count(o.max_bytes, 1, maxFormBytes),
    extensions: extensions(o.extensions),
    workflow: { id: id(w.id), version: count(w.version, 1, Number.MAX_SAFE_INTEGER), hash: shaValue(w.hash) },
    max_submissions: count(o.max_submissions, 1, maxFormSubmissions),
    submissions: count(o.submissions, 0, maxFormSubmissions),
    created_at: when(o.created_at),
    expires_at: when(o.expires_at),
    state: oneOf(o.state, ["active", "closed"] as const),
    status: oneOf(o.status, formStatuses),
    revision: count(o.revision, 1, Number.MAX_SAFE_INTEGER),
    last_operation: oneOf(o.last_operation, ["publish", "submit", "close", "fail"] as const),
  };
  // Only a passcode form counts wrong passcodes; a lock needs five of them.
  if (o.passcode_required !== undefined) {
    if (o.passcode_required !== true) bad();
    f.passcode_required = true;
  }
  if (o.passcode_failures !== undefined) {
    if (!f.passcode_required) bad();
    f.passcode_failures = count(o.passcode_failures, 1, 5);
  }
  if (o.locked_until !== undefined) {
    if (f.passcode_failures !== 5) bad();
    f.locked_until = when(o.locked_until);
  }
  if (f.last_operation === "fail" && !f.passcode_required) bad();
  if (f.submissions > f.max_submissions || (f.state === "closed") !== (f.status === "closed") || (f.status === "full" && f.submissions < f.max_submissions)) bad();
  if (o.recent_submissions !== undefined) {
    if (!Array.isArray(o.recent_submissions) || o.recent_submissions.length > 50) bad();
    f.recent_submissions = o.recent_submissions.map((s) => asSubmission(s, f.id));
  }
  if (o.mail !== undefined) {
    f.mail = asShareMail(o.mail);
    // A failed email closed the form; one not yet sent was never answered
    // and never judged a passcode.
    if ((f.mail.state === "recalled" && f.state !== "closed") || (f.mail.state === "sending" && (f.submissions !== 0 || f.passcode_failures !== undefined))) bad();
  }
  if (expected !== undefined && f.id !== expected) bad();
  return f;
}

export function asFormIssue(value: unknown, input?: FormInput): FormIssue {
  const o = exact(value, ["form", "replayed"], ["link_secret", "passcode"]);
  if (typeof o.replayed !== "boolean" || o.replayed !== (o.link_secret === undefined)) bad();
  const issue: FormIssue = { form: asForm(o.form), replayed: o.replayed };
  if (o.link_secret !== undefined) issue.link_secret = shaValue(o.link_secret);
  // A new passcode form shows its passcode once, beside its link.
  if ((o.passcode !== undefined) !== (issue.form.passcode_required === true && !issue.replayed)) bad();
  if (o.passcode !== undefined) {
    if (typeof o.passcode !== "string" || !/^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/.test(o.passcode)) bad();
    issue.passcode = o.passcode;
  }
  // The email went (or was tried) exactly where it was asked to, or nowhere.
  if (input && (input.mail_to === undefined ? issue.form.mail !== undefined : issue.form.mail?.address !== input.mail_to)) bad();
  return issue;
}
export function asFormResult(value: unknown, expected: string): FormResult {
  const o = exact(value, ["form", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  return { form: asForm(o.form, expected), replayed: o.replayed };
}
export function asFormList(value: unknown): FormListAnswer {
  const o = exact(value, ["forms", "limit"], ["mail_domains"]);
  if (o.limit !== 200 || !Array.isArray(o.forms) || o.forms.length > 200) bad();
  return { forms: o.forms.map((f) => asForm(f)), mail_domains: asMailDomains(o.mail_domains) };
}
export function asFormSubmissionPage(value: unknown, expected: string, after: number): FormSubmissionPage {
  const o = exact(value, ["form", "submissions", "next_after"]);
  if (!Array.isArray(o.submissions) || o.submissions.length > 500) bad();
  const page: FormSubmissionPage = { form: asForm(o.form, expected), submissions: o.submissions.map((s) => asSubmission(s, expected)), next_after: count(o.next_after, 0, maxFormSubmissions) };
  if (!page.submissions.every((s, n) => s.ordinal > (n === 0 ? after : page.submissions[n - 1]!.ordinal))) bad();
  if (page.next_after !== 0 && page.next_after !== page.submissions.at(-1)?.ordinal) bad();
  return page;
}
export function asPublicForm(value: unknown, expected: string): PublicForm {
  const o = exact(value, ["id", "title", "instructions", "fields", "max_bytes", "extensions", "expires_at"], ["passcode_required"]);
  if (o.passcode_required !== undefined && o.passcode_required !== true) bad();
  const f: PublicForm = {
    id: id(o.id),
    title: formText(o.title, 120),
    instructions: formText(o.instructions, 2000, true, true),
    fields: fields(o.fields),
    max_bytes: count(o.max_bytes, 1, maxFormBytes),
    extensions: extensions(o.extensions),
    expires_at: when(o.expires_at),
  };
  if (o.passcode_required === true) f.passcode_required = true;
  if (f.id !== expected) bad();
  return f;
}
export function asSubmissionReceipt(value: unknown, declared: { file_name: string; file_size: number; file_sha256: string }): SubmissionReceipt {
  const o = exact(value, ["id", "ordinal", "state", "file_name", "file_size", "file_sha256", "received_at", "replayed"]);
  if (typeof o.replayed !== "boolean") bad();
  const r: SubmissionReceipt = {
    id: id(o.id),
    ordinal: count(o.ordinal, 1, maxFormSubmissions),
    state: oneOf(o.state, submissionStates),
    file_name: formText(o.file_name, 255),
    file_size: size(o.file_size),
    file_sha256: shaValue(o.file_sha256),
    received_at: when(o.received_at),
    replayed: o.replayed,
  };
  if (r.file_name !== declared.file_name || r.file_size !== declared.file_size || r.file_sha256 !== declared.file_sha256) bad();
  return r;
}
export function asFormSubmissionResult(value: unknown, receipt: SubmissionReceipt): FormSubmissionResult {
  const o = exact(value, ["id", "ordinal", "state", "file_name", "file_size", "file_sha256"]);
  const r: FormSubmissionResult = {
    id: id(o.id),
    ordinal: count(o.ordinal, 1, maxFormSubmissions),
    state: oneOf(o.state, ["accepted", "started"] as const),
    file_name: formText(o.file_name, 255),
    file_size: size(o.file_size),
    file_sha256: shaValue(o.file_sha256),
  };
  if (r.id !== receipt.id || r.ordinal !== receipt.ordinal || r.file_sha256 !== receipt.file_sha256 || r.file_size !== receipt.file_size) bad();
  return r;
}
// How far a file sent in pieces has come.
export interface FormFileProgress {
  state: "received" | "accepted" | "started";
  committed_offset: number;
  min_piece_bytes: number;
  max_piece_bytes: number;
  expires_at: string;
}
export function asFormFileProgress(value: unknown, receipt: SubmissionReceipt): FormFileProgress {
  const o = exact(value, ["id", "state", "file_size", "file_sha256", "committed_offset", "min_piece_bytes", "max_piece_bytes", "expires_at"]);
  const p: FormFileProgress = {
    state: oneOf(o.state, ["received", "accepted", "started"] as const),
    committed_offset: size(o.committed_offset),
    min_piece_bytes: size(o.min_piece_bytes),
    max_piece_bytes: size(o.max_piece_bytes),
    expires_at: when(o.expires_at),
  };
  if (id(o.id) !== receipt.id || size(o.file_size) !== receipt.file_size || shaValue(o.file_sha256) !== receipt.file_sha256) bad();
  if (p.committed_offset > receipt.file_size || (p.state !== "received" && p.committed_offset !== receipt.file_size)) bad();
  if (p.min_piece_bytes < 1 || p.max_piece_bytes < p.min_piece_bytes || p.max_piece_bytes > 64 * 1024 * 1024) bad();
  return p;
}
// The approved workflow version a form starts, read back from the server so
// the owner never types a hash.
export function asFormWorkflowChoice(value: unknown, wanted: { id: string; version: number }): FormWorkflowChoice {
  const o = exact(value, ["id", "version", "definition", "definition_hash", "state", "revision", "approval_authority"]);
  if (typeof o.definition !== "object" || o.definition === null || Array.isArray(o.definition)) bad();
  const name = (o.definition as Record<string, unknown>).name;
  const choice: FormWorkflowChoice = { id: id(o.id), version: count(o.version, 1, Number.MAX_SAFE_INTEGER), hash: shaValue(o.definition_hash), name: typeof name === "string" && name !== "" && new TextEncoder().encode(name).length <= 256 && !/[\u0000-\u001f\u007f]/.test(name) ? name : bad() };
  if (choice.id !== wanted.id || choice.version !== wanted.version) bad();
  if (o.state !== "approved") throw new ApiError("form_workflow_not_approved", 409);
  return choice;
}

// The form link lives in the URL fragment, which browsers never send to a
// server: #form=<tenant>/<partner>/<form>/<secret>.
export function parseFormFragment(hash: string): FormFragment | null {
  const m = /^#form=([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f-]{36})\/([0-9a-f]{64})$/.exec(hash);
  if (!m || !uuid(m[1]!) || !uuid(m[2]!) || !uuid(m[3]!)) return null;
  return { tenant: m[1]!, partner: m[2]!, form: m[3]!, secret: m[4]! };
}
export function formLink(origin: string, f: FormFragment): string {
  return `${origin}/#form=${f.tenant}/${f.partner}/${f.form}/${f.secret}`;
}
