import { useEffect, useRef, useState } from "react";
import { PartnerBrand } from "./branding";
import { Api } from "./api";
import { ApiError, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { digestFile, operationKey } from "./crypto";
import { browserStorage, forgetSending, sendInPieces, sendingKey, wholeFormFileBytes } from "./form-upload";
import { FolderPicker } from "./folder-picker";
import { asSchedulableWorkflows, type SchedulableWorkflow } from "./schedules-types";
import { mailDomain, validMailAddress } from "./share-types";
import { mailWords } from "./shares";
import {
  collectAnswers,
  fieldIDFor,
  formKinds,
  formLink,
  maxBrowserFormBytes,
  maxFormFields,
  normalizeExtensions,
  validFormFileName,
  validFormInput,
  type Form,
  type FormField,
  type FormFragment,
  type FormIssue,
  type FormKind,
  type FormSubmissionPage,
  type FormSubmissionResult,
  type FormWorkflowChoice,
  type PublicForm,
  type SubmissionCheck,
  type SubmissionReceipt,
} from "./form-types";

// Refusals only secure forms return, in words that say what to do next.
export const formMessages: Record<string, string> = {
  invalid_form_command: "That form was not valid. Check the title, the questions (each needs a label; a choice needs at least two different options), the inbox folder, the file types, the lifetime and the submission limit.",
  form_not_found: "This form does not exist. Check that you copied the whole link.",
  form_closed: "This form is closed or has expired. Ask the person who sent it for a new link.",
  form_full: "This form has received all the submissions it accepts. Ask the person who sent it.",
  form_answers_invalid: "Some answers were not accepted. Check the questions marked as needing attention.",
  form_file_invalid: "That file does not fit this form: check its type and size, and choose it again.",
  form_file_too_large: "That file is larger than this server stores, so it was not sent. Send a smaller file, or ask the person who sent the link how to deliver a larger one.",
  form_max_bytes_over_server_limit: "A form cannot promise a larger file than this server stores. Choose a smaller largest file, or ask your operator to raise --max-file-bytes.",
  form_workflow_not_approved: "That workflow version is not approved, or it is not yours. Approve it in Workflows first, then check it again here.",
  form_submission_not_found: "That submission does not exist.",
  form_submission_state: "That step does not fit the submission's state. If its file never arrived within a day, the submitter must send the form again.",
  form_submission_held: "This file is still held by intake checks. Run its checks and release it in Intake checks; its workflow then starts by itself.",
  form_submission_conflict: "This submission was already sent with different answers or a different file. Start a new submission.",
  form_unavailable: "This form no longer works because its owner's access changed. Ask the person who sent it.",
  form_line_lost: "The connection has been gone for ten minutes, so sending stopped. What arrived is kept for a day: when you are online again, press Send with the same file and it goes on from there.",
  form_capacity_busy: "The server is busy with other uploads. Wait a few seconds and try again.",
  integrity_mismatch: "The file changed while it was being sent. Choose it again and resend.",
  form_passcode_rejected: "That passcode was not accepted. Check it with the person who sent the link (it was sent separately) and type it again; five wrong passcodes in a row lock the form for 15 minutes.",
  form_locked: "This form is locked for up to 15 minutes after five wrong passcodes in a row. Wait, then type the passcode again.",
  form_not_ready: "This form is not ready yet: its email has not been confirmed. Try again in a minute; if it keeps failing, ask the person who sent it for a new link.",
  form_mail_unavailable: "This server does not email links. Leave the email empty, then copy the link and send it yourself.",
  form_mail_recipient_not_allowed: "This server may email links only to the listed domains. Leave the email empty and send the link yourself, or ask an administrator to add the domain.",
  form_mail_failed: "The email could not be sent (the mail server refused it or did not answer), so the form was closed and nobody can use it. Publish a new form.",
};

// The Forms tab needs what publishing needs: read and write for the inbox
// and workflow_execute for the run each submission starts.
export function formsAllowed(session: Session): boolean {
  const p = session.identity.permissions;
  return p.includes("read") && p.includes("write") && p.includes("workflow_execute");
}

const lifetimes: [string, number][] = [["1 day", 86400], ["7 days", 7 * 86400], ["30 days", 30 * 86400], ["90 days", 90 * 86400]];
const sizes: [string, number][] = [["1 MiB", 1048576], ["10 MiB", 10485760], ["100 MiB", 104857600], ["1 GiB", 1073741824]];
// The sizes a form may promise on this server: never more than it stores
// (serve --max-file-bytes), and its own limit is offered when it is not one
// of the round sizes.
export function offeredFormSizes(serverLimit: number): [string, number][] {
  const fit = sizes.filter(([, n]) => n <= serverLimit);
  return serverLimit < 1 || fit.some(([, n]) => n === serverLimit) ? fit : [...fit, [`${bytes(serverLimit)} (this server's largest)`, serverLimit]];
}
const kindWords: Record<FormKind, string> = {
  text: "Short text",
  paragraph: "Paragraph",
  email: "Email address",
  number: "Number",
  date: "Date",
  choice: "One of a list",
  checkbox: "Tick box",
};
const statusWords: Record<Form["status"], string> = { open: "Open", full: "Full", expired: "Expired", closed: "Closed" };
const stateWords: Record<string, string> = { received: "Answers received, file not yet arrived", accepted: "File stored, workflow not yet started", started: "Workflow started" };
// What the owner of a file held by intake checks does next.
const heldWords: Record<SubmissionCheck, string> = {
  held: "File stored and held. Run its checks in Intake checks, then release it; its workflow then starts by itself.",
  running: "File stored and held. Its checks are running.",
  passed: "File stored and held. Its checks passed: release it in Intake checks and its workflow starts by itself.",
  rejected: "File stored, but its checks refused it. Its workflow will not start.",
  failed: "File stored and held. A check could not finish: run it again in Intake checks.",
};
const bytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MiB` : `${(n / 1073741824).toFixed(1)} GiB`);

interface Draft {
  label: string;
  kind: FormKind;
  required: boolean;
  options: string;
}
function toField(d: Draft, taken: string[]): FormField {
  const f: FormField = { id: fieldIDFor(d.label.trim(), taken), label: d.label.trim(), kind: d.kind, required: d.required };
  if (d.kind === "choice") f.options = d.options.split("\n").map((o) => o.trim()).filter((o) => o !== "");
  return f;
}

// Secure forms: questions and one file from someone without an account. The
// link works only while you still have the access it needs; each answer
// starts your approved workflow on the exact file that arrived.
export function SecureForms({ api, session, onError, onNotice }: { api: Api; session: Session; onError: (error: unknown) => void; onNotice: (message: string) => void }) {
  const [forms, setForms] = useState<Form[]>([]),
    [mailDomains, setMailDomains] = useState<string[]>([]),
    [mailTo, setMailTo] = useState(""),
    [title, setTitle] = useState(""),
    [instructions, setInstructions] = useState(""),
    [drafts, setDrafts] = useState<Draft[]>([{ label: "", kind: "text", required: true, options: "" }]),
    [inbox, setInbox] = useState(""),
    [maxBytes, setMaxBytes] = useState(Math.min(10485760, session.limits.max_file_bytes)),
    [types, setTypes] = useState(".pdf"),
    [workflowID, setWorkflowID] = useState(""),
    [workflowVersion, setWorkflowVersion] = useState(1),
    [workflow, setWorkflow] = useState<FormWorkflowChoice | null>(null),
    [lifetime, setLifetime] = useState(7 * 86400),
    [limit, setLimit] = useState(100),
    [askPasscode, setAskPasscode] = useState(false),
    [issued, setIssued] = useState<FormIssue | null>(null),
    [selected, setSelected] = useState<FormSubmissionPage | null>(null),
    [busy, setBusy] = useState(false),
    [reload, setReload] = useState(0),
    // Choosing instead of typing: the inbox from Files, and the workflow
    // from the approved workflows the account may start (those that read
    // from a source of their own cannot take a submitted file).
    [choosingInbox, setChoosingInbox] = useState(false),
    [choices, setChoices] = useState<SchedulableWorkflow[]>([]);
  const nonce = useRef(operationKey());
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current = () => api.session === session && owner.current === stamp;
  async function run<T>(work: () => Promise<T>, done: (value: T) => void) {
    if (busy) return;
    setBusy(true);
    try {
      const value = await work();
      if (current()) done(value);
    } catch (error) {
      if (current()) onError(error);
    } finally {
      if (current()) setBusy(false);
    }
  }
  useEffect(() => {
    const c = new AbortController();
    api.forms(c.signal).then((a) => {
      if (!current()) return;
      setForms(a.forms);
      setMailDomains(a.mail_domains);
    }).catch((e) => current() && !c.signal.aborted && onError(e));
    return () => c.abort();
  }, [api, session, reload]);
  useEffect(() => {
    const c = new AbortController();
    // A convenience: an account that may not list workflows types the ID.
    api.request(`${api.prefix}/workflow-schedule-workflows?limit=100`, { signal: c.signal }, asSchedulableWorkflows)
      .then((p) => current() && setChoices(p.workflows.filter((w) => !w.source)))
      .catch(() => undefined);
    return () => c.abort();
  }, [api, session]);
  const fields: FormField[] = [];
  for (const d of drafts) if (d.label.trim() !== "") fields.push(toField(d, fields.map((f) => f.id)));
  const extensions = normalizeExtensions(types);
  const mailing = mailTo.trim() !== "";
  const mailOK = !mailing || (validMailAddress(mailTo.trim()) && mailDomains.includes(mailDomain(mailTo.trim())));
  const input = workflow && extensions ? { title: title.trim(), instructions, fields, inbox, max_bytes: maxBytes, extensions, workflow: { id: workflow.id, version: workflow.version, hash: workflow.hash }, max_submissions: limit, expires_in_seconds: lifetime, ...(askPasscode ? { passcode_required: true } : {}), ...(mailing ? { mail_to: mailTo.trim() } : {}) } : null;
  const valid = input !== null && validFormInput(input) && mailOK;
  const change = (n: number, patch: Partial<Draft>) => setDrafts((list) => list.map((d, i) => (i === n ? { ...d, ...patch } : d)));
  function check(id = workflowID, version = workflowVersion) {
    setWorkflow(null);
    void run(() => api.formWorkflow(id, version), (w) => {
      setWorkflow(w);
      onNotice(`Each submission will start “${w.name}”, version ${w.version}.`);
    });
  }
  function publish() {
    if (!input) return;
    void run(() => api.publishForm(input, nonce.current), (issue) => {
      nonce.current = operationKey();
      setIssued(issue);
      setMailTo("");
      setReload((v) => v + 1);
      onNotice(issue.replayed ? "That form was already published. Its link was shown once and cannot be shown again; close it and publish a new one if the link was lost."
        : issue.form.mail?.state === "sent" ? `Published “${issue.form.title}” and emailed its link to ${issue.form.mail.address}.${issue.passcode ? " Give them the passcode another way, for example by phone: it is not in the email." : ""} The link is also shown once below.`
        : `Published “${issue.form.title}”. Copy the link now: it is shown only once.`);
    });
  }
  function open(f: Form) {
    void run(() => api.formSubmissions(f.id), (page) => setSelected(page));
  }
  function more() {
    if (!selected?.next_after) return;
    const prior = selected;
    void run(() => api.formSubmissions(prior.form.id, prior.next_after), (page) => setSelected({ ...page, submissions: [...prior.submissions, ...page.submissions] }));
  }
  function close(f: Form) {
    void run(() => api.closeForm(f.id, f.revision), (r) => {
      setReload((v) => v + 1);
      if (selected?.form.id === f.id) setSelected({ ...selected, form: r.form });
      onNotice(`Closed “${f.title}”. Its link no longer shows questions or accepts files. Submissions already stored keep their runs.`);
    });
  }
  function start(f: Form, id: string) {
    void run(() => api.startFormSubmission(f.id, id), (s) => {
      if (selected) setSelected({ ...selected, submissions: selected.submissions.map((x) => (x.id === s.id ? s : x)) });
      onNotice(`Started the workflow for submission ${s.ordinal}.`);
    });
  }
  const link = issued?.link_secret ? formLink(window.location.origin, { tenant: session.identity.tenant_id, partner: session.identity.partner_id, form: issued.form.id, secret: issued.link_secret }) : "";
  return (
    <section aria-label="Secure forms" className="panel">
      <h2>Secure forms</h2>
      <p className="help">
        A secure form asks someone without an account a few questions and takes one file. You send them the link. Their answers are checked, the file is stored in your inbox folder only if it arrives exactly as declared (same size and SHA-256 fingerprint), and then your approved workflow starts on that exact file. If this workspace holds new files for checks, both happen when you release the file in Intake checks. The link stops working when you close the form, when it expires or fills up, or when your own access changes.
      </p>
      <form aria-label="Publish a form" onSubmit={(e) => { e.preventDefault(); if (valid) publish(); }}>
        <label>Form title<input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Supplier invoices" autoComplete="off" maxLength={120} /></label>
        <label>Instructions for the person filling it in<textarea value={instructions} onChange={(e) => setInstructions(e.target.value)} rows={3} maxLength={2000} /></label>
        <fieldset>
          <legend>Questions (at most {maxFormFields})</legend>
          <p className="help">To request files only, leave every question empty: people can then send several files at once, and each file becomes its own submission with its own receipt and review.</p>
          {drafts.map((d, n) => (
            <div key={n} className="form-question">
              <label>Question {n + 1}<input value={d.label} onChange={(e) => change(n, { label: e.target.value })} placeholder="Company name" autoComplete="off" maxLength={120} /></label>
              <label>Answer type for question {n + 1}
                <select value={d.kind} onChange={(e) => change(n, { kind: e.target.value as FormKind })}>
                  {formKinds.map((k) => <option key={k} value={k}>{kindWords[k]}</option>)}
                </select>
              </label>
              <label className="schedule-checkbox"><input type="checkbox" checked={d.required} onChange={(e) => change(n, { required: e.target.checked })} />Question {n + 1} is required{d.kind === "checkbox" ? " (the box must be ticked)" : ""}</label>
              {d.kind === "choice" && <label>Options for question {n + 1}, one per line<textarea value={d.options} onChange={(e) => change(n, { options: e.target.value })} rows={3} /></label>}
              {drafts.length > 1 && <button type="button" className="quiet" onClick={() => setDrafts((list) => list.filter((_, i) => i !== n))}>Remove question {n + 1}</button>}
            </div>
          ))}
          {drafts.length < maxFormFields && <button type="button" className="secondary" onClick={() => setDrafts((list) => [...list, { label: "", kind: "text", required: false, options: "" }])}>Add a question</button>}
        </fieldset>
        <button type="button" className="secondary" aria-expanded={choosingInbox} onClick={() => setChoosingInbox(!choosingInbox)}>Choose the inbox from Files</button>
        {choosingInbox && (
          <FolderPicker api={api} start="/" exclude={[]} onPick={(path) => { setInbox(path); setChoosingInbox(false); }} />
        )}
        <label>Inbox folder<input value={inbox} onChange={(e) => setInbox(e.target.value.trim())} placeholder="/forms/invoices" spellCheck={false} autoComplete="off" aria-describedby="form-inbox-help" /></label>
        <p id="form-inbox-help" className="help">An existing folder you can write to. Each file is stored there as its submission number, a short ID and its own name.</p>
        <label>Allowed file types<input value={types} onChange={(e) => setTypes(e.target.value)} placeholder=".pdf, .csv" spellCheck={false} autoComplete="off" /></label>
        {types !== "" && !extensions && <p role="note">List 1 to 16 extensions such as .pdf or .csv: a dot, then up to ten lowercase letters or digits.</p>}
        <label>Largest file
          <select value={maxBytes} onChange={(e) => setMaxBytes(Number(e.target.value))}>
            {offeredFormSizes(session.limits.max_file_bytes).map(([l, n]) => <option key={n} value={n}>{l}</option>)}
          </select>
        </label>
        <fieldset>
          <legend>Workflow each submission starts</legend>
          {choices.length > 0 && (
            <label>Choose the workflow
              <select value={choices.some((w) => w.id === workflowID && w.version === workflowVersion) ? `${workflowID}/${workflowVersion}` : ""}
                onChange={(e) => {
                  const w = choices.find((c) => `${c.id}/${c.version}` === e.target.value);
                  if (!w) return;
                  setWorkflowID(w.id);
                  setWorkflowVersion(w.version);
                  check(w.id, w.version);
                }}>
                <option value="">Choose an approved workflow…</option>
                {choices.map((w) => (
                  <option key={`${w.id}/${w.version}`} value={`${w.id}/${w.version}`}>{`${w.name}, version ${w.version}`}</option>
                ))}
              </select>
            </label>
          )}
          <label>Workflow ID<input value={workflowID} onChange={(e) => { setWorkflowID(e.target.value.trim()); setWorkflow(null); }} spellCheck={false} autoComplete="off" /></label>
          <label>Workflow version<input type="number" min={1} value={workflowVersion} onChange={(e) => { setWorkflowVersion(Number(e.target.value)); setWorkflow(null); }} /></label>
          <button type="button" className="secondary" disabled={busy || workflowID === ""} onClick={() => check()}>Check workflow</button>
          {workflow && <p role="status">Approved: “{workflow.name}”, version {workflow.version}.</p>}
        </fieldset>
        <label>Link stops working after
          <select value={lifetime} onChange={(e) => setLifetime(Number(e.target.value))}>
            {lifetimes.map(([l, s]) => <option key={s} value={s}>{l}</option>)}
          </select>
        </label>
        <label>Most submissions<input type="number" min={1} max={10000} value={limit} onChange={(e) => setLimit(Number(e.target.value))} /></label>
        <label className="schedule-checkbox"><input type="checkbox" checked={askPasscode} onChange={(e) => setAskPasscode(e.target.checked)} aria-describedby="form-passcode-help" />Ask submitters for a passcode too</label>
        <p id="form-passcode-help" className="help">Like a combination lock under the link's key: freightctl shows a passcode once, which you send separately (by phone or another channel). Five wrong passcodes in a row lock the form for 15 minutes.</p>
        {mailDomains.length > 0 && (
          <>
            <label>Email the link to (optional)<input type="email" value={mailTo} onChange={(e) => setMailTo(e.target.value)} placeholder={"name@" + mailDomains[0]} autoComplete="off" spellCheck={false} aria-describedby="form-mail-help" /></label>
            <p id="form-mail-help" className="help">
              freightctl emails the link, never the passcode, and only to addresses at {mailDomains.join(", ")}. The form opens once the mail server has taken the email; if the mail server refuses or does not answer, the form is closed.
            </p>
            {mailing && !mailOK && <p role="status">Use an address at {mailDomains.join(", ")}.</p>}
          </>
        )}
        <button type="submit" disabled={busy || !valid}>Publish form</button>
      </form>
      {issued && link && (
        <section aria-label="New form link" className="notice-box">
          <h3>Copy this link now</h3>
          <p>It is shown only once. freightctl keeps only its fingerprint. Anyone with the link can fill in the form until {issued.form.expires_at}, so send it only to the people who should.</p>
          <p>Link: <code aria-label="Form link">{link}</code></p>
          {issued.passcode && <p>Passcode: <code aria-label="Form passcode">{issued.passcode}</code>. Send it separately from the link, never in the same message.</p>}
          <button type="button" className="quiet" onClick={() => setIssued(null)}>I copied it</button>
        </section>
      )}
      <table aria-label="Your forms">
        <thead><tr><th>Form</th><th>Inbox</th><th>Status</th><th>Submissions</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {forms.map((f) => (
            <tr key={f.id}>
              <td>{f.title}<br /><code className="help">{f.id}</code></td>
              <td><code>{f.inbox}</code></td>
              <td>{statusWords[f.status]}{f.mail && `, ${mailWords(f.mail)}`}{f.locked_until ? `, locked until ${f.locked_until} after five wrong passcodes` : f.passcode_failures ? `, ${f.passcode_failures} wrong passcode${f.passcode_failures === 1 ? "" : "s"} in a row` : ""}</td>
              <td>{f.submissions} of {f.max_submissions}</td>
              <td>{f.expires_at}</td>
              <td>
                <button type="button" className="secondary" disabled={busy} onClick={() => open(f)} aria-label={`Show submissions to ${f.title}`}>Submissions</button>
                {f.state === "active" && <button type="button" className="secondary" disabled={busy} onClick={() => close(f)} aria-label={`Close ${f.title}`}>Close</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {forms.length === 0 && <p>No forms yet.</p>}
      {selected && (
        <section aria-label={`Submissions to ${selected.form.title}`}>
          <h3>Submissions to “{selected.form.title}”</h3>
          <p>
            <a href={api.formExportPath(selected.form.id)} download>Download all as CSV</a>{" "}
            <span className="help">Answers that start with =, +, -, @ or a tab get a leading apostrophe so a spreadsheet shows them as text instead of running them. The last row says “# end” and the count; if it is missing, the download was cut short.</span>
          </p>
          <table aria-label="Form submissions">
            <thead><tr><th>#</th><th>Received</th><th>File</th><th>Answers</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {selected.submissions.map((s) => (
                <tr key={s.id}>
                  <td>{s.ordinal}</td>
                  <td>{s.received_at}</td>
                  <td>{s.file_name} ({bytes(s.file_size)})<br /><code className="help">{s.file_sha256}</code></td>
                  <td>
                    <dl>
                      {selected.form.fields.filter((f) => s.answers[f.id] !== undefined).map((f) => (
                        <div key={f.id}><dt>{f.label}</dt><dd>{String(s.answers[f.id])}</dd></div>
                      ))}
                    </dl>
                  </td>
                  <td>{s.file_check ? heldWords[s.file_check] : stateWords[s.state]}</td>
                  <td>{s.state === "accepted" && !s.file_check && <button type="button" className="secondary" disabled={busy} onClick={() => start(selected.form, s.id)} aria-label={`Start the workflow for submission ${s.ordinal}`}>Start workflow</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {selected.submissions.length === 0 && <p>No submissions yet.</p>}
          {selected.next_after !== 0 && <button type="button" className="secondary" disabled={busy} onClick={more}>Show more</button>}
        </section>
      )}
    </section>
  );
}

// pause waits, or ends at once when the page is left.
function pause(milliseconds: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const left = () => {
      clearTimeout(timer);
      reject(new DOMException("left", "AbortError"));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", left);
      resolve();
    }, milliseconds);
    if (signal.aborted) left();
    else signal.addEventListener("abort", left, { once: true });
  });
}

// The submitter's page. It reads the form link from the URL fragment,
// removes it from the address bar and history, shows the questions, and
// sends the answers and then the file's exact bytes.
export function FormSubmit({ fragment }: { fragment: FormFragment }) {
  const api = useRef(new Api()).current;
  const [form, setForm] = useState<PublicForm | null>(null),
    [values, setValues] = useState<Record<string, string | boolean>>({}),
    [files, setFiles] = useState<File[]>([]),
    [problems, setProblems] = useState<string[]>([]),
    [phase, setPhase] = useState<"" | "hashing" | "sending" | "uploading">(""),
    [hashed, setHashed] = useState(0),
    [arriving, setArriving] = useState<{ bytes: number; waiting: boolean } | null>(null),
    [current, setCurrent] = useState(0),
    [over, setOver] = useState(false),
    [arrived, setArrived] = useState<FormSubmissionResult[]>([]),
    [done, setDone] = useState<FormSubmissionResult[] | null>(null),
    [passcode, setPasscode] = useState(""),
    [error, setError] = useState("");
  // One key per exact set of answers and file, so a retry after a lost reply
  // (or after a later file failed) returns the same receipt instead of a
  // second submission.
  // The browser keeps that key for a day, so closing the page does not lose it.
  const storage = useRef(browserStorage()).current;
  const active = useRef<AbortController | null>(null);
  useEffect(() => {
    history.replaceState(null, "", "/");
    const c = new AbortController();
    api.viewForm(fragment, c.signal).then(setForm).catch((e) => !c.signal.aborted && explain(e));
    return () => {
      c.abort();
      active.current?.abort();
    };
  }, []);
  function explain(e: unknown) {
    setError(e instanceof ApiError ? formMessages[e.code] ?? "That did not work. Try again." : "That did not work. Try again.");
  }
  // A form with no questions is a file request: several files may go at
  // once, each as its own submission with its own receipt and review.
  const several = form !== null && form.fields.length === 0;
  async function send() {
    if (!form || files.length === 0 || phase !== "") return;
    setError("");
    const collected = collectAnswers(form.fields, values);
    if ("problems" in collected) {
      setProblems(collected.problems);
      setError("Some answers need attention.");
      return;
    }
    setProblems([]);
    const unfit = files.find((f) => !validFormFileName(f.name, form.extensions) || f.size > form.max_bytes || f.size > maxBrowserFormBytes);
    if (unfit) {
      setError((files.length > 1 ? `${unfit.name}: ` : "") + (formMessages.form_file_invalid ?? ""));
      return;
    }
    if (form.passcode_required && passcode.trim() === "") {
      setError("Type the passcode you were sent separately from the link.");
      return;
    }
    const c = new AbortController();
    active.current = c;
    const sent: FormSubmissionResult[] = [],
      meanings: string[] = [];
    setArrived([]);
    try {
      for (const [n, file] of files.entries()) {
        setCurrent(n);
        setPhase("hashing");
        setHashed(0);
        const digest = await digestFile(file, setHashed, c.signal);
        const declared = { file_name: file.name, file_size: file.size, file_sha256: digest };
        const meaning = JSON.stringify([fragment.tenant, fragment.partner, fragment.form, collected.answers, declared]);
        meanings.push(meaning);
        const key = sendingKey(meaning, storage, Date.now());
        setPhase("sending");
        const receipt: SubmissionReceipt = await api.submitForm(fragment, key, collected.answers, declared, form.extensions, form.passcode_required ? passcode.trim() : undefined);
        setPhase("uploading");
        setArriving(null);
        sent.push(
          file.size <= wholeFormFileBytes
            ? await api.uploadFormFile(fragment, receipt, file, c.signal)
            : await sendInPieces(
                {
                  progress: () => api.formFileProgress(fragment, receipt, c.signal),
                  piece: (offset, data) => api.appendFormFile(fragment, receipt, offset, data, c.signal),
                  complete: () => api.completeFormFile(fragment, receipt, c.signal),
                  now: () => Date.now(),
                  wait: (milliseconds) => pause(milliseconds, c.signal),
                },
                file,
                (sentBytes, waiting) => setArriving({ bytes: sentBytes, waiting }),
              ),
        );
        setArrived([...sent]);
      }
      // Each is stored now; sending the same file another time is a new submission.
      for (const m of meanings) forgetSending(m, storage, Date.now());
      setDone(sent);
    } catch (e) {
      if (!c.signal.aborted) explain(e);
    } finally {
      setPhase("");
    }
  }
  const set = (id: string, v: string | boolean) => setValues((old) => ({ ...old, [id]: v }));
  if (done && done.length === 1) {
    const one = done[0]!;
    return (
      <main id="main" className="share-recipient">
        <PartnerBrand tenant={fragment.tenant} partner={fragment.partner} />
        <h1>Sent</h1>
        <section aria-label="Your submission receipt">
          <p role="status">Your answers and file arrived. Submission number {one.ordinal}.</p>
          <p>File <strong>{one.file_name}</strong>, {bytes(one.file_size)}, SHA-256 fingerprint <code aria-label="File fingerprint">{one.file_sha256}</code>. Keep this page or note the fingerprint if you want proof of exactly what you sent.</p>
          <p>{one.state === "started" ? "Its review has started." : "It is stored safely. Its review has not started yet; there is nothing more for you to do."}</p>
        </section>
      </main>
    );
  }
  if (done)
    return (
      <main id="main" className="share-recipient">
        <PartnerBrand tenant={fragment.tenant} partner={fragment.partner} />
        <h1>Sent</h1>
        <section aria-label="Your submission receipts">
          <p role="status">All {done.length} files arrived, each as its own submission. Keep this page or note the fingerprints if you want proof of exactly what you sent.</p>
          <table aria-label="Files you sent">
            <thead><tr><th>File</th><th>Size</th><th>SHA-256 fingerprint</th><th>Submission</th><th>Review</th></tr></thead>
            <tbody>
              {done.map((r) => (
                <tr key={r.id}>
                  <td>{r.file_name}</td>
                  <td>{bytes(r.file_size)}</td>
                  <td><code>{r.file_sha256}</code></td>
                  <td>{r.ordinal}</td>
                  <td>{r.state === "started" ? "Started" : "Not started yet"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </main>
    );
  return (
    <main id="main" className="share-recipient">
      <PartnerBrand tenant={fragment.tenant} partner={fragment.partner} />
      <h1>{form ? form.title : "Secure form"}</h1>
      {error && <p role="alert">{error}</p>}
      {form && (
        <>
          {form.instructions && <p className="form-instructions">{form.instructions}</p>}
          <p className="help">This form works until {form.expires_at}. Your file is checked by its SHA-256 fingerprint, so what arrives is exactly what you chose.</p>
          <form aria-label={`Fill in ${form.title}`} onSubmit={(e) => { e.preventDefault(); void send(); }}>
            {form.fields.map((f) => {
              const wrong = problems.includes(f.id);
              const describe = wrong ? { "aria-invalid": true, "aria-describedby": `form-problem-${f.id}` } : {};
              const label = `${f.label}${f.required ? " (required)" : ""}`;
              return (
                <div key={f.id}>
                  {f.kind === "checkbox" ? (
                    <label className="schedule-checkbox"><input type="checkbox" checked={values[f.id] === true} onChange={(e) => set(f.id, e.target.checked)} {...describe} />{label}</label>
                  ) : f.kind === "choice" ? (
                    <label>{label}
                      <select value={String(values[f.id] ?? "")} onChange={(e) => set(f.id, e.target.value)} {...describe}>
                        <option value="">Choose one</option>
                        {(f.options ?? []).map((o) => <option key={o} value={o}>{o}</option>)}
                      </select>
                    </label>
                  ) : f.kind === "paragraph" ? (
                    <label>{label}<textarea value={String(values[f.id] ?? "")} onChange={(e) => set(f.id, e.target.value)} maxLength={f.max_length} rows={4} {...describe} /></label>
                  ) : (
                    <label>{label}
                      <input
                        type={f.kind === "email" ? "email" : f.kind === "date" ? "date" : "text"}
                        inputMode={f.kind === "number" ? "decimal" : undefined}
                        value={String(values[f.id] ?? "")}
                        onChange={(e) => set(f.id, e.target.value)}
                        maxLength={f.max_length}
                        autoComplete="off"
                        {...describe}
                      />
                    </label>
                  )}
                  {wrong && <p id={`form-problem-${f.id}`} className="field-problem">This answer needs attention{f.kind === "number" ? ": use digits, an optional minus sign and up to six decimals, such as 1200.50" : f.kind === "email" ? ": use one plain address such as name@example.com" : f.kind === "checkbox" ? ": tick the box to continue" : ""}.</p>}
                </div>
              );
            })}
            {several ? (
              <div
                className={over ? "drop-zone over" : "drop-zone"}
                data-testid="form-drop-zone"
                onDragOver={(e) => {
                  e.preventDefault();
                  if (phase === "") setOver(true);
                }}
                onDragLeave={() => setOver(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setOver(false);
                  if (phase !== "") return;
                  if (Array.from(e.dataTransfer.items ?? []).some((i) => i.webkitGetAsEntry?.()?.isDirectory)) {
                    setError("Folders cannot be sent. Open the folder and drop the files inside it.");
                    return;
                  }
                  setError("");
                  setFiles(Array.from(e.dataTransfer.files));
                }}
              >
                <p>Drop files here, or choose them.</p>
                <label>Files ({form.extensions.join(", ")}, at most {bytes(Math.min(form.max_bytes, maxBrowserFormBytes))} each; choose one or more)
                  <input type="file" multiple accept={form.extensions.join(",")} onChange={(e) => setFiles(Array.from(e.target.files ?? []))} />
                </label>
                {files.length > 0 && <p className="help">Chosen: {files.map((f) => f.name).join(", ")}.</p>}
              </div>
            ) : (
              <label>File ({form.extensions.join(", ")}, at most {bytes(Math.min(form.max_bytes, maxBrowserFormBytes))})
                <input type="file" accept={form.extensions.join(",")} onChange={(e) => setFiles(e.target.files?.[0] ? [e.target.files[0]] : [])} />
              </label>
            )}
            {form.passcode_required && (
              <label>Passcode (sent to you separately from the link)
                <input value={passcode} onChange={(e) => setPasscode(e.target.value)} autoComplete="off" spellCheck={false} placeholder="XXXXX-XXXXX" aria-required="true" />
              </label>
            )}
            {phase === "hashing" && files[current] && <p role="status">{files.length > 1 ? `File ${current + 1} of ${files.length}, ${files[current]!.name}: checking` : "Checking your file"}: {bytes(hashed)} of {bytes(files[current]!.size)}.</p>}
            {phase === "sending" && <p role="status">{files.length > 1 ? `File ${current + 1} of ${files.length}: sending its details.` : "Sending your answers."}</p>}
            {phase === "uploading" && (
              <p role="status">
                {files.length > 1 ? `File ${current + 1} of ${files.length}: sending it.` : "Sending your file."}
                {arriving && files[current] && ` ${bytes(arriving.bytes)} of ${bytes(files[current]!.size)} arrived.`}
                {arriving?.waiting && " The connection is interrupted. What arrived is safe, and it goes on by itself once you are online again."}
              </p>
            )}
            {phase === "" && error && arrived.length > 0 && arrived.length < files.length && (
              <p role="status">{arrived.length} of {files.length} files arrived: {arrived.map((r) => r.file_name).join(", ")}. Send again with the same files: those already sent are recognized and not stored twice.</p>
            )}
            <button type="submit" className="primary" disabled={phase !== "" || files.length === 0}>Send</button>
          </form>
        </>
      )}
    </main>
  );
}
