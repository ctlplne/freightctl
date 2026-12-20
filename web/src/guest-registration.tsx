import { useEffect, useRef, useState } from "react";
import { PartnerBrand } from "./branding";
import { Api } from "./api";
import { ApiError, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { operationKey } from "./crypto";
import { folderWithin, validFolder, type GuestDelegation, type GuestPermission } from "./guest-types";
import { mailDomain, validMailAddress } from "./share-types";
import { InvitationRedeem } from "./guests";
import {
  maxRegistrationRequests,
  registrationLink,
  requestLink,
  validRegistrationFormInput,
  validRegistrationInput,
  type PublicRegistrationForm,
  type RegistrationApproval,
  type RegistrationClaim,
  type RegistrationForm,
  type RegistrationFormIssue,
  type RegistrationFragment,
  type RegistrationOverview,
  type RegistrationRequest,
  type RegistrationStatus,
  type RequestFragment,
} from "./guest-registration-types";

// Refusals only guest sign-up returns, in words that say what to do next.
export const registrationMessages: Record<string, string> = {
  invalid_registration:
    "That sign-up request was not valid. Use plain text: a name of at most 128 characters, one plain email address such as name@example.com, an organization of at most 128 characters and a message of at most 2,000.",
  registration_form_not_found: "This sign-up link does not work. Check that you copied the whole link.",
  registration_form_closed: "This sign-up form is closed or has expired. Ask the person who shared it for a new link.",
  registration_form_full: "This sign-up form has taken all the requests it allows. Ask the person who shared it for a new link.",
  registration_proof_too_weak: "This form is busy right now and asks your browser for a little more work before it accepts a request. Wait a moment and send it again.",
  registration_form_unavailable: "This sign-up form no longer works because its owner's access changed. Ask the person who shared it for a new link.",
  registration_form_limit: "You have 20 open sign-up forms. Close one you no longer need first.",
  registration_request_not_found: "This request does not exist. Check that you opened the whole request link.",
  registration_request_decided: "This request was already approved or declined.",
  registration_request_expired: "Nobody decided this request within seven days, so it expired. The person can ask again with the sign-up link.",
  registration_not_inviter: "Only the person whose sign-up form received this request can approve it. You can decline it.",
  registration_mail_unavailable: "This server does not email passcodes. Approve without email and pass the passcode on yourself.",
  registration_mail_recipient_not_allowed: "This server may email only the listed domains, and this request's address is not in them. Approve without email and pass the passcode on yourself. Nothing was approved.",
  registration_mail_failed: "The email could not be sent (the mail server refused it or did not answer), so the new guest was closed. The person can ask again with the sign-up link, or you can invite them directly.",
};

const permissionWords: Record<GuestPermission, string> = { list: "see the folder's contents", read: "download files", write: "upload files" };
const guestLifetimes: [string, number][] = [["1 day", 86400], ["7 days", 7 * 86400], ["14 days", 14 * 86400], ["30 days", 30 * 86400]];
const formLifetimes: [string, number][] = [["1 day", 86400], ["7 days", 7 * 86400], ["14 days", 14 * 86400], ["30 days", 30 * 86400]];
const invitationLifetimes: [string, number][] = [["1 hour", 3600], ["1 day", 86400], ["7 days", 7 * 86400]];
const formStatusWords: Record<RegistrationForm["status"], string> = {
  open: "Taking requests",
  full: "Full",
  expired: "Expired",
  unavailable: "Stopped (your access or delegation changed)",
  closed: "Closed",
};
const requestStatusWords: Record<RegistrationRequest["status"], string> = { pending: "Waiting for a decision", expired: "Expired undecided", approved: "Approved", declined: "Declined" };
const days = (seconds: number) => (seconds % 86400 === 0 ? `${seconds / 86400} day${seconds === 86400 ? "" : "s"}` : `${Math.round(seconds / 3600)} hours`);
const may = (p: readonly GuestPermission[]) => p.map((v) => permissionWords[v]).join(", ");

// Sign-up forms and requests, inside the Guests tab. An inviter publishes a
// form for one delegated folder and decides the requests it receives; an
// account manager sees every form and request and may close or decline.
export function GuestSignUps({ api, session, delegation, manager, mailDomains = [], onError, onNotice, onChanged }: {
  api: Api;
  session: Session;
  delegation: GuestDelegation | null;
  manager: boolean;
  // The domains this server may email; a request at one of them can be
  // approved with its passcode emailed to the address the person gave.
  mailDomains?: readonly string[];
  onError: (error: unknown) => void;
  onNotice: (message: string) => void;
  onChanged: () => void;
}) {
  const [overview, setOverview] = useState<RegistrationOverview | null>(null),
    [label, setLabel] = useState(""),
    [folder, setFolder] = useState(""),
    [permissions, setPermissions] = useState<GuestPermission[]>(["list", "write"]),
    [guestLifetime, setGuestLifetime] = useState(7 * 86400),
    [formLifetime, setFormLifetime] = useState(7 * 86400),
    [maxRequests, setMaxRequests] = useState(20),
    [invitationLifetime, setInvitationLifetime] = useState(86400),
    [issued, setIssued] = useState<RegistrationFormIssue | null>(null),
    [approved, setApproved] = useState<RegistrationApproval | null>(null),
    [busy, setBusy] = useState(false),
    [reload, setReload] = useState(0);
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
    api.guestRegistrations(c.signal).then((o) => current() && setOverview(o)).catch((e) => current() && !c.signal.aborted && onError(e));
    return () => c.abort();
  }, [api, session, reload]);
  const input = { label, namespace_root: folder, permissions, guest_expires_in_seconds: guestLifetime, expires_in_seconds: formLifetime, max_requests: maxRequests };
  const valid = delegation !== null && validRegistrationFormInput(input, delegation);
  function publish() {
    void run(() => api.publishGuestRegistrationForm(input, nonce.current), (issue) => {
      nonce.current = operationKey();
      setIssued(issue);
      setReload((v) => v + 1);
      onNotice(issue.replayed ? "That form was already published. Its link was shown once and cannot be shown again; close it and publish a new one if you lost the link." : `Published ${issue.form.label}. Copy its link now and share it with the people who should ask you for access.`);
    });
  }
  function close(f: RegistrationForm) {
    void run(() => api.closeGuestRegistrationForm(f.id, f.revision), () => {
      setReload((v) => v + 1);
      onNotice(`Closed ${f.label}. It takes no new requests; you can still decide the ones it already took.`);
    });
  }
  function approve(r: RegistrationRequest, mail = false) {
    void run(() => api.approveGuestRegistration(r.id, r.revision, invitationLifetime, mail), (a) => {
      setApproved(a.passcode ? a : null);
      setReload((v) => v + 1);
      onChanged();
      onNotice(a.replayed ? `${r.name} was already approved. The passcode was shown once; use Recover on their guest row to send a new invitation.`
        : a.invitation.mail?.state === "sent" ? `Approved ${r.name} and emailed the passcode to ${a.invitation.mail.address}. They open the request link they kept and enter it.`
        : `Approved ${r.name}. Send them the passcode now, by a different route than the sign-up link.`);
    });
  }
  // A request's address can be emailed when this server mails its domain.
  const mailable = (r: RegistrationRequest) => validMailAddress(r.email) && mailDomains.includes(mailDomain(r.email));
  function decline(r: RegistrationRequest) {
    void run(() => api.declineGuestRegistration(r.id, r.revision), () => {
      setReload((v) => v + 1);
      onNotice(`Declined ${r.name}. Nothing was granted.`);
    });
  }
  const link = issued?.link_secret ? registrationLink(window.location.origin, { tenant: session.identity.tenant_id, partner: session.identity.partner_id, form: issued.form.id, secret: issued.link_secret }) : null;
  const mine = (inviter: string) => inviter === session.identity.actor_id;
  if (!overview || (!overview.inviter && !manager && overview.forms.length === 0 && overview.requests.length === 0)) return null;
  return (
    <section aria-label="Guest sign-up">
      <h3>Sign-up forms</h3>
      <p className="help">
        A sign-up form lets people ask you for a guest account instead of you typing their details. Share its link; anyone with it can ask, and asking grants nothing. You approve or decline each request. Approving gives you a passcode: send it to the person by another route, such as a call to them or a message to the address they gave, so reaching them is how you check who they are. With the passcode and the link they kept when asking, they collect their own credential.
      </p>
      {delegation && (
        <form aria-label="Publish a sign-up form" onSubmit={(e) => { e.preventDefault(); if (valid) publish(); }}>
          <label>Form name<input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Supplier invoice uploads" autoComplete="off" /></label>
          <label>Folder
            <input value={folder} onChange={(e) => setFolder(e.target.value.trim())} list="signup-folders" placeholder={delegation.folders[0]} spellCheck={false} autoComplete="off" aria-describedby="signup-folder-help" />
          </label>
          <datalist id="signup-folders">{delegation.folders.map((f) => <option key={f} value={f} />)}</datalist>
          <p id="signup-folder-help" className="help">Every approved guest gets this folder. It must exist inside a folder delegated to you.</p>
          {folder !== "" && (!validFolder(folder) || !delegation.folders.some((f) => folderWithin(folder, f))) && <p role="note">That folder is not inside a folder delegated to you.</p>}
          <fieldset>
            <legend>Approved guests may</legend>
            {delegation.permissions.map((p) => (
              <label key={p} className="schedule-checkbox">
                <input type="checkbox" checked={permissions.includes(p)} onChange={(e) => setPermissions((["list", "read", "write"] as GuestPermission[]).filter((v) => (v === p ? e.target.checked : permissions.includes(v))))} />
                {permissionWords[p]} ({p})
              </label>
            ))}
          </fieldset>
          <label>Each guest account lasts
            <select value={guestLifetime} onChange={(e) => setGuestLifetime(Number(e.target.value))}>
              {guestLifetimes.filter(([, s]) => s <= delegation.max_days * 86400).map(([l, s]) => <option key={s} value={s}>{l}</option>)}
            </select>
          </label>
          <label>Takes requests for
            <select value={formLifetime} onChange={(e) => setFormLifetime(Number(e.target.value))}>
              {formLifetimes.map(([l, s]) => <option key={s} value={s}>{l}</option>)}
            </select>
          </label>
          <label>Most requests<input type="number" min={1} max={maxRegistrationRequests} value={maxRequests} onChange={(e) => setMaxRequests(Number(e.target.value))} /></label>
          <button type="submit" disabled={busy || !valid}>Publish sign-up form</button>
        </form>
      )}
      {issued && link && (
        <section aria-label="New sign-up link" className="notice-box">
          <h4>Copy this link now</h4>
          <p>It is shown only once; freightctl keeps only its fingerprint. Anyone holding it can ask for access until {issued.form.expires_at} or {issued.form.max_requests} requests.</p>
          <p>Link: <code aria-label="Sign-up link">{link}</code></p>
          <button type="button" className="quiet" onClick={() => setIssued(null)}>I copied it</button>
        </section>
      )}
      <table aria-label={manager ? "All sign-up forms" : "Your sign-up forms"}>
        <thead><tr><th>Form</th><th>Folder</th><th>Guests may</th><th>Status</th><th>Requests</th><th>Takes requests until</th><th><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {overview.forms.map((f) => (
            <tr key={f.id}>
              <td>{f.label}<br /><code className="help">{f.id}</code></td>
              <td><code>{f.namespace_root}</code></td>
              <td>{f.permissions.join(", ")} for {days(f.guest_expires_in_seconds)}</td>
              <td>{formStatusWords[f.status]}</td>
              <td>{f.requests} of {f.max_requests} ({f.pending_requests} waiting)</td>
              <td>{f.expires_at}</td>
              <td>{f.state === "open" && <button type="button" className="secondary" disabled={busy} onClick={() => close(f)} aria-label={`Close ${f.label}`}>Close</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {overview.forms.length === 0 && <p>No sign-up forms yet.</p>}
      <h3>Sign-up requests</h3>
      {approved && approved.passcode && (
        <section aria-label="Approved request passcode" className="notice-box">
          <h4>Send this passcode to {approved.request.name}</h4>
          <p>It is shown only once. Send it by a different route than the sign-up link, for example call them or write to <code>{approved.request.email}</code>. With it and the request link they kept, they collect their credential until {approved.invitation.expires_at}.</p>
          <p>Passcode: <code aria-label="Approval passcode">{approved.passcode}</code></p>
          <button type="button" className="quiet" onClick={() => setApproved(null)}>I sent it</button>
        </section>
      )}
      <label>Approval passcodes work for
        <select value={invitationLifetime} onChange={(e) => setInvitationLifetime(Number(e.target.value))}>
          {invitationLifetimes.map(([l, s]) => <option key={s} value={s}>{l}</option>)}
        </select>
      </label>
      <table aria-label={manager ? "All sign-up requests" : "Requests to your sign-up forms"}>
        <thead><tr><th>Person</th><th>Says</th><th>Form</th><th>Asked</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {overview.requests.map((r) => (
            <tr key={r.id}>
              <td>{r.name}<br /><code>{r.email}</code>{r.organization && <><br />{r.organization}</>}</td>
              <td className="pre-line">{r.message || <span className="help">No message</span>}</td>
              <td>{r.form_label}</td>
              <td>{r.created_at}</td>
              <td><span>{requestStatusWords[r.status]}</span>{r.decided_at && <><br /><span className="help">{r.decided_at}</span></>}</td>
              <td>
                {r.status === "pending" && mine(r.inviter_id) && <button type="button" disabled={busy} onClick={() => approve(r)} aria-label={`Approve ${r.name}`}>Approve</button>}
                {r.status === "pending" && mine(r.inviter_id) && mailable(r) && <button type="button" className="secondary" disabled={busy} onClick={() => approve(r, true)} aria-label={`Approve and email the passcode to ${r.email}`}>Approve and email the passcode</button>}
                {r.state === "pending" && (mine(r.inviter_id) || manager) && <button type="button" className="secondary" disabled={busy} onClick={() => decline(r)} aria-label={`Decline ${r.name}`}>Decline</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {overview.requests.length === 0 && <p>No sign-up requests yet.</p>}
    </section>
  );
}

const explainWith = (setError: (s: string) => void) => (e: unknown) =>
  setError(e instanceof ApiError ? registrationMessages[e.code] ?? "That did not work. Try again." : "That did not work. Try again.");

// The page a sign-up link opens. It reads the form from the URL fragment,
// removes it from the address bar and history, and records one request. The
// request link it shows once is the person's claim to collect an account.
export function GuestSignUp({ fragment }: { fragment: RegistrationFragment }) {
  const api = useRef(new Api()).current;
  const [form, setForm] = useState<PublicRegistrationForm | null>(null),
    [name, setName] = useState(""),
    [email, setEmail] = useState(""),
    [organization, setOrganization] = useState(""),
    [message, setMessage] = useState(""),
    [claim, setClaim] = useState<RegistrationClaim | null>(null),
    [error, setError] = useState(""),
    [copied, setCopied] = useState(false),
    [busy, setBusy] = useState(false);
  // One key per exact set of details, so a retry after a lost reply returns
  // the same request instead of a second one.
  const intent = useRef<{ meaning: string; key: string } | null>(null);
  const explain = explainWith(setError);
  useEffect(() => {
    history.replaceState(null, "", "/");
    const c = new AbortController();
    api.viewGuestRegistration(fragment, c.signal).then(setForm).catch((e) => !c.signal.aborted && explain(e));
    return () => c.abort();
  }, []);
  const input = { name: name.trim(), email: email.trim(), organization: organization.trim(), message };
  const valid = validRegistrationInput(input);
  async function submit() {
    if (busy || !valid) return;
    setBusy(true);
    setError("");
    const meaning = JSON.stringify(input);
    if (!intent.current || intent.current.meaning !== meaning) intent.current = { meaning, key: operationKey() };
    try {
      setClaim(await api.submitGuestRegistration(fragment, intent.current.key, input, form?.proof_bits ?? 16));
    } catch (e) {
      explain(e);
    } finally {
      setBusy(false);
    }
  }
  const link = claim?.claim ? requestLink(window.location.origin, { tenant: fragment.tenant, partner: fragment.partner, request: claim.request_id, claim: claim.claim }) : "";
  async function copy() {
    try {
      await navigator.clipboard.writeText(link);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <main id="main" className="share-recipient">
      <PartnerBrand tenant={fragment.tenant} partner={fragment.partner} />
      <h1>Ask for guest access</h1>
      {form && !claim && (
        <p className="help">
          {form.label}. If your request is approved, you get your own guest account that can {may(form.permissions)} for {days(form.guest_expires_in_seconds)}. Asking grants nothing by itself. This form takes requests until {form.expires_at}.
        </p>
      )}
      {error && <p role="alert">{error}</p>}
      {form && !claim && (
        <form aria-label="Ask for access" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          <label>Your name<input value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" maxLength={128} /></label>
          <label>Email address<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" maxLength={254} /></label>
          <label>Organization (optional)<input value={organization} onChange={(e) => setOrganization(e.target.value)} autoComplete="organization" maxLength={128} /></label>
          <label>Why you need access (optional)<textarea value={message} onChange={(e) => setMessage(e.target.value)} rows={4} maxLength={2000} /></label>
          <p className="help">The person who shared this form will see these details and may contact you to check who you are.</p>
          <button type="submit" className="primary" disabled={busy || !valid}>Send request</button>
        </form>
      )}
      {claim && claim.claim && (
        <section aria-label="Your request link">
          <h2>Save your request link now</h2>
          <p>Your request was sent. This link is shown only once, and it is how you collect your account if you are approved. Keep it private, like a password.</p>
          <p><code aria-label="Request link">{link}</code></p>
          <button type="button" onClick={() => void copy()}>Copy link</button>
          {copied && <span role="status"> Copied.</span>}
          <ol>
            <li>The person who shared the form decides within seven days. They may call you or write to {email.trim()} to check who you are.</li>
            <li>If they approve, they send you a passcode by a different route, such as a phone call or an email.</li>
            <li>Then open your request link and enter the passcode to get your credential.</li>
          </ol>
        </section>
      )}
      {claim && !claim.claim && (
        <p role="status">This request was already received earlier, but its link can be shown only once. If you did not save it, send a new request from the sign-up link.</p>
      )}
    </main>
  );
}

// The page a request link opens. It reads the claim from the URL fragment,
// removes it from the address bar and history, and shows what happened. Once
// approved, the claim is the invitation link, so the invitation page takes
// over and asks for the passcode.
export function GuestSignUpRequest({ fragment }: { fragment: RequestFragment }) {
  const api = useRef(new Api()).current;
  const [status, setStatus] = useState<RegistrationStatus | null>(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const explain = explainWith(setError);
  async function check(signal?: AbortSignal) {
    setBusy(true);
    setError("");
    try {
      setStatus(await api.guestRegistrationStatus(fragment, signal));
    } catch (e) {
      if (!signal?.aborted) explain(e);
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    history.replaceState(null, "", "/");
    const c = new AbortController();
    void check(c.signal);
    return () => c.abort();
  }, []);
  if (status?.invitation?.status === "pending")
    return <InvitationRedeem fragment={{ tenant: fragment.tenant, partner: fragment.partner, invitation: status.invitation.id, secret: fragment.claim }} />;
  const words = !status
    ? ""
    : status.status === "pending"
      ? `Your request is waiting for a decision. If nobody decides by ${status.expires_at}, it expires.`
      : status.status === "expired"
        ? "Nobody decided your request within seven days, so it expired. You can ask again with the sign-up link."
        : status.status === "declined"
          ? "Your request was declined. Nothing was granted."
          : status.invitation?.status === "redeemed"
            ? "You already collected your credential with this link. Sign in with your saved credential file."
            : "Your request was approved, but its passcode can no longer be used (it expired, was locked after wrong tries, or was replaced). Ask the person who approved you to send a new invitation.";
  return (
    <main id="main" className="share-recipient">
      <PartnerBrand tenant={fragment.tenant} partner={fragment.partner} />
      <h1>Your guest access request</h1>
      {error && <p role="alert">{error}</p>}
      {status && <p role="status">{words}</p>}
      {status?.status === "pending" && <button type="button" disabled={busy} onClick={() => void check()}>Check again</button>}
      <p className="help">Keep your request link private. Open it again any time to see what happened.</p>
    </main>
  );
}
