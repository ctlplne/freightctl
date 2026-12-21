import { useEffect, useRef, useState } from "react";
import { PartnerBrand } from "./branding";
import { Api } from "./api";
import { ApiError, asAccountPage, type Account, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { operationKey } from "./crypto";
import { mailDomain, validMailAddress, validPasscode } from "./share-types";
import { mailWords, shareMessages } from "./shares";
import { GuestSignUps } from "./guest-registration";
import { FolderPicker } from "./folder-picker";
import {
  folderWithin,
  guestPermissions,
  invitationLink,
  maxGuestDays,
  maxGuestFolders,
  maxGuestsPerInviter,
  validDelegationInput,
  validFolder,
  validGuestInput,
  type Guest,
  type GuestCredential,
  type GuestDelegation,
  type GuestIssue,
  type GuestOverview,
  type GuestPermission,
  type InvitationFragment,
} from "./guest-types";

// Refusals only guest accounts return, in words that say what to do next.
export const guestMessages: Record<string, string> = {
  invitation_mail_unavailable: "This server does not email invitations. Copy the link and send it yourself.",
  invitation_mail_recipient_not_allowed: "This server may email invitations only to the listed domains. Leave the email empty and send the link yourself, or ask an administrator to add the domain.",
  invitation_mail_failed: "The mail server refused or did not answer, so this link was withdrawn. A guest's first invitation closes that new guest; invite them again. An existing pending guest stays invited and can be re-invited. An active guest keeps their credential and can use Recover again.",
  invitation_not_ready: "This invitation is not ready yet: its email has not been confirmed. Try again in a minute; if it keeps failing, ask the person who invited you for a new one.",
  invalid_guest_command: "That guest request was not valid. Check the name (plain text, at most 128 characters), that the folder starts with / and sits inside a folder delegated to you, the permissions, and the lifetimes (the invitation cannot outlive the account).",
  guest_not_found: "This guest does not exist, or you did not invite them.",
  guest_not_delegated: "That is outside what you may grant. You can invite guests only into folders an account manager delegated to you, with no more than the delegated permissions and days, and only folders that exist. An account manager can change your delegation.",
  guest_limit: "You have reached your limit of open guests. Revoke a guest you no longer need, or ask an account manager to raise the limit.",
  guest_closed: "This guest cannot take that action in its current state. Re-invite one still waiting to accept, Recover one already active, or invite a new guest after revocation or expiry.",
  invitation_not_found: "This invitation does not exist. Check that you copied the whole link.",
  invitation_passcode_rejected: "That passcode was not accepted. Check it with the person who invited you. Five wrong tries lock the invitation.",
  invitation_expired: "This invitation has expired. Ask the person who invited you for a new link.",
  invitation_used: "This invitation was used or replaced. Each link works once; ask the person who invited you for a new one.",
  invitation_locked: "This invitation is locked after five wrong passcodes. Ask the person who invited you for a new link.",
  invitation_unavailable: "This invitation no longer works: the guest was revoked, or the inviter's own access changed. Ask the person who invited you.",
};

const manager = (s: Session) => s.identity.permissions.includes("admin") && s.identity.permissions.includes("accounts_manage");
// Anyone who can list and read may hold a delegation; the panel says so when
// they do not. Account managers also see the delegation controls.
export function guestsAllowed(session: Session): boolean {
  const p = session.identity.permissions;
  return manager(session) || (p.includes("list") && p.includes("read"));
}

const accountLifetimes: [string, number][] = [["1 day", 86400], ["7 days", 7 * 86400], ["14 days", 14 * 86400], ["30 days", 30 * 86400]];
const invitationLifetimes: [string, number][] = [["1 hour", 3600], ["1 day", 86400], ["7 days", 7 * 86400]];
const permissionWords: Record<GuestPermission, string> = { list: "See the folder's contents", read: "Download files", write: "Upload files" };
const statusWords: Record<Guest["status"], string> = {
  invited: "Invited, not yet signed up",
  active: "Active",
  expired: "Expired",
  suspended: "Suspended (delegation changed)",
  revoked: "Revoked",
};
const invitationWords: Record<Guest["invitations"][number]["status"], string> = {
  pending: "waiting to be used",
  expired: "expired unused",
  redeemed: "used",
  locked: "locked (wrong passcodes)",
  withdrawn: "replaced or withdrawn",
};
const sorted = (p: GuestPermission[]) => guestPermissions.filter((v) => p.includes(v));

function Permissions({ value, allowed, onChange, legend }: { value: GuestPermission[]; allowed: readonly GuestPermission[]; onChange: (p: GuestPermission[]) => void; legend: string }) {
  return (
    <fieldset>
      <legend>{legend}</legend>
      {allowed.map((p) => (
        <label key={p} className="schedule-checkbox">
          <input type="checkbox" checked={value.includes(p)} onChange={(e) => onChange(sorted(e.target.checked ? [...value, p] : value.filter((v) => v !== p)))} />
          {permissionWords[p]} ({p})
        </label>
      ))}
    </fieldset>
  );
}

// Guest accounts: a temporary account for someone outside the company, kept
// inside one folder an account manager delegated to the inviter. The guest
// signs up once with a link and a passcode and gets their own credential.
export function GuestAccounts({ api, session, onError, onNotice }: { api: Api; session: Session; onError: (error: unknown) => void; onNotice: (message: string) => void }) {
  const [overview, setOverview] = useState<GuestOverview | null>(null),
    [delegations, setDelegations] = useState<GuestDelegation[]>([]),
    [label, setLabel] = useState(""),
    [folder, setFolder] = useState(""),
    [permissions, setPermissions] = useState<GuestPermission[]>(["list", "read"]),
    [lifetime, setLifetime] = useState(7 * 86400),
    [invitationLifetime, setInvitationLifetime] = useState(86400),
    [mailTo, setMailTo] = useState(""),
    [recovering, setRecovering] = useState<Guest | null>(null),
    [recoverMail, setRecoverMail] = useState(""),
    [issued, setIssued] = useState<GuestIssue | null>(null),
    [inviter, setInviter] = useState(""),
    [folders, setFolders] = useState(""),
    [choosingFolder, setChoosingFolder] = useState(false),
    [delegated, setDelegated] = useState<GuestPermission[]>(["list", "read"]),
    [maxDays, setMaxDays] = useState(7),
    [maxGuests, setMaxGuests] = useState(10),
    [busy, setBusy] = useState(false),
    [reload, setReload] = useState(0),
    // The partner's active accounts (first page), so a manager chooses the
    // inviter by name instead of copying its ID; typing an ID still works.
    [accounts, setAccounts] = useState<Account[]>([]);
  const nonce = useRef(operationKey());
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current = () => api.session === session && owner.current === stamp;
  const isManager = manager(session);
  // An account's label with the start of its ID, so two accounts with the
  // same label can be told apart.
  const accountName = (a: Account) => `${a.label || "account"} (${a.id.slice(0, 8)})`;
  const named = (id: string) => {
    const a = accounts.find((x) => x.id === id);
    return a ? a.label || "account" : "";
  };
  async function run<T>(work: () => Promise<T>, done: (value: T) => void) {
    if (busy) return;
    setBusy(true);
    try {
      const value = await work();
      if (current()) done(value);
    } catch (error) {
      if (current()) {
        if (error instanceof ApiError && error.code === "invitation_mail_failed") {
          // The server withdrew this exact invitation. A new click must
          // issue a new keyed invitation, not replay the failed mail.
          nonce.current = operationKey();
          setIssued(null);
          setReload((v) => v + 1);
        }
        onError(error);
      }
    } finally {
      if (current()) setBusy(false);
    }
  }
  useEffect(() => {
    const c = new AbortController();
    api.guests(c.signal).then((o) => current() && setOverview(o)).catch((e) => current() && !c.signal.aborted && onError(e));
    if (isManager) api.guestDelegations(c.signal).then((d) => current() && setDelegations(d)).catch((e) => current() && !c.signal.aborted && onError(e));
    if (isManager)
      api.request(`${api.prefix}/accounts?limit=50&after=`, { signal: c.signal }, asAccountPage)
        .then((p) => current() && setAccounts(p.accounts.filter((a) => a.state === "active" && a.id !== session.identity.actor_id)))
        .catch((e) => current() && !c.signal.aborted && onError(e));
    return () => c.abort();
  }, [api, session, reload]);
  const delegation = overview?.delegation?.state === "active" ? overview.delegation : null;
  const mailDomains = overview?.mail_domains ?? [];
  const mailing = mailTo.trim() !== "";
  const mailOK = !mailing || (validMailAddress(mailTo.trim()) && mailDomains.includes(mailDomain(mailTo.trim())));
  const input = { label, namespace_root: folder, permissions, expires_in_seconds: lifetime, invitation_expires_in_seconds: invitationLifetime, ...(mailing ? { mail_to: mailTo.trim() } : {}) };
  const valid = validGuestInput(input, delegation) && mailOK;
  const folderList = folders.split("\n").map((f) => f.trim()).filter((f) => f !== "");
  const delegationInput = { inviter_id: inviter, folders: folderList, permissions: delegated, max_days: maxDays, max_guests: maxGuests };
  const delegationValid = validDelegationInput(delegationInput);
  const existing = delegations.find((d) => d.inviter_id === inviter);
  const fragment = (i: GuestIssue): InvitationFragment | null => (i.link_secret ? { tenant: session.identity.tenant_id, partner: session.identity.partner_id, invitation: i.invitation.id, secret: i.link_secret } : null);
  function invite() {
    void run(() => api.inviteGuest(input, nonce.current), (issue) => {
      nonce.current = operationKey();
      setIssued(issue);
      setMailTo("");
      setReload((v) => v + 1);
      onNotice(issue.replayed ? "That guest was already invited. The link and passcode were shown once and cannot be shown again; use Re-invite to send a new invitation."
        : issue.invitation.mail?.state === "sent" ? `Invited ${issue.guest.label} and emailed the link to ${issue.invitation.mail.address}. Give them the passcode another way, for example by phone: it is not in the email. It is shown only once.`
        : `Invited ${issue.guest.label}. Copy the link and the passcode now: they are shown only once.`);
    });
  }
  const recoverMailing = recoverMail.trim() !== "";
  const recoverMailOK = !recoverMailing || (validMailAddress(recoverMail.trim()) && mailDomains.includes(mailDomain(recoverMail.trim())));
  function recover(g: Guest) {
    const to = recoverMail.trim();
    const pending = g.status === "invited";
    void run(() => pending ? api.reinviteGuest(g.id, g.revision, invitationLifetime, nonce.current, to === "" ? undefined : to)
      : api.recoverGuest(g.id, g.revision, invitationLifetime, nonce.current, to === "" ? undefined : to), (issue) => {
      nonce.current = operationKey();
      setIssued(issue);
      setRecovering(null);
      setRecoverMail("");
      setReload((v) => v + 1);
      onNotice(issue.replayed ? "That invitation was already issued. Its link and passcode were shown once."
        : issue.invitation.mail?.state === "sent" ? `New invitation for ${g.label} emailed to ${issue.invitation.mail.address}. Give them the passcode another way, for example by phone: it is not in the email. Any older unused invitation stopped working.${pending ? " Their guest account stays the same." : " When they use this one, their old credential stops working."}`
        : `New invitation for ${g.label}. Any older unused invitation stopped working.${pending ? " Their guest account stays the same." : " When they use this one, their old credential stops working."}`);
    });
  }
  function revoke(g: Guest) {
    void run(() => api.revokeGuest(g.id, g.revision), () => {
      setReload((v) => v + 1);
      onNotice(`Revoked ${g.label}. Their credential, browser sessions and unused invitations stopped working.`);
    });
  }
  function delegate() {
    void run(() => api.setGuestDelegation(delegationInput, existing?.revision ?? 0), (r) => {
      setReload((v) => v + 1);
      onNotice(r.replayed ? "That delegation was already saved." : `Saved the delegation. That account may now invite up to ${r.delegation.max_guests} guests into ${r.delegation.folders.join(", ")}. Guests outside a narrowed delegation are suspended, not deleted.`);
    });
  }
  function withdraw(d: GuestDelegation) {
    void run(() => api.withdrawGuestDelegation(d.inviter_id, d.revision), () => {
      setReload((v) => v + 1);
      onNotice("Withdrew the delegation. That account's guests are suspended until it is granted again; revoke them to end them for good.");
    });
  }
  const shown = issued ? fragment(issued) : null;
  return (
    <section aria-label="Guest accounts" className="panel">
      <h2>Guest accounts</h2>
      <p className="help">
        A guest account is a temporary account for someone outside your company. It can reach one folder, with only the permissions you choose, until it expires. You send an invitation link and a passcode by different routes; the guest uses them once to get their own credential. Folder permissions still apply inside the folder: to let a guest upload, the folder must allow its group to write.
      </p>
      {overview && !delegation && (
        <p role="note">{overview.delegation?.state === "withdrawn" ? "Your guest delegation was withdrawn, so your guests are suspended." : "No folders are delegated to you for guests."} An account manager can delegate folders to you.</p>
      )}
      {delegation && (
        <>
          <p>
            You may invite up to {delegation.max_guests} guests ({delegation.open_guests} open) for at most {delegation.max_days} days into: <code>{delegation.folders.join(", ")}</code>. Permissions you may give: {delegation.permissions.join(", ")}.
          </p>
          <form aria-label="Invite a guest" onSubmit={(e) => { e.preventDefault(); if (valid) invite(); }}>
            <label>Guest name<input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Acme auditor" autoComplete="off" /></label>
            <label>Folder
              <input value={folder} onChange={(e) => setFolder(e.target.value.trim())} list="guest-folders" placeholder={delegation.folders[0]} spellCheck={false} autoComplete="off" aria-describedby="guest-folder-help" />
            </label>
            <datalist id="guest-folders">{delegation.folders.map((f) => <option key={f} value={f} />)}</datalist>
            <p id="guest-folder-help" className="help">A delegated folder or one inside it. It must already exist.</p>
            {folder !== "" && (!validFolder(folder) || !delegation.folders.some((f) => folderWithin(folder, f))) && <p role="note">That folder is not inside a folder delegated to you.</p>}
            <Permissions legend="The guest may" value={permissions} allowed={delegation.permissions} onChange={setPermissions} />
            <label>Account expires after
              <select value={lifetime} onChange={(e) => setLifetime(Number(e.target.value))}>
                {accountLifetimes.filter(([, s]) => s <= delegation.max_days * 86400).map(([l, s]) => <option key={s} value={s}>{l}</option>)}
              </select>
            </label>
            <label>Invitation expires after
              <select value={invitationLifetime} onChange={(e) => setInvitationLifetime(Number(e.target.value))}>
                {invitationLifetimes.map(([l, s]) => <option key={s} value={s}>{l}</option>)}
              </select>
            </label>
            {mailDomains.length > 0 && (
              <>
                <label>Email the invitation to (optional)<input type="email" value={mailTo} onChange={(e) => setMailTo(e.target.value)} placeholder={"name@" + mailDomains[0]} autoComplete="off" spellCheck={false} aria-describedby="guest-mail-help" /></label>
                <p id="guest-mail-help" className="help">
                  freightctl emails the link, never the passcode, and only to addresses at {mailDomains.join(", ")}. The invitation opens once the mail server has taken the email; if it refuses, the invitation is withdrawn and the new guest closed, so you can invite them again.
                </p>
                {mailing && !mailOK && <p role="status">Use an address at {mailDomains.join(", ")}.</p>}
              </>
            )}
            <button type="submit" disabled={busy || !valid}>Invite guest</button>
          </form>
        </>
      )}
      {issued && shown && (
        <section aria-label="New guest invitation" className="notice-box">
          <h3>Copy these now</h3>
          <p>They are shown only once. freightctl keeps only their fingerprints. The link works once, until {issued.invitation.expires_at}.</p>
          <p>Link: <code aria-label="Invitation link">{invitationLink(window.location.origin, shown)}</code></p>
          <p>Passcode: <code aria-label="Invitation passcode">{issued.passcode}</code></p>
          <button type="button" className="quiet" onClick={() => setIssued(null)}>I copied them</button>
        </section>
      )}
      <table aria-label={isManager ? "All guests" : "Your guests"}>
        <thead><tr><th>Guest</th><th>Folder</th><th>May</th><th>Status</th><th>Latest invitation</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {(overview?.guests ?? []).map((g) => {
            const latest = g.invitations[0];
            const mine = g.inviter_id === session.identity.actor_id;
            return (
              <tr key={g.id}>
                <td>{g.label}<br /><code className="help">{g.id}</code></td>
                <td><code>{g.namespace_root}</code></td>
                <td>{g.permissions.join(", ")}</td>
                <td>{statusWords[g.status]}</td>
                <td>{latest ? `${latest.purpose === "recover" ? "Recovery" : "Invitation"} ${invitationWords[latest.status]}${latest.passcode_failures ? `, ${latest.passcode_failures} wrong passcodes` : ""}${latest.mail ? `, ${mailWords(latest.mail)}` : ""}` : "None"}</td>
                <td>{g.expires_at}</td>
                <td>
                  {mine && g.status === "active" && <button type="button" className="secondary" disabled={busy} onClick={() => { setRecovering(g); setRecoverMail(""); setIssued(null); }} aria-label={`Recover ${g.label} with a new invitation`}>Recover</button>}
                  {mine && g.status === "invited" && <button type="button" className="secondary" disabled={busy} onClick={() => { setRecovering(g); setRecoverMail(""); setIssued(null); }} aria-label={`Re-invite ${g.label} with a new invitation`}>Re-invite</button>}
                  {g.state !== "revoked" && <button type="button" className="secondary" disabled={busy} onClick={() => revoke(g)} aria-label={`Revoke ${g.label}`}>Revoke</button>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {overview && overview.guests.length === 0 && <p>No guests yet.</p>}
      {recovering && (
        <form aria-label={`${recovering.status === "invited" ? "Re-invite" : "Recover"} ${recovering.label}`} className="notice-box" onSubmit={(e) => { e.preventDefault(); if (recoverMailOK) recover(recovering); }}>
          <h3>{recovering.status === "invited" ? "Re-invite" : "Recover"} {recovering.label}</h3>
          <p className="help">A new invitation link and passcode replace any unused invitation. {recovering.status === "invited" ? "Their guest account stays the same; they can accept the new link once." : `When ${recovering.label} uses it, their old credential stops working.`}</p>
          {mailDomains.length > 0 && (
            <>
              <label>Email the new invitation to (optional)<input type="email" value={recoverMail} onChange={(e) => setRecoverMail(e.target.value)} placeholder={"name@" + mailDomains[0]} autoComplete="off" spellCheck={false} aria-describedby="guest-recover-mail-help" /></label>
              <p id="guest-recover-mail-help" className="help">
                freightctl emails the link, never the passcode, and only to addresses at {mailDomains.join(", ")}. If the mail server refuses or does not answer, the new invitation is withdrawn; {recovering.status === "invited" ? "the guest stays invited" : "the current credential keeps working"}.
              </p>
              {recoverMailing && !recoverMailOK && <p role="status">Use an address at {mailDomains.join(", ")}.</p>}
            </>
          )}
          <button type="submit" disabled={busy || !recoverMailOK}>{recovering.status === "invited" ? "Send new invitation" : "Send recovery"}</button>
          <button type="button" className="quiet" onClick={() => setRecovering(null)}>Cancel</button>
        </form>
      )}
      <GuestSignUps api={api} session={session} delegation={delegation} manager={isManager} mailDomains={mailDomains} onError={onError} onNotice={onNotice} onChanged={() => setReload((v) => v + 1)} />
      {isManager && (
        <section aria-label="Guest delegations">
          <h3>Who may invite guests</h3>
          <p className="help">
            Delegate folders to a regular account so it can invite guests there. The account must already reach each folder itself. Narrowing or withdrawing a delegation suspends guests outside it at once; granting it again resumes them. Revoking a guest ends it for good.
          </p>
          <form aria-label="Delegate guest folders" onSubmit={(e) => { e.preventDefault(); if (delegationValid) delegate(); }}>
            <label>Choose the inviter
              <select value={accounts.some((a) => a.id === inviter) ? inviter : ""} onChange={(e) => setInviter(e.target.value)}>
                <option value="">{accounts.length ? "Choose an account…" : "No other active accounts listed"}</option>
                {accounts.map((a) => (
                  <option key={a.id} value={a.id}>{accountName(a)}</option>
                ))}
              </select>
            </label>
            <label>Inviter account ID<input value={inviter} onChange={(e) => setInviter(e.target.value.trim())} spellCheck={false} autoComplete="off" /></label>
            <label>Folders, one per line (at most {maxGuestFolders})<textarea value={folders} onChange={(e) => setFolders(e.target.value)} rows={3} spellCheck={false} placeholder="/clients/acme" /></label>
            <button type="button" className="secondary" aria-expanded={choosingFolder} disabled={folderList.length >= maxGuestFolders} onClick={() => setChoosingFolder(!choosingFolder)}>Add a folder from Files</button>
            {choosingFolder && (
              <FolderPicker api={api} start="/" exclude={[]} onPick={(path) => {
                // The picked folder joins the list once; the list stays the
                // single source the delegation is saved from.
                if (!folderList.includes(path) && folderList.length < maxGuestFolders) setFolders([...folderList, path].join("\n"));
                setChoosingFolder(false);
              }} />
            )}
            <Permissions legend="Guests may be given" value={delegated} allowed={guestPermissions} onChange={setDelegated} />
            <label>Longest guest lifetime in days<input type="number" min={1} max={maxGuestDays} value={maxDays} onChange={(e) => setMaxDays(Number(e.target.value))} /></label>
            <label>Most open guests<input type="number" min={1} max={maxGuestsPerInviter} value={maxGuests} onChange={(e) => setMaxGuests(Number(e.target.value))} /></label>
            <button type="submit" disabled={busy || !delegationValid}>{existing ? "Change delegation" : "Delegate"}</button>
          </form>
          <table aria-label="Guest delegations">
            <thead><tr><th>Inviter</th><th>Folders</th><th>May give</th><th>Days</th><th>Guests</th><th>State</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {delegations.map((d) => (
                <tr key={d.inviter_id}>
                  <td>{named(d.inviter_id)} <code>{d.inviter_id}</code></td>
                  <td>{d.folders.join(", ")}</td>
                  <td>{d.permissions.join(", ")}</td>
                  <td>{d.max_days}</td>
                  <td>{d.open_guests} of {d.max_guests}</td>
                  <td>{d.state === "active" ? "Active" : "Withdrawn"}</td>
                  <td>
                    <button type="button" className="quiet" disabled={busy} onClick={() => { setInviter(d.inviter_id); setFolders(d.folders.join("\n")); setDelegated(d.permissions); setMaxDays(d.max_days); setMaxGuests(d.max_guests); }} aria-label={`Edit delegation for ${d.inviter_id}`}>Edit</button>
                    {d.state === "active" && <button type="button" className="secondary" disabled={busy} onClick={() => withdraw(d)} aria-label={`Withdraw delegation for ${d.inviter_id}`}>Withdraw</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {delegations.length === 0 && <p>No delegations yet.</p>}
        </section>
      )}
    </section>
  );
}

// The guest's page. It reads the invitation from the URL fragment, removes it
// from the address bar and history, asks for the passcode, and hands over the
// guest's own credential once, as a file to save.
export function InvitationRedeem({ fragment }: { fragment: InvitationFragment }) {
  const api = useRef(new Api()).current;
  const [passcode, setPasscode] = useState(""),
    [credential, setCredential] = useState<GuestCredential | null>(null),
    [saved, setSaved] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    history.replaceState(null, "", "/");
  }, []);
  const explain = (e: unknown) => setError(e instanceof ApiError ? guestMessages[e.code] ?? shareMessages[e.code] ?? "That did not work. Try again." : "That did not work. Try again.");
  async function redeem() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      setCredential(await api.redeemInvitation(fragment, passcode.trim()));
      setPasscode("");
    } catch (e) {
      explain(e);
    } finally {
      setBusy(false);
    }
  }
  function save(c: GuestCredential) {
    const name = `freightctl-guest-${c.account_id.slice(0, 8)}.credential`;
    const url = URL.createObjectURL(new Blob([c.credential + "\n"], { type: "application/octet-stream" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.hidden = true;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setSaved(name);
  }
  function done() {
    // Drop the only browser copy of the credential before signing in.
    setCredential(null);
    window.location.assign("/");
  }
  return (
    <main id="main" className="share-recipient">
      <PartnerBrand tenant={fragment.tenant} partner={fragment.partner} />
      <h1>Accept a guest invitation</h1>
      <p className="help">Someone invited you to exchange files with them. Enter the passcode they sent you separately. You will get your own credential, a small file that works like a password. It is shown only once.</p>
      {error && <p role="alert">{error}</p>}
      {!credential && (
        <form aria-label="Accept invitation with passcode" onSubmit={(e) => { e.preventDefault(); void redeem(); }}>
          <label>Passcode<input value={passcode} onChange={(e) => setPasscode(e.target.value)} autoComplete="one-time-code" spellCheck={false} /></label>
          <button type="submit" className="primary" disabled={busy || !validPasscode(passcode.trim())}>Accept invitation</button>
        </form>
      )}
      {credential && (
        <section aria-label="Your guest credential">
          <h2>Welcome, {credential.label}</h2>
          <p>
            You can {credential.permissions.map((p) => permissionWords[p].toLowerCase()).join(", ")} in <code>{credential.namespace_root}</code> until {credential.expires_at}.
            {credential.purpose === "recover" ? " This replaces your old credential, which no longer works." : ""}
          </p>
          <ol>
            <li>
              Save your credential file. Keep it private; anyone with it can act as you until it expires.{" "}
              <button type="button" onClick={() => save(credential)}>Download credential file</button>
              {saved && <span role="status"> Saved as {saved}.</span>}
            </li>
            <li>
              Sign in with Tenant ID <code aria-label="Tenant ID to sign in with">{credential.tenant_id}</code> and Partner ID <code aria-label="Partner ID to sign in with">{credential.partner_id}</code>, and choose the saved file as the account credential file.
            </li>
          </ol>
          <button type="button" className="secondary" disabled={!saved} onClick={done}>I saved it: go to sign in</button>
        </section>
      )}
    </main>
  );
}
