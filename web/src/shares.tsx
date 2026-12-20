import { useEffect, useRef, useState } from "react";
import { PartnerBrand } from "./branding";
import { Api } from "./api";
import { ApiError, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { operationKey } from "./crypto";
import { shareLink, validPasscode, validRecipient, validShareFileName, type Share, type ShareAdmission, type ShareFragment, type ShareIssue } from "./share-types";

// Refusals the share routes return, in words that say what to do next.
export const shareMessages: Record<string, string> = {
  invalid_share_command: "That link request was not valid. Check the file ID, the name to save as (one name, no slashes), the recipient and the limits.",
  invalid_share_passcode: "Enter the ten-character passcode you were given, like K7M2Q-9XRTB.",
  share_not_found: "This link does not exist. Check that you copied the whole link.",
  share_passcode_rejected: "That passcode was not accepted. Check it with the sender. Five wrong tries lock the link.",
  share_expired: "This link has expired. Ask the sender for a new one.",
  share_used_up: "This link has no downloads left. Ask the sender for a new one.",
  share_recalled: "The sender recalled this link.",
  share_locked: "This link is locked after five wrong passcodes. Ask the sender for a new one.",
  share_ticket_expired: "That download was not started in time, or was already used. Enter the passcode again (it uses another download).",
  share_unavailable: "This link no longer works: the sender's access to the file changed. Ask the sender for a new one.",
  share_limit: "You already have 200 open links. Recall some first.",
  share_capacity_busy: "The server is busy with other downloads. Try again in a few seconds.",
};

export function sharesAllowed(session: Session): boolean {
  return ["read", "deliver"].every((p) => session.identity.permissions.includes(p));
}

const lifetimes: [string, number][] = [["1 hour", 3600], ["1 day", 86400], ["7 days", 7 * 86400], ["30 days", 30 * 86400]];
const statusWords: Record<Share["status"], string> = {
  available: "Available",
  expired: "Expired",
  used_up: "All downloads used",
  locked: "Locked (wrong passcodes)",
  recalled: "Recalled",
};
const bytes = (n: number) => (n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / (1 << 20)).toFixed(1)} MiB`);

// Share links: a locker key for someone without an account. The creator
// picks one exact file revision, who it is for, how long and how many
// downloads; the link and a separate passcode are shown once.
export function ShareLinks({ api, session, onError, onNotice, initialFileID, initialFileName }: { api: Api; session: Session; onError: (error: unknown) => void; onNotice: (message: string) => void; initialFileID?: string; initialFileName?: string }) {
  const [list, setList] = useState<Share[]>([]),
    [fileID, setFileID] = useState(initialFileID ?? ""),
    [fileName, setFileName] = useState(initialFileName ?? ""),
    [recipient, setRecipient] = useState(""),
    [lifetime, setLifetime] = useState(86400),
    [max, setMax] = useState(1),
    [issued, setIssued] = useState<ShareIssue | null>(null),
    [detail, setDetail] = useState<Share | null>(null),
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
    api.shares(c.signal).then((s) => current() && setList(s)).catch((e) => current() && !c.signal.aborted && onError(e));
    return () => c.abort();
  }, [api, session, reload]);
  const valid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(fileID) && validShareFileName(fileName) && validRecipient(recipient) && max >= 1 && max <= 20;
  function create() {
    void run(() => api.createShare({ file_id: fileID, file_name: fileName, recipient, expires_in_seconds: lifetime, max_downloads: max }, nonce.current), (issue) => {
      nonce.current = operationKey();
      setIssued(issue);
      setReload((v) => v + 1);
      onNotice(issue.replayed ? "That link was already created. Its link and passcode were shown once and cannot be shown again; recall it and create a new one if they were lost." : "Link created. Copy the link and the passcode now: they are shown only once.");
    });
  }
  function recall(s: Share) {
    void run(() => api.recallShare(s.id, s.revision), (r) => {
      setDetail(detail && detail.id === s.id ? r.share : detail);
      setReload((v) => v + 1);
      onNotice(`Recalled the link for ${s.recipient}. It no longer works, and a download in progress stops.`);
    });
  }
  function inspect(s: Share) {
    void run(() => api.shareStatus(s.id), setDetail);
  }
  const fragment: ShareFragment | null = issued?.link_secret ? { tenant: session.identity.tenant_id, partner: session.identity.partner_id, share: issued.share.id, secret: issued.link_secret } : null;
  return (
    <section aria-label="Share links" className="panel">
      <h2>Share links</h2>
      <p className="help">
        Give someone without an account one exact version of one file. The link works until it expires, its downloads are used, or you recall it. It also stops if your own credential or access changes. Send the link and the passcode by different routes, for example email and a phone call.
      </p>
      <form aria-label="Create a share link" onSubmit={(e) => { e.preventDefault(); if (valid) create(); }}>
        <label>File ID<input value={fileID} onChange={(e) => setFileID(e.target.value.trim())} spellCheck={false} autoComplete="off" /></label>
        <label>Save as<input value={fileName} onChange={(e) => setFileName(e.target.value)} placeholder="report.csv" autoComplete="off" /></label>
        <label>Recipient<input value={recipient} onChange={(e) => setRecipient(e.target.value)} placeholder="Acme receiving desk" autoComplete="off" /></label>
        <label>Expires after
          <select value={lifetime} onChange={(e) => setLifetime(Number(e.target.value))}>
            {lifetimes.map(([label, seconds]) => <option key={seconds} value={seconds}>{label}</option>)}
          </select>
        </label>
        <label>Downloads allowed<input type="number" min={1} max={20} value={max} onChange={(e) => setMax(Number(e.target.value))} /></label>
        <button type="submit" disabled={busy || !valid}>Create link</button>
      </form>
      {issued && fragment && (
        <section aria-label="New share link" className="notice-box">
          <h3>Copy these now</h3>
          <p>They are shown only once. freightctl keeps only their fingerprints.</p>
          <p>Link: <code aria-label="Share link">{shareLink(window.location.origin, fragment)}</code></p>
          <p>Passcode: <code aria-label="Share passcode">{issued.passcode}</code></p>
          <button type="button" className="quiet" onClick={() => setIssued(null)}>I copied them</button>
        </section>
      )}
      <table aria-label="Your share links">
        <thead><tr><th>Recipient</th><th>File</th><th>Status</th><th>Downloads</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {list.map((s) => (
            <tr key={s.id}>
              <td>{s.recipient}</td>
              <td>{s.file_name}</td>
              <td>{statusWords[s.status]}</td>
              <td>{s.downloads} of {s.max_downloads} used, {s.completed_retrievals} completed</td>
              <td>{s.expires_at}</td>
              <td>
                <button type="button" className="quiet" disabled={busy} onClick={() => inspect(s)} aria-label={`Details for ${s.recipient}`}>Details</button>
                {(s.state === "active" || s.state === "locked") && <button type="button" className="secondary" disabled={busy} onClick={() => recall(s)} aria-label={`Recall link for ${s.recipient}`}>Recall</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.length === 0 && <p>No share links yet.</p>}
      {detail && (
        <section aria-label="Share link details">
          <h3>{detail.recipient}: {detail.file_name}</h3>
          <p>{statusWords[detail.status]}. Revision SHA-256 <code>{detail.file_sha256}</code>, {bytes(detail.file_size)}. Wrong passcodes since the last download: {detail.passcode_failures}.</p>
          <p className="help">Issued is not received. Each download is listed below: "completed" means freightctl sent every byte, not that the recipient kept the file.</p>
          <ol aria-label="Download attempts">
            {(detail.retrievals ?? []).map((r) => (
              <li key={r.id}>{r.state === "completed" ? "Completed" : r.state === "interrupted" ? `Interrupted after ${bytes(r.bytes_sent)}` : r.state === "started" ? "Started, outcome not recorded" : "Passcode accepted, download never requested"}{r.resumes ? `, resumed ${r.resumes === 1 ? "once" : `${r.resumes} times`} (${bytes(r.bytes_total ?? 0)} streamed in all)` : ""} (passcode accepted {r.admitted_at})</li>
            ))}
          </ol>
          {(detail.retrievals ?? []).length === 0 && <p>Not downloaded yet.</p>}
        </section>
      )}
    </section>
  );
}

// The recipient's page. It reads the link from the URL fragment, removes it
// from the address bar and history, asks for the passcode, and saves the
// file as an ordinary browser download; bytes never pass through scripts.
export function ShareRecipient({ fragment }: { fragment: ShareFragment }) {
  const api = useRef(new Api()).current;
  const [passcode, setPasscode] = useState(""),
    [admission, setAdmission] = useState<ShareAdmission | null>(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const anchor = useRef<HTMLAnchorElement | null>(null);
  useEffect(() => {
    history.replaceState(null, "", "/");
  }, []);
  useEffect(() => {
    if (admission) anchor.current?.click();
  }, [admission]);
  async function download() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      setAdmission(null);
      setAdmission(await api.admitShare(fragment, passcode.trim()));
      setPasscode("");
    } catch (e) {
      setError(e instanceof ApiError ? shareMessages[e.code] ?? "The download could not start. Try again." : "The download could not start. Try again.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <main id="main" className="share-recipient">
      <PartnerBrand tenant={fragment.tenant} partner={fragment.partner} />
      <h1>Download a shared file</h1>
      <p className="help">Someone sent you this link and a separate passcode. Enter the passcode to save the file. Each try that is accepted uses one of the link's downloads.</p>
      {error && <p role="alert">{error}</p>}
      <form aria-label="Download with passcode" onSubmit={(e) => { e.preventDefault(); void download(); }}>
        <label>Passcode<input value={passcode} onChange={(e) => setPasscode(e.target.value)} autoComplete="one-time-code" spellCheck={false} /></label>
        <button type="submit" className="primary" disabled={busy || !validPasscode(passcode.trim())}>Download</button>
      </form>
      {admission && (
        <section aria-label="Download started" role="status">
          <p>Saving <strong>{admission.file_name}</strong> ({bytes(admission.file_size)}). Downloads left on this link: {admission.downloads_remaining}.</p>
          <p className="help">To check the file, its SHA-256 should be <code aria-label="Expected SHA-256">{admission.file_sha256}</code>.</p>
          <a ref={anchor} href={admission.download} download={admission.file_name} hidden>Save {admission.file_name}</a>
        </section>
      )}
    </main>
  );
}
