import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import type { Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { digestBytes } from "./crypto";
import { validMFACode, type MFAEnrollment, type MFAStatus } from "./mfa-types";
import { Passkeys } from "./passkeys";
import type { Passkey } from "./passkey-types";

// Refusals the MFA routes return, in words that say what to do next.
export const mfaMessages: Record<string, string> = {
  mfa_required: "This account uses two-step sign-in. Enter the six-digit code from your authenticator app, or one recovery code.",
  mfa_code_rejected: "That code was not accepted. Use the newest code from your app (each code works once), or an unused recovery code. Five misses in a row lock sign-in for 15 minutes.",
  mfa_locked: "Too many wrong codes. Sign-in is locked for up to 15 minutes; wait, or ask an administrator to reset two-step sign-in.",
  mfa_unavailable: "The server is not configured for two-step sign-in (no MFA key, or a different one). Ask your operator to start freightctl with the right --mfa-key-file.",
  mfa_state_conflict: "Two-step sign-in is already in a different state. Refresh to see it.",
  invalid_mfa_command: "That two-step sign-in request was not valid. Refresh and try again.",
  invalid_mfa_code: "Enter six digits, or a recovery code like ABCD-EFGH-IJKL-MNOP.",
};
const rootDigest = digestBytes(new TextEncoder().encode("/"));
const describe = (s: MFAStatus) =>
  s.state === "active"
    ? `On. ${s.recovery_codes_remaining} recovery code(s) left.`
    : s.state === "pending"
      ? "Set-up started but not confirmed, so it is not required yet."
      : s.state === "disabled" && s.last_operation === "reset"
        ? "Off. An administrator reset it; you can turn it on again."
        : "Off. Signing in needs only your credential file.";

// Two-step sign-in: the credential file is the key, and the authenticator
// app is a second lock whose six-digit combination changes every 30 seconds.
export function TwoStepSignIn({ api, session, onError, onNotice, onSignedOut }: { api: Api; session: Session; onError: (error: unknown) => void; onNotice: (message: string) => void; onSignedOut: (message: string) => void }) {
  const [status, setStatus] = useState<MFAStatus | null>(null),
    [enrollment, setEnrollment] = useState<MFAEnrollment | null>(null),
    [saved, setSaved] = useState(false),
    [code, setCode] = useState(""),
    [offCode, setOffCode] = useState(""),
    [codesURL, setCodesURL] = useState(""),
    [account, setAccount] = useState(""),
    [other, setOther] = useState<MFAStatus | null>(null),
    [otherKeys, setOtherKeys] = useState<Passkey[] | null>(null),
    [confirmReset, setConfirmReset] = useState(false),
    [passkeysOffered, setPasskeysOffered] = useState(false),
    [busy, setBusy] = useState(false);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current = () => api.session === session && owner.current === stamp;
  const manager = session.identity.root_policy_digest === rootDigest && ["admin", "accounts_manage"].every((p) => session.identity.permissions.includes(p));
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
    api.mfaStatus("", c.signal).then((s) => current() && setStatus(s)).catch((e) => current() && onError(e));
    api.signInMethods(c.signal).then((m) => current() && setPasskeysOffered(m.passkeys)).catch(() => current() && setPasskeysOffered(false));
    return () => c.abort();
  }, [api, session]);
  useEffect(() => () => { if (codesURL) URL.revokeObjectURL(codesURL); }, [codesURL]);

  function begin() {
    void run(() => api.beginMFAEnrollment(), (e) => {
      setEnrollment(e);
      setStatus(e.status);
      setSaved(false);
      setCode("");
      if (codesURL) URL.revokeObjectURL(codesURL);
      const text = "freightctl two-step sign-in recovery codes\nEach code works once. Keep them somewhere other than your phone.\n\n" + e.recovery_codes.join("\n") + "\n";
      setCodesURL(URL.createObjectURL(new Blob([text], { type: "text/plain" })));
    });
  }
  function confirm() {
    if (!enrollment) return;
    void run(() => api.confirmMFAEnrollment(enrollment.status.enrollment_id ?? "", code.trim()), (r) => {
      setEnrollment(null);
      setCode("");
      onSignedOut(`Two-step sign-in is on. ${r.revoked_sessions} browser session(s) opened without a code were closed, including this one. Sign in again with a code from your app.`);
    });
  }
  function turnOff() {
    void run(() => api.disableMFA(offCode.trim()), (r) => {
      setStatus(r.status);
      setOffCode("");
      setEnrollment(null);
      onNotice("Two-step sign-in is off. Your recovery codes and passkeys no longer work.");
    });
  }
  return (
    <section aria-label="Two-step sign-in" className="panel">
      <h2>Two-step sign-in</h2>
      <p className="help">
        After it is on, signing in needs your credential file and a six-digit code from an authenticator app (any app that supports standard TOTP codes). API and CLI calls that present the credential directly are not changed, so keep the credential file as private as a password.
      </p>
      {status && <p role="status" aria-label="Two-step sign-in state">{describe(status)}{status.locked_until ? ` Locked until ${status.locked_until} after five wrong codes.` : ""}</p>}
      {status && status.state !== "active" && !enrollment && (
        <button type="button" disabled={busy} onClick={begin}>
          {status.state === "pending" ? "Start set-up again" : "Turn on two-step sign-in"}
        </button>
      )}
      {enrollment && (
        <section aria-label="Set up your authenticator app">
          <h3>1. Add freightctl to your authenticator app</h3>
          <p>Type this key into the app (time-based, six digits, 30 seconds), or open the link on the device that has the app:</p>
          <p><code aria-label="Authenticator key">{enrollment.secret.match(/.{1,4}/g)?.join(" ")}</code></p>
          <p><a href={enrollment.otpauth_uri}>Open in authenticator app</a></p>
          <h3>2. Save your recovery codes</h3>
          <p>Each code signs you in once if you lose the app. They are shown only now.</p>
          <ol aria-label="Recovery codes">{enrollment.recovery_codes.map((c) => <li key={c}><code>{c}</code></li>)}</ol>
          {codesURL && <p><a href={codesURL} download="freightctl-recovery-codes.txt">Save recovery codes</a></p>}
          <label><input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} /> I saved my recovery codes somewhere other than my phone</label>
          <h3>3. Confirm with a code</h3>
          <label htmlFor="mfa-confirm-code">Six-digit code from your app</label>
          <input id="mfa-confirm-code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} />
          <button type="button" className="primary" disabled={busy || !saved || !validMFACode(code.trim(), false)} onClick={confirm}>
            Confirm and turn on
          </button>
          <p className="help">Turning it on closes every browser session that was opened without a code, including this one.</p>
        </section>
      )}
      {status?.state === "active" && passkeysOffered && <Passkeys api={api} session={session} onError={onError} onNotice={onNotice} />}
      {status?.state === "active" && (
        <section aria-label="Turn off two-step sign-in">
          <label htmlFor="mfa-off-code">Current code or a recovery code</label>
          <input id="mfa-off-code" autoComplete="one-time-code" maxLength={19} value={offCode} onChange={(e) => setOffCode(e.target.value)} />
          <button type="button" disabled={busy || !validMFACode(offCode.trim(), true)} onClick={turnOff}>
            Turn off two-step sign-in
          </button>
        </section>
      )}
      {manager && (
        <section aria-label="Another account's two-step sign-in">
          <h3>Another account</h3>
          <p className="help">For a person who lost both the app and every recovery code. Reset turns it off so they can set it up again. Check who they are some other way first. You cannot reset your own.</p>
          <label htmlFor="mfa-account">Account ID</label>
          <input id="mfa-account" autoComplete="off" spellCheck={false} value={account} onChange={(e) => { setAccount(e.target.value); setOther(null); setOtherKeys(null); setConfirmReset(false); }} />
          <button type="button" disabled={busy} onClick={() => void run(async () => {
            const id = account.trim().toLowerCase();
            const s = await api.mfaStatus(id);
            return { s, keys: s.state === "active" ? await api.accountPasskeys(id) : [] };
          }, ({ s, keys }) => { setOther(s); setOtherKeys(keys); setConfirmReset(false); })}>
            Show two-step status
          </button>
          {other && (
            <div role="region" aria-label="Account two-step status">
              <p>{describe(other)}{other.locked_until ? ` Locked until ${other.locked_until}.` : ""}</p>
              {otherKeys && otherKeys.length > 0 && other.account_id !== session.identity.actor_id && (
                <>
                  <p className="help">Lost one passkey or security key but not the others? Remove just that one; their app, recovery codes and other keys keep working.</p>
                  <table aria-label="Their passkeys">
                    <thead>
                      <tr>
                        <th scope="col">Name</th>
                        <th scope="col">Works at</th>
                        <th scope="col">Added</th>
                        <th scope="col">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {otherKeys.map((p) => (
                        <tr key={p.id}>
                          <td>{p.label}</td>
                          <td>{p.rp_id}</td>
                          <td>{p.created_at}</td>
                          <td>
                            <button type="button" aria-label={`Remove ${p.label} from this account`} disabled={busy} onClick={() => void run(() => api.removeAccountPasskey(other.account_id, p.id), () => { setOtherKeys((l) => (l ?? []).filter((x) => x.id !== p.id)); onNotice(`Removed "${p.label}" from that account. Their app, recovery codes and other passkeys still work.`); })}>
                              Remove
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              )}
              {(other.state === "active" || other.state === "pending") && other.account_id !== session.identity.actor_id && (
                <>
                  <label><input type="checkbox" checked={confirmReset} onChange={(e) => setConfirmReset(e.target.checked)} /> I confirmed this person's identity another way</label>
                  <button type="button" disabled={busy || !confirmReset} onClick={() => void run(() => api.resetMFA(other.account_id, other.revision), (r) => { setOther(r.status); setOtherKeys([]); setConfirmReset(false); onNotice("Two-step sign-in was reset for that account, and its passkeys removed. Their existing browser sessions continue until they expire; revoke or rotate the account to end them now."); })}>
                    Reset two-step sign-in
                  </button>
                </>
              )}
            </div>
          )}
        </section>
      )}
    </section>
  );
}
