import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import type { Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { algorithmNames, createPasskey, passkeyLimit, passkeysSupported, validPasskeyLabel, type Passkey } from "./passkey-types";

// Refusals the passkey routes and the browser's prompt return, in words
// that say what to do next.
export const passkeyMessages: Record<string, string> = {
  passkey_rejected: "That passkey's answer was not accepted. Try again with a key you added to this account at this address, or use a code from your authenticator app.",
  passkey_session_required: "Add and remove passkeys from a browser session that passed two-step sign-in. Sign out, then sign in again with a code or a passkey.",
  passkey_not_found: "This account has no passkey for this address. Use a code from your authenticator app, or one recovery code.",
  passkey_needs_mfa: "Turn two-step sign-in on first: a passkey stands in for its code.",
  passkey_limit: "An account can hold at most 10 passkeys. Remove one you no longer use first.",
  passkey_challenge_limit: "Ten passkey prompts are already open for this account. Finish one, or wait four minutes and try again.",
  passkeys_unavailable: "This server is not set up for passkeys. Ask your operator to start freightctl with --passkey-origin set to the address you use.",
  invalid_passkey_command: "That passkey request was not valid. Refresh and try again.",
  invalid_passkey_label: "Name the key with 1 to 64 characters, without spaces at either end.",
  passkey_cancelled: "The passkey prompt was closed or timed out. Try again, and touch or unlock your key when the browser asks.",
  passkey_already_added: "That passkey or security key is already added to this account.",
  passkey_wrong_address: "The browser refused passkeys at this address. Open freightctl at the address your operator set for passkeys.",
  passkey_browser_refused: "This browser could not use a passkey here. Use a code from your authenticator app instead.",
};

// Passkeys and security keys, shown while two-step sign-in is on. A key is
// a second way through the same second step: the device keeps its private
// key and signs a new challenge at each sign-in, so a copied answer never
// works twice. The credential file is still needed.
export function Passkeys({ api, session, onError, onNotice }: { api: Api; session: Session; onError: (error: unknown) => void; onNotice: (message: string) => void }) {
  const [list, setList] = useState<Passkey[] | null>(null),
    [label, setLabel] = useState(""),
    [busy, setBusy] = useState(false);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp),
    prompt = useRef<AbortController | null>(null);
  const current = () => api.session === session && owner.current === stamp;
  const supported = passkeysSupported();
  useEffect(() => {
    const c = new AbortController();
    api.passkeys(c.signal).then((l) => current() && setList(l)).catch((e) => current() && onError(e));
    return () => {
      c.abort();
      prompt.current?.abort();
    };
  }, [api, session]);
  async function run<T>(work: (signal: AbortSignal) => Promise<T>, done: (value: T) => void) {
    if (busy) return;
    setBusy(true);
    const c = new AbortController();
    prompt.current = c;
    try {
      const value = await work(c.signal);
      if (current()) done(value);
    } catch (error) {
      if (current() && !c.signal.aborted) onError(error);
    } finally {
      if (current()) setBusy(false);
    }
  }
  function add() {
    const name = label.trim();
    void run(
      async (signal) => api.addPasskey(name, await createPasskey(await api.beginPasskeyRegistration(), signal)),
      (r) => {
        setList((l) => [...(l ?? []).filter((p) => p.id !== r.passkey.id), r.passkey]);
        setLabel("");
        onNotice(`Added "${r.passkey.label}". At sign-in, choose "Use a passkey or security key" instead of typing a code.`);
      },
    );
  }
  function remove(p: Passkey) {
    void run(
      () => api.removePasskey(p.id),
      () => {
        setList((l) => (l ?? []).filter((x) => x.id !== p.id));
        onNotice(`Removed "${p.label}". It no longer signs in; browser sessions it opened end when they expire.`);
      },
    );
  }
  return (
    <section aria-label="Passkeys and security keys">
      <h3>Passkeys and security keys</h3>
      <p className="help">
        Instead of typing a code, you can touch a security key or unlock a passkey on this device when you sign in. The device keeps its private key; freightctl keeps only the public half and checks a new challenge each time. Your credential file is still needed. Turning two-step sign-in off removes every passkey.
      </p>
      {!supported && <p role="note">This browser cannot use passkeys. Your authenticator app codes still work.</p>}
      {list && list.length === 0 && <p>No passkeys added yet.</p>}
      {list && list.length > 0 && (
        <table aria-label="Your passkeys">
          <thead>
            <tr>
              <th scope="col">Name</th>
              <th scope="col">Works at</th>
              <th scope="col">Added</th>
              <th scope="col">Key type</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody>
            {list.map((p) => (
              <tr key={p.id}>
                <td>{p.label}</td>
                <td>{p.rp_id}</td>
                <td>{p.created_at}</td>
                <td>{algorithmNames[p.algorithm]}{p.backup_eligible ? " (can sync between devices)" : ""}</td>
                <td>
                  <button type="button" aria-label={`Remove ${p.label}`} disabled={busy} onClick={() => remove(p)}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {supported && (
        <>
          <label htmlFor="passkey-label">Name for a new key</label>
          <input id="passkey-label" maxLength={64} autoComplete="off" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="For example: office security key" />
          <button type="button" disabled={busy || !validPasskeyLabel(label.trim()) || (list?.length ?? 0) >= passkeyLimit} onClick={add}>
            Add a passkey or security key
          </button>
        </>
      )}
    </section>
  );
}
