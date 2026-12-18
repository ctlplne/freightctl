import { useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, asAccount, object, type Account, type AccountCommand } from "./types";
import { operationKey } from "./crypto";

const refusalWords: Record<string, string> = {
  revision_conflict: "it changed since this list was shown; refresh and try again",
  permission_denied: "this account may not revoke it",
  not_found: "it no longer exists",
};

// Revoke several accounts at once, as when a partner offboards its people,
// or give them one expiry date, as when a partner's contract is renewed.
// Each is an ordinary account command naming the revision the list showed,
// under its own key (reused only for a retry of the same command); a
// refusal names that account and the others continue.
export function BulkRevoke({ api, selected, onClear, onDone, onNotice }: { api: Api; selected: Account[]; onClear: () => void; onDone: () => void; onNotice: (m: string) => void }) {
  const [confirming, setConfirming] = useState(false),
    [expiring, setExpiring] = useState(false),
    [date, setDate] = useState(""),
    [never, setNever] = useState(false),
    [results, setResults] = useState<{ name: string; text: string }[]>([]),
    [busy, setBusy] = useState(false);
  const keys = useRef(new Map<string, string>());
  const count = `${selected.length} ${selected.length === 1 ? "account" : "accounts"}`;
  // The expiry chosen, as the end of that day in UTC, or null for none.
  const expiry = never ? null : /^\d{4}-\d{2}-\d{2}$/.test(date) ? `${date}T23:59:59Z` : undefined;
  async function run(verb: string, build: (a: Account) => AccountCommand, expected: (a: Account) => boolean, okText: string) {
    setBusy(true);
    const out: { name: string; text: string }[] = [];
    let done = 0;
    for (const a of selected) {
      const command = build(a);
      const meaning = JSON.stringify(command);
      const key = keys.current.get(meaning) ?? operationKey();
      keys.current.set(meaning, key);
      const name = a.label || a.id;
      try {
        const r = await api.request(`${api.prefix}/accounts/commands`, { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": key }, body: meaning }, (v) => asAccount(object(v).account));
        keys.current.delete(meaning);
        if (!expected(r)) throw new ApiError("invalid_server_response", 502);
        done++;
        out.push({ name, text: okText });
      } catch (e) {
        if (!(e instanceof ApiError)) {
          out.push({ name, text: "Not confirmed. Try again: the same request is replayed, not repeated." });
          break;
        }
        keys.current.delete(meaning);
        out.push({ name, text: `Not changed: ${refusalWords[e.code] ?? `refused (${e.code})`}.` });
      }
      setResults([...out]);
    }
    setResults(out);
    setBusy(false);
    setConfirming(false);
    setExpiring(false);
    onNotice(`${verb}: ${done} of ${selected.length} done${done < selected.length ? `, ${selected.length - done} not changed` : ""}.`);
    if (done > 0) onDone();
    if (done === selected.length) onClear();
  }
  return (
    <section aria-label="Selected accounts" className="selection-actions">
      <p role="status">{count} selected.</p>
      <div className="actions">
        <button type="button" disabled={busy} onClick={() => { setExpiring(true); setConfirming(false); setResults([]); }}>Set expiry…</button>
        <button type="button" className="secondary" disabled={busy} onClick={() => { setConfirming(true); setExpiring(false); setResults([]); }}>Revoke…</button>
        <button type="button" className="quiet" disabled={busy} onClick={() => { setConfirming(false); setResults([]); onClear(); }}>Clear selection</button>
      </div>
      {confirming && (
        <div role="group" aria-label={`Revoke ${count}`}>
          <p>
            Revoke {count}? Their credentials stop working at once and they can no longer sign in; their files, shares they made and history stay. A revoked account cannot be restored: make a new account instead.
          </p>
          <button type="button" className="primary" disabled={busy} onClick={() => void run("Revoke", (a) => ({ operation: "revoke", account_id: a.id, expected_revision: a.revision }), (r) => r.state === "revoked", "Revoked.")}>Revoke {count}</button>
          <button type="button" className="quiet" disabled={busy} onClick={() => setConfirming(false)}>Cancel</button>
        </div>
      )}
      {expiring && (
        <form aria-label={`Set expiry for ${count}`} onSubmit={(e) => {
          e.preventDefault();
          if (expiry === undefined) return;
          void run("Expiry", (a) => ({ operation: "update", account_id: a.id, expected_revision: a.revision, policy: { label: a.label, namespace_root: a.namespace_root, permissions: [...a.permissions].sort(), expires_at: expiry } }),
            (r) => (expiry === null ? r.expires_at === null : r.expires_at !== null && Date.parse(r.expires_at) === Date.parse(expiry)), expiry === null ? "No expiry." : `Expires at the end of ${date} (UTC).`);
        }}>
          <p className="help">Each account keeps its own permissions and folder; only its expiry changes.</p>
          <label>Expires on<input type="date" value={date} disabled={busy || never} onChange={(e) => setDate(e.target.value)} /></label>
          <label className="schedule-checkbox"><input type="checkbox" checked={never} disabled={busy} onChange={(e) => setNever(e.target.checked)} />No expiry</label>
          <button type="submit" className="primary" disabled={busy || expiry === undefined}>Set expiry for {count}</button>
          <button type="button" className="quiet" disabled={busy} onClick={() => setExpiring(false)}>Cancel</button>
        </form>
      )}
      {results.length > 0 && (
        <table aria-label="Revoke results">
          <thead><tr><th scope="col">Account</th><th scope="col">Result</th></tr></thead>
          <tbody>{results.map((r) => <tr key={r.name}><td>{r.name}</td><td>{r.text}</td></tr>)}</tbody>
        </table>
      )}
    </section>
  );
}
