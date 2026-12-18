import { useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, asAccount, object, type Account } from "./types";
import { operationKey } from "./crypto";

const refusalWords: Record<string, string> = {
  revision_conflict: "it changed since this list was shown; refresh and try again",
  permission_denied: "this account may not revoke it",
  not_found: "it no longer exists",
};

// Revoke several accounts at once, as when a partner offboards its people.
// Each is an ordinary revoke command naming the revision the list showed,
// under its own key (reused only for a retry of the same command); a
// refusal names that account and the others continue.
export function BulkRevoke({ api, selected, onClear, onDone, onNotice }: { api: Api; selected: Account[]; onClear: () => void; onDone: () => void; onNotice: (m: string) => void }) {
  const [confirming, setConfirming] = useState(false),
    [results, setResults] = useState<{ name: string; text: string }[]>([]),
    [busy, setBusy] = useState(false);
  const keys = useRef(new Map<string, string>());
  const count = `${selected.length} ${selected.length === 1 ? "account" : "accounts"}`;
  async function revoke() {
    setBusy(true);
    const out: { name: string; text: string }[] = [];
    let done = 0;
    for (const a of selected) {
      const command = { operation: "revoke", account_id: a.id, expected_revision: a.revision };
      const meaning = JSON.stringify(command);
      const key = keys.current.get(meaning) ?? operationKey();
      keys.current.set(meaning, key);
      const name = a.label || a.id;
      try {
        const r = await api.request(`${api.prefix}/accounts/commands`, { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": key }, body: meaning }, (v) => asAccount(object(v).account));
        keys.current.delete(meaning);
        if (r.state !== "revoked") throw new ApiError("invalid_server_response", 502);
        done++;
        out.push({ name, text: "Revoked." });
      } catch (e) {
        if (!(e instanceof ApiError)) {
          out.push({ name, text: "Not confirmed. Try again: the same request is replayed, not repeated." });
          break;
        }
        keys.current.delete(meaning);
        out.push({ name, text: `Not revoked: ${refusalWords[e.code] ?? `refused (${e.code})`}.` });
      }
      setResults([...out]);
    }
    setResults(out);
    setBusy(false);
    setConfirming(false);
    onNotice(`Revoke: ${done} of ${selected.length} done${done < selected.length ? `, ${selected.length - done} not changed` : ""}.`);
    if (done > 0) onDone();
    if (done === selected.length) onClear();
  }
  return (
    <section aria-label="Selected accounts" className="selection-actions">
      <p role="status">{count} selected.</p>
      <div className="actions">
        <button type="button" className="secondary" disabled={busy} onClick={() => { setConfirming(true); setResults([]); }}>Revoke…</button>
        <button type="button" className="quiet" disabled={busy} onClick={() => { setConfirming(false); setResults([]); onClear(); }}>Clear selection</button>
      </div>
      {confirming && (
        <div role="group" aria-label={`Revoke ${count}`}>
          <p>
            Revoke {count}? Their credentials stop working at once and they can no longer sign in; their files, shares they made and history stay. A revoked account cannot be restored: make a new account instead.
          </p>
          <button type="button" className="primary" disabled={busy} onClick={() => void revoke()}>Revoke {count}</button>
          <button type="button" className="quiet" disabled={busy} onClick={() => setConfirming(false)}>Cancel</button>
        </div>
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
