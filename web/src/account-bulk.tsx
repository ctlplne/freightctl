import { useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, asAccount, object, type Account, type AccountCommand } from "./types";
import { operationKey } from "./crypto";
import { asReactivation } from "./account-inactivity-types";

const refusalWords: Record<string, string> = {
  revision_conflict: "it changed since this list was shown; refresh and try again",
  permission_denied: "your account may not change it (it may hold a permission yours does not)",
  not_found: "it no longer exists",
};

// Revoke several accounts at once, as when a partner offboards its people,
// give them one expiry date, as when a partner's contract is renewed, or
// add or remove one permission for all of them, as when a team starts or
// stops uploading. Each is an ordinary account command naming the revision
// the list showed, under its own key (reused only for a retry of the same
// command); a refusal names that account and the others continue. An
// account already in the state asked for is reported and left untouched,
// so it gets no new revision. Stopped accounts can be reactivated together,
// as after a holiday: each is the ordinary reactivation, which changes
// nothing for an account that is not stopped, so a repeat is harmless.
export function BulkRevoke({ api, selected, grantable, onClear, onDone, onNotice }: { api: Api; selected: Account[]; grantable: string[]; onClear: () => void; onDone: () => void; onNotice: (m: string) => void }) {
  const [confirming, setConfirming] = useState(false),
    [reactivating, setReactivating] = useState(false),
    [expiring, setExpiring] = useState(false),
    [date, setDate] = useState(""),
    [never, setNever] = useState(false),
    [granting, setGranting] = useState(false),
    [permission, setPermission] = useState(""),
    [adding, setAdding] = useState(true),
    [results, setResults] = useState<{ name: string; text: string }[]>([]),
    [shown, setShown] = useState(""),
    [busy, setBusy] = useState(false);
  const keys = useRef(new Map<string, string>());
  const count = `${selected.length} ${selected.length === 1 ? "account" : "accounts"}`;
  // The expiry chosen, as the end of that day in UTC, or null for none.
  const expiry = never ? null : /^\d{4}-\d{2}-\d{2}$/.test(date) ? `${date}T23:59:59Z` : undefined;
  async function run(verb: string, build: (a: Account) => AccountCommand, expected: (a: Account) => boolean, okText: string, already?: (a: Account) => string | undefined) {
    setBusy(true);
    setShown(verb);
    const out: { name: string; text: string }[] = [];
    let done = 0,
      unchanged = 0;
    for (const a of selected) {
      const same = already?.(a);
      if (same !== undefined) {
        done++;
        unchanged++;
        out.push({ name: a.label || a.id, text: same });
        setResults([...out]);
        continue;
      }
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
    setGranting(false);
    onNotice(`${verb}: ${done} of ${selected.length} done${unchanged > 0 ? ` (${unchanged} already so)` : ""}${done < selected.length ? `, ${selected.length - done} not changed` : ""}.`);
    if (done > 0) onDone();
    if (done === selected.length) onClear();
  }
  const stopped = selected.filter((a) => a.state === "inactive");
  async function reactivate() {
    setBusy(true);
    setShown("Reactivate");
    const out: { name: string; text: string }[] = [];
    let done = 0,
      unchanged = 0;
    for (const a of selected) {
      const name = a.label || a.id;
      if (a.state !== "inactive") {
        unchanged++;
        out.push({ name, text: "Not stopped; left as it is." });
        setResults([...out]);
        continue;
      }
      try {
        const r = await api.request(`${api.prefix}/accounts/${encodeURIComponent(a.id)}/reactivate`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }, asReactivation);
        if (r.account.id !== a.id) throw new ApiError("invalid_server_response", 502);
        done++;
        out.push({ name, text: r.reactivated ? "Reactivated: it can sign in again." : "Was no longer stopped; left as it is." });
      } catch (e) {
        if (!(e instanceof ApiError)) {
          out.push({ name, text: "Not confirmed. Try again: reactivating an account twice changes nothing." });
          break;
        }
        out.push({ name, text: `Not changed: ${refusalWords[e.code] ?? `refused (${e.code})`}.` });
      }
      setResults([...out]);
    }
    setResults(out);
    setBusy(false);
    setReactivating(false);
    onNotice(`Reactivate: ${done} of ${stopped.length} stopped ${stopped.length === 1 ? "account" : "accounts"} done${unchanged > 0 ? ` (${unchanged} not stopped, left as they are)` : ""}.`);
    if (done > 0) onDone();
    if (done + unchanged === selected.length) onClear();
  }
  return (
    <section aria-label="Selected accounts" className="selection-actions">
      <p role="status">{count} selected.</p>
      <div className="actions">
        <button type="button" disabled={busy} onClick={() => { setGranting(true); setExpiring(false); setConfirming(false); setReactivating(false); setResults([]); }}>Change a permission…</button>
        <button type="button" disabled={busy} onClick={() => { setExpiring(true); setGranting(false); setConfirming(false); setReactivating(false); setResults([]); }}>Set expiry…</button>
        {stopped.length > 0 && <button type="button" disabled={busy} onClick={() => { setReactivating(true); setConfirming(false); setExpiring(false); setGranting(false); setResults([]); }}>Reactivate…</button>}
        <button type="button" className="secondary" disabled={busy} onClick={() => { setConfirming(true); setReactivating(false); setExpiring(false); setGranting(false); setResults([]); }}>Revoke…</button>
        <button type="button" className="quiet" disabled={busy} onClick={() => { setConfirming(false); setReactivating(false); setResults([]); onClear(); }}>Clear selection</button>
      </div>
      {reactivating && (
        <div role="group" aria-label={`Reactivate ${count}`}>
          <p>
            Reactivate the {stopped.length === 1 ? "stopped account" : `${stopped.length} stopped accounts`} among these {count}? Each can sign in again, and its unused days count from now. {selected.length > stopped.length ? "Accounts that are not stopped are left as they are." : ""}
          </p>
          <button type="button" className="primary" disabled={busy} onClick={() => void reactivate()}>Reactivate {stopped.length === 1 ? "1 stopped account" : `${stopped.length} stopped accounts`}</button>
          <button type="button" className="quiet" disabled={busy} onClick={() => setReactivating(false)}>Cancel</button>
        </div>
      )}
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
      {granting && (
        <form aria-label={`Change a permission for ${count}`} onSubmit={(e) => {
          e.preventDefault();
          if (!permission) return;
          // Each account keeps its label, folder, expiry and other
          // permissions; the server refuses a grant beyond the manager's own.
          const next = (a: Account) => [...new Set(adding ? [...a.permissions, permission] : a.permissions.filter((p) => p !== permission))].sort();
          void run("Permission", (a) => ({ operation: "update", account_id: a.id, expected_revision: a.revision, policy: { label: a.label, namespace_root: a.namespace_root, permissions: next(a), expires_at: a.expires_at } }),
            (r) => r.permissions.includes(permission) === adding, adding ? `Now may ${permission}.` : `No longer may ${permission}.`,
            (a) => (a.permissions.includes(permission) === adding ? (adding ? `Already may ${permission}.` : `Already may not ${permission}.`) : undefined));
        }}>
          <p className="help">Each account keeps its folder, expiry and other permissions. You can grant only permissions your own account holds.</p>
          <fieldset>
            <legend>Change</legend>
            <label className="schedule-checkbox"><input type="radio" name="bulk-permission-change" checked={adding} disabled={busy} onChange={() => setAdding(true)} />Add the permission</label>
            <label className="schedule-checkbox"><input type="radio" name="bulk-permission-change" checked={!adding} disabled={busy} onChange={() => setAdding(false)} />Remove the permission</label>
          </fieldset>
          <label>Permission<select value={permission} disabled={busy} onChange={(e) => setPermission(e.target.value)}>
            <option value="">Choose a permission</option>
            {grantable.map((p) => <option key={p} value={p}>{p}</option>)}
          </select></label>
          <button type="submit" className="primary" disabled={busy || !permission}>{adding ? "Add" : "Remove"} for {count}</button>
          <button type="button" className="quiet" disabled={busy} onClick={() => setGranting(false)}>Cancel</button>
        </form>
      )}
      {results.length > 0 && (
        <table aria-label={`${shown} results`}>
          <thead><tr><th scope="col">Account</th><th scope="col">Result</th></tr></thead>
          <tbody>{results.map((r) => <tr key={r.name}><td>{r.name}</td><td>{r.text}</td></tr>)}</tbody>
        </table>
      )}
    </section>
  );
}
