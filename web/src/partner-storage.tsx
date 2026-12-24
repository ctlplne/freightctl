import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { operationKey } from "./crypto";
import { asPartnerStorageLimit, asPartnerStoragePage, limitCommand, limitWords, partnerLimitWords, ruleWords, sizeInput, tenantWords, units, useWords, type PartnerStorageLimit, type PartnerStoragePage } from "./partner-storage-types";
import { sharedRefusalMessages } from "./shared-refusals";
import { ApiError } from "./types";

// What is being limited: one partner, or without an ID every partner that has
// no limit of its own.
interface Subject {
  id: string;
  name: string;
  limit?: PartnerStorageLimit | undefined;
}

// How much each partner stores, a limit for a single one, and a rule for all
// the others. The server refuses new files of a partner at its limit; what it
// has stays.
export function PartnerStorage({ api, refresh }: { api: Api; refresh: number }) {
  const [page, setPage] = useState<PartnerStoragePage | null>(null),
    [after, setAfter] = useState(""),
    [reload, setReload] = useState(0),
    [editing, setEditing] = useState<Subject | null>(null),
    [amount, setAmount] = useState(""),
    [unit, setUnit] = useState("GiB"),
    [objects, setObjects] = useState(""),
    [busy, setBusy] = useState(false),
    [notice, setNotice] = useState(""),
    [failure, setFailure] = useState("");
  // An answer that got lost is asked for again under the same key.
  const sent = useRef({ meaning: "", key: "" }),
    field = useRef<HTMLInputElement>(null);
  const base = `${api.prefix}/partner-directory`;
  useEffect(() => {
    const c = new AbortController();
    api
      .request(`${base}/storage?limit=50${after ? `&after=${after}` : ""}`, { signal: c.signal }, asPartnerStoragePage)
      .then((p) => !c.signal.aborted && setPage(p))
      .catch(() => !c.signal.aborted && setFailure("How much is stored could not be read. Refresh to try again."));
    return () => c.abort();
  }, [api, base, after, refresh, reload]);
  useEffect(() => {
    if (editing) field.current?.focus();
  }, [editing]);
  function edit(p: Subject) {
    const size = sizeInput(p.limit?.max_bytes);
    setAmount(size.amount);
    setUnit(size.unit);
    setObjects(p.limit?.max_objects === undefined ? "" : String(p.limit.max_objects));
    setFailure("");
    setNotice("");
    setEditing(p);
  }
  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!editing || busy) return;
    const command = limitCommand(editing.limit?.revision ?? 0, amount, unit, objects);
    if (!command) {
      setFailure("Enter numbers of 1 or more, or leave a field empty for no such limit.");
      return;
    }
    const body = JSON.stringify(command),
      meaning = `${editing.id} ${body}`;
    if (sent.current.meaning !== meaning) sent.current = { meaning, key: "browser-storage-" + operationKey() };
    setBusy(true);
    setFailure("");
    try {
      const limit = await api.request(
        editing.id ? `${base}/${editing.id}/storage-limit` : `${base}/storage-rule`,
        { method: "PUT", headers: { "Content-Type": "application/json", "Idempotency-Key": sent.current.key }, body },
        asPartnerStorageLimit,
      );
      setNotice(`${editing.name}: ${editing.id ? limitWords(limit) : ruleWords(limit)}. This holds from the next file on; files already stored are kept.`);
      // It holds now, so it shows now: reading the list again takes a moment,
      // and a second change made meanwhile must start from this one.
      setPage((p) => p && (editing.id ? { ...p, partners: p.partners.map((q) => (q.partner_id === editing.id ? { ...q, limit } : q)) } : { ...p, every_partner: limit }));
      setEditing(null);
      setReload((n) => n + 1);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "";
      setFailure(
        code === "revision_conflict"
          ? "Somebody else changed this limit meanwhile. The list shows the current one; choose Change limit again."
          : (sharedRefusalMessages[code] ?? "The limit was not confirmed. Save again to ask for the same change once more."),
      );
      if (code === "revision_conflict") {
        setEditing(null);
        setReload((n) => n + 1);
      }
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="partner-storage-title">
      <h2 id="partner-storage-title">Storage per partner</h2>
      <p className="help">
        Your partners share the storage your organization may use. Give one of them a limit so that it cannot take the room of the others, or one rule to
        every partner without a limit of its own. Unfinished uploads and encrypted copies count too.
      </p>
      {page && <p>{tenantWords(page)}</p>}
      {page && (
        <p>
          Every partner without a limit of its own: {ruleWords(page.every_partner)}.{" "}
          <button type="button" className="secondary" disabled={busy} onClick={() => edit({ id: "", name: "Every partner without a limit of its own", limit: page.every_partner })}>
            Change the rule for every partner
          </button>
        </p>
      )}
      {notice && <p role="status">{notice}</p>}
      {failure && <p role="alert">{failure}</p>}
      {page && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Partner</th>
                <th scope="col">Stored</th>
                <th scope="col">Limit</th>
                <th scope="col">Action</th>
              </tr>
            </thead>
            <tbody>
              {page.partners.map((p) => (
                <tr key={p.partner_id}>
                  <td>{p.label || <code>{p.partner_id}</code>}</td>
                  <td>{useWords(p.use)}</td>
                  <td>{partnerLimitWords(p.limit, page.every_partner)}</td>
                  <td>
                    <button type="button" className="secondary" disabled={busy} aria-label={`Change limit of ${p.label || p.partner_id}`} onClick={() => edit({ id: p.partner_id, name: p.label || p.partner_id, limit: p.limit })}>
                      Change limit
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {page && (after || page.next) && (
        <div className="actions">
          <button type="button" className="secondary" disabled={!after || busy} onClick={() => setAfter("")}>
            First storage page
          </button>
          <button type="button" className="secondary" disabled={!page.next || busy} onClick={() => setAfter(page.next ?? "")}>
            Next storage page
          </button>
        </div>
      )}
      {editing && (
        <form onSubmit={(e) => void save(e)} aria-label={editing.id ? `Storage limit of ${editing.name}` : "Storage rule for every partner"}>
          <h3>{editing.id ? `Storage limit of ${editing.name}` : "Storage rule for every partner"}</h3>
          <p className="help">
            {editing.id
              ? "Leave a field empty for no such limit of its own. The rule for every partner then decides, if there is one."
              : "This holds for each partner without a limit of its own, also for your own and for partners you add later. Leave a field empty for no such limit."}
          </p>
          <label htmlFor="partner-storage-size">Most it may store</label>
          <input id="partner-storage-size" ref={field} inputMode="decimal" value={amount} disabled={busy} onChange={(e) => setAmount(e.target.value)} />
          <label htmlFor="partner-storage-unit">Unit</label>
          <select id="partner-storage-unit" value={unit} disabled={busy} onChange={(e) => setUnit(e.target.value)}>
            {units.map(([name]) => (
              <option key={name}>{name}</option>
            ))}
          </select>
          <label htmlFor="partner-storage-files">Most files</label>
          <input id="partner-storage-files" inputMode="numeric" value={objects} disabled={busy} onChange={(e) => setObjects(e.target.value)} />
          <div className="actions">
            <button type="submit" className="primary" disabled={busy}>
              {busy ? "Saving…" : "Save limit"}
            </button>
            <button type="button" className="secondary" disabled={busy} onClick={() => setEditing(null)}>
              Cancel
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
