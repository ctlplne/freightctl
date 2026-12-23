import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { operationKey } from "./crypto";
import { asPartnerStorageLimit, asPartnerStoragePage, limitCommand, limitWords, sizeInput, tenantWords, units, useWords, type PartnerStorage as Row, type PartnerStoragePage } from "./partner-storage-types";
import { sharedRefusalMessages } from "./shared-refusals";
import { ApiError } from "./types";

// How much each partner stores, and a limit for a single one. The server
// refuses new files of a partner at its limit; what it has stays.
export function PartnerStorage({ api, refresh }: { api: Api; refresh: number }) {
  const [page, setPage] = useState<PartnerStoragePage | null>(null),
    [after, setAfter] = useState(""),
    [reload, setReload] = useState(0),
    [editing, setEditing] = useState<Row | null>(null),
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
  const name = (p: Row) => p.label || p.partner_id;
  function edit(p: Row) {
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
      meaning = `${editing.partner_id} ${body}`;
    if (sent.current.meaning !== meaning) sent.current = { meaning, key: "browser-storage-" + operationKey() };
    setBusy(true);
    setFailure("");
    try {
      const limit = await api.request(
        `${base}/${editing.partner_id}/storage-limit`,
        { method: "PUT", headers: { "Content-Type": "application/json", "Idempotency-Key": sent.current.key }, body },
        asPartnerStorageLimit,
      );
      setNotice(`${name(editing)}: ${limitWords(limit)}. This holds from the next file on; files already stored are kept.`);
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
        Your partners share the storage your organization may use. Give one of them a limit so that it cannot take the room of the others. Unfinished uploads and
        encrypted copies count too.
      </p>
      {page && <p>{tenantWords(page)}</p>}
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
                  <td>{limitWords(p.limit)}</td>
                  <td>
                    <button type="button" className="secondary" disabled={busy} aria-label={`Change limit of ${name(p)}`} onClick={() => edit(p)}>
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
        <form onSubmit={(e) => void save(e)} aria-label={`Storage limit of ${name(editing)}`}>
          <h3>Storage limit of {name(editing)}</h3>
          <p className="help">Leave a field empty for no such limit.</p>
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
