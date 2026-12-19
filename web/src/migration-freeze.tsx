import { useEffect, useState } from "react";
import { Api } from "./api";
import { ApiError } from "./types";
import { operationKey } from "./crypto";
import { asMigrationFreezePage, asMigrationFreezeWindow, freezeWords, utcFromLocalInput, utcMinute, type MigrationFreezeWindow } from "./migration-wave-types";

// Freeze windows: dates when no migration wave of the partner is cut over,
// however ready it is, like a shop that does not move house in its busiest
// week. Moving back (rollback) stays allowed. Everyone sees the windows;
// account managers declare them and may end one early.
export function FreezeWindows({ api, manager, refresh }: { api: Api; manager: boolean; refresh: number }) {
  const [windows, setWindows] = useState<MigrationFreezeWindow[] | null>(null),
    [next, setNext] = useState(""),
    [notice, setNotice] = useState(""),
    [busy, setBusy] = useState(false),
    [starts, setStarts] = useState(""),
    [ends, setEnds] = useState(""),
    [reason, setReason] = useState(""),
    [reload, setReload] = useState(0);
  const base = `${api.prefix}/migration-freeze-windows`;
  useEffect(() => {
    let live = true;
    setWindows(null);
    api
      .request(base, {}, asMigrationFreezePage)
      .then((p) => {
        if (!live) return;
        setWindows(p.windows);
        setNext(p.next ?? "");
      })
      .catch(() => live && setNotice("Freeze windows could not be read."));
    return () => {
      live = false;
    };
  }, [api, base, refresh, reload]);
  async function more() {
    setBusy(true);
    try {
      const p = await api.request(`${base}?after=${encodeURIComponent(next)}`, {}, asMigrationFreezePage);
      setWindows((w) => [...(w ?? []), ...p.windows]);
      setNext(p.next ?? "");
    } catch {
      setNotice("Older freeze windows could not be read.");
    } finally {
      setBusy(false);
    }
  }
  async function declare(e: React.FormEvent) {
    e.preventDefault();
    const from = utcFromLocalInput(starts),
      to = utcFromLocalInput(ends);
    if (!from || !to || Date.parse(to) <= Date.parse(from) || !reason.trim()) {
      setNotice("Give a start, an end after it, and a reason.");
      return;
    }
    setBusy(true);
    setNotice("");
    try {
      const w = await api.request(
        base,
        { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": "browser-freeze-" + operationKey() }, body: JSON.stringify({ starts_at: from, ends_at: to, reason: reason.trim() }) },
        asMigrationFreezeWindow,
      );
      setNotice(`Cut-overs are frozen from ${utcMinute(w.starts_at)} to ${utcMinute(w.ends_at)}.`);
      setStarts("");
      setEnds("");
      setReason("");
      setReload((n) => n + 1);
    } catch (err) {
      setNotice(
        err instanceof ApiError && err.code === "invalid_migration_freeze"
          ? "The window must end in the future, within 90 days of its start, with a reason on one line."
          : err instanceof ApiError && err.code === "permission_denied"
            ? "Only an account manager may freeze cut-overs."
            : "The freeze window could not be declared.",
      );
    } finally {
      setBusy(false);
    }
  }
  async function cancel(w: MigrationFreezeWindow) {
    setBusy(true);
    setNotice("");
    try {
      await api.request(`${base}/${encodeURIComponent(w.window_id)}/cancel`, { method: "POST", headers: { "Idempotency-Key": "browser-unfreeze-" + operationKey() } }, asMigrationFreezeWindow);
      setNotice(`The freeze "${w.reason}" is cancelled; waves may be cut over again.`);
      setReload((n) => n + 1);
    } catch (err) {
      setNotice(err instanceof ApiError && err.code === "operation_state_conflict" ? "That window has already ended." : "The freeze window could not be cancelled.");
    } finally {
      setBusy(false);
    }
  }
  const inForce = (windows ?? []).filter((w) => w.state === "in_force");
  return (
    <section aria-labelledby="freeze-title">
      <h3 id="freeze-title">Freeze windows</h3>
      <p className="help">
        During a freeze window no wave is cut over, however ready it is, like not moving house in your busiest week. Rolling back stays allowed, because it
        restores what everyone already knew. Times are UTC.
      </p>
      {inForce.length > 0 && (
        <p className="notice" role="status">{`Cut-overs are frozen until ${utcMinute(inForce[0]!.ends_at)}: ${inForce[0]!.reason}.`}</p>
      )}
      {notice && <p role="status">{notice}</p>}
      {windows && windows.length === 0 && <p>No freeze windows have been declared.</p>}
      {windows && windows.length > 0 && (
        <table aria-label="Freeze windows">
          <thead>
            <tr>
              <th scope="col">Why</th>
              <th scope="col">When</th>
              {manager && <th scope="col">Change</th>}
            </tr>
          </thead>
          <tbody>
            {windows.map((w) => (
              <tr key={w.window_id}>
                <td>{w.reason}</td>
                <td>{freezeWords(w)}</td>
                {manager && (
                  <td>
                    {(w.state === "in_force" || w.state === "upcoming") && (
                      <button type="button" disabled={busy} onClick={() => void cancel(w)}>
                        {`Cancel freeze: ${w.reason}`}
                      </button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {next && (
        <p>
          <button type="button" disabled={busy} onClick={() => void more()}>
            Show older windows
          </button>
        </p>
      )}
      {manager && (
        <form onSubmit={(e) => void declare(e)} aria-label="Declare a freeze window">
          <label>
            Starts (UTC)
            <input type="datetime-local" value={starts} onChange={(e) => setStarts(e.target.value)} required />
          </label>
          <label>
            Ends (UTC)
            <input type="datetime-local" value={ends} onChange={(e) => setEnds(e.target.value)} required />
          </label>
          <label>
            Reason
            <input type="text" value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} required />
          </label>
          <button type="submit" disabled={busy}>
            Freeze cut-overs
          </button>
        </form>
      )}
    </section>
  );
}
