import { useEffect, useState } from "react";
import { Api } from "./api";
import { operationKey } from "./crypto";
import { asAutomationPause, asPartnerAutomation, automationWords, drainWords, type PartnerAutomation } from "./partner-automation-types";
import { ApiError } from "./types";

// Pause and drain: before a cut-over or a rollback, an account manager
// pauses the partner's automation, waits until nothing is under way, and
// resumes. Like a shop closing its doors to new customers while those
// inside finish their shopping. Everyone sees whether automation is paused.
export function PartnerAutomationPanel({ api, manager, refresh }: { api: Api; manager: boolean; refresh: number }) {
  const [status, setStatus] = useState<PartnerAutomation | null>(null),
    [notice, setNotice] = useState(""),
    [busy, setBusy] = useState(false),
    [reason, setReason] = useState(""),
    [reload, setReload] = useState(0);
  const base = `${api.prefix}/automation`;
  useEffect(() => {
    let live = true;
    api
      .request(base, {}, asPartnerAutomation)
      .then((s) => live && setStatus(s))
      .catch(() => live && setNotice("Whether automation is paused could not be read."));
    return () => {
      live = false;
    };
  }, [api, base, refresh, reload]);
  async function pause(e: React.FormEvent) {
    e.preventDefault();
    if (!reason.trim()) {
      setNotice("Say why automation is paused.");
      return;
    }
    setBusy(true);
    setNotice("");
    try {
      await api.request(
        `${base}/pause`,
        { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": "browser-pause-" + operationKey() }, body: JSON.stringify({ reason: reason.trim() }) },
        asAutomationPause,
      );
      setReason("");
      setNotice("Automation is paused: no schedule starts anything new. Work already under way goes on; check the count until it is drained.");
      setReload((n) => n + 1);
    } catch (err) {
      setNotice(
        err instanceof ApiError && err.code === "operation_state_conflict"
          ? "Automation is already paused."
          : err instanceof ApiError && err.code === "invalid_automation_pause"
            ? "Give a reason on one line, up to 500 characters."
            : "Automation could not be paused.",
      );
    } finally {
      setBusy(false);
    }
  }
  async function resume() {
    if (!status?.pause) return;
    setBusy(true);
    setNotice("");
    try {
      await api.request(`${base}/pauses/${encodeURIComponent(status.pause.pause_id)}/resume`, { method: "POST", headers: { "Idempotency-Key": "browser-resume-" + operationKey() } }, asAutomationPause);
      setNotice("Automation is running again: due schedules start under their own missed-run rules.");
      setReload((n) => n + 1);
    } catch {
      setNotice("Automation could not be resumed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="automation-title">
      <h3 id="automation-title">Pause and drain</h3>
      <p className="help">
        Pausing stops schedules and agent schedules from starting anything new, like a shop closing its doors to new customers while those inside finish.
        Runs, deliveries and collections already under way go on; uploads and manual runs are not paused.
      </p>
      {status && <p role="status">{automationWords(status)}</p>}
      {status?.drain && (
        <p>
          <span>{drainWords(status.drain)}</span>{" "}
          <button type="button" disabled={busy} onClick={() => setReload((n) => n + 1)}>
            Count again
          </button>
        </p>
      )}
      {notice && <p role="status">{notice}</p>}
      {manager && status && !status.paused && (
        <form onSubmit={(e) => void pause(e)} aria-label="Pause automation">
          <label>
            Reason
            <input type="text" value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} required />
          </label>
          <button type="submit" disabled={busy}>
            Pause automation
          </button>
        </form>
      )}
      {manager && status?.paused && (
        <p>
          <button type="button" disabled={busy} onClick={() => void resume()}>
            Resume automation
          </button>
        </p>
      )}
    </section>
  );
}
