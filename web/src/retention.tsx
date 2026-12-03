import { useEffect, useRef, useState, type FormEvent } from "react";
import { Api } from "./api";
import type { Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { digestBytes } from "./crypto";
import { caseReferencePattern, MAX_RETENTION_SECONDS, type FileRetention, type RetentionPolicy, type RetentionState } from "./retention-types";

const DAY = 86400;
const stateHelp: Record<RetentionState, string> = {
  retained: "Inside the minimum retention period. Nothing can delete it until the date below.",
  held: "Under an active legal hold. Release every hold before the bytes can be deleted.",
  in_use: "Still doing a job. Finish or cancel that work first.",
  deletable: "Past the minimum period, not held and not in use. An administrator may delete the bytes.",
  expired: "Past the policy expiry. The next sweep deletes the bytes unless a hold or new use appears first.",
  removing: "Deletion started but did not finish. The file is already unavailable; delete again to resume.",
  deleted: "Bytes are gone. Size, SHA-256, history and receipts are kept as evidence.",
};
const inUseHelp: Record<string, string> = {
  current_path: "a current path points at it; remove or replace that path",
  delivery_active: "a delivery is queued, running, retrying or ambiguous",
  workflow_run_active: "a workflow run is queued, running or needs attention",
  exchange_open: "an artifact exchange offering it is still open",
  check_running: "an intake check is running on it",
  recheck_pending: "a re-check is proposed or approved",
  projection_pending: "a record projection is proposed, approved, running or failed",
  collection_active: "a collection input still holds it",
};
// Refusals the retention routes return, in words that say what to do next.
export const retentionMessages: Record<string, string> = {
  invalid_retention_command: "Check the values: whole days, expiry at least one hour and not shorter than the minimum, a case reference of letters, digits and ._:/- up to 64 characters.",
  legal_hold_active: "A legal hold keeps this file. Release every hold before deleting.",
  retention_period_active: "The minimum retention period has not passed yet. Wait for the date shown, or change the policy if that is the right decision.",
  file_bytes_deleted: "These bytes were deleted under retention. Their size, SHA-256 and history remain for evidence.",
  deletion_incomplete_retry: "Some stored copies were still present after removal. The file stays unavailable; delete again to resume.",
  ...Object.fromEntries(Object.entries(inUseHelp).map(([k, v]) => ["file_in_use_" + k, "The file is still in use: " + v + "."])),
};
const rootDigest = digestBytes(new TextEncoder().encode("/"));
export function retentionAllowed(session: Session): boolean {
  const c = session.identity;
  return c.root_policy_digest === rootDigest && ["inspect", "audit_read", "admin"].some((p) => c.permissions.includes(p));
}
const days = (seconds: number) => (seconds % DAY === 0 ? `${seconds / DAY} day(s)` : `${seconds} second(s)`);

// Retention is policy plus one file at a time. Reads never change state;
// every write is a separate deliberate action that the database re-checks.
export function Retention({ api, session, refresh, onError, onNotice }: { api: Api; session: Session; refresh: number; onError: (error: unknown) => void; onNotice: (message: string) => void }) {
  const can = (...words: string[]) => words.every((w) => session.identity.permissions.includes(w));
  const [policy, setPolicy] = useState<RetentionPolicy | null | undefined>(undefined),
    [minimumDays, setMinimumDays] = useState("0"),
    [expiryDays, setExpiryDays] = useState(""),
    [fileID, setFileID] = useState(""),
    [view, setView] = useState<FileRetention | null>(null),
    [caseReference, setCaseReference] = useState(""),
    [confirmDelete, setConfirmDelete] = useState(false),
    [busy, setBusy] = useState(false);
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
  function showPolicy(p: RetentionPolicy | null) {
    setPolicy(p);
    setMinimumDays(p ? String(Math.ceil(p.minimum_seconds / DAY)) : "0");
    setExpiryDays(p?.expire_after_seconds ? String(Math.ceil(p.expire_after_seconds / DAY)) : "");
  }
  useEffect(() => {
    owner.current = stamp;
    setView(null);
    setConfirmDelete(false);
    void run(() => api.retentionPolicy(), showPolicy);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, stamp, refresh]);

  function savePolicy(event: FormEvent) {
    event.preventDefault();
    const minimum = Number(minimumDays) * DAY,
      expiry = expiryDays.trim() === "" ? null : Number(expiryDays) * DAY;
    if (!Number.isSafeInteger(minimum) || minimum < 0 || minimum > MAX_RETENTION_SECONDS || (expiry !== null && (!Number.isSafeInteger(expiry) || expiry < Math.max(DAY, minimum) || expiry > MAX_RETENTION_SECONDS))) {
      onNotice(retentionMessages.invalid_retention_command!);
      return;
    }
    void run(() => api.setRetentionPolicy(policy?.revision ?? 0, minimum, expiry), (r) => {
      showPolicy(r.policy!);
      onNotice(r.replayed ? "That exact policy change was already recorded." : `Policy revision ${r.policy!.revision} recorded.`);
    });
  }
  function lookUp(event: FormEvent) {
    event.preventDefault();
    setConfirmDelete(false);
    void run(() => api.fileRetention(fileID.trim()), setView);
  }
  const reload = (file: string) => api.fileRetention(file);
  function placeHold(event: FormEvent) {
    event.preventDefault();
    if (!view) return;
    if (!caseReferencePattern.test(caseReference)) {
      onNotice(retentionMessages.invalid_retention_command!);
      return;
    }
    const file = view.file_id;
    void run(async () => { await api.placeLegalHold(file, caseReference); return reload(file); }, (v) => { setView(v); setCaseReference(""); onNotice("Legal hold placed."); });
  }
  function release(hold: string) {
    if (!view) return;
    const file = view.file_id;
    void run(async () => { await api.releaseLegalHold(file, hold); return reload(file); }, (v) => { setView(v); onNotice("Legal hold released."); });
  }
  function deleteBytes(event: FormEvent) {
    event.preventDefault();
    if (!view || !confirmDelete) return;
    const file = view.file_id;
    void run(async () => { await api.deleteFileBytes(file); return reload(file); }, (v) => { setView(v); setConfirmDelete(false); onNotice("Every stored copy was removed; the evidence remains."); });
  }

  const activeHolds = view?.holds.filter((h) => h.released_at === undefined) ?? [];
  return (
    <section aria-label="Retention">
      <p>
        Retention decides when stored bytes may be thrown away. Deletion removes every stored copy of a file and keeps its size, SHA-256 and history. Backups taken earlier keep their copy until their own retention ends, and this is not secure erasure of the disk.
      </p>
      <section aria-label="Retention policy">
        <h2>Policy</h2>
        {policy === undefined ? (
          <p>Loading policy</p>
        ) : policy === null ? (
          <p>No policy yet: files may be deleted at any time and never expire by themselves.</p>
        ) : (
          <p>
            Revision {policy.revision}: keep every file at least {days(policy.minimum_seconds)}
            {policy.expire_after_seconds !== null ? `; sweep files older than ${days(policy.expire_after_seconds)}` : "; files never expire by themselves"}. Changed <time dateTime={policy.changed_at}>{policy.changed_at}</time>.
          </p>
        )}
        {can("admin", "accounts_manage") && policy !== undefined && (
          <form onSubmit={savePolicy}>
            <label>
              Keep at least (days)
              <input inputMode="numeric" pattern="[0-9]{1,4}" required value={minimumDays} disabled={busy} onChange={(e) => setMinimumDays(e.target.value)} />
            </label>
            <label>
              Delete after (days, empty for never)
              <input inputMode="numeric" pattern="[0-9]{0,4}" value={expiryDays} disabled={busy} onChange={(e) => setExpiryDays(e.target.value)} />
            </label>
            <button disabled={busy}>Record new policy revision</button>
          </form>
        )}
      </section>
      <section aria-label="File retention">
        <h2>One file</h2>
        <form onSubmit={lookUp}>
          <label>
            File ID
            <input required pattern="[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" value={fileID} disabled={busy} onChange={(e) => { setFileID(e.target.value); setView(null); }} />
          </label>
          <button disabled={busy}>Show retention</button>
        </form>
        {view && (
          <>
            <dl>
              <dt>State</dt>
              <dd>
                <strong>{view.state}</strong>: {stateHelp[view.state]}
                {view.in_use && ` Reason: ${inUseHelp[view.in_use]}.`}
              </dd>
              <dt>Size and SHA-256</dt>
              <dd>{view.size_bytes} bytes, <code>{view.sha256}</code></dd>
              <dt>Accepted</dt>
              <dd><time dateTime={view.accepted_at}>{view.accepted_at}</time></dd>
              <dt>Deletable from</dt>
              <dd><time dateTime={view.deletable_from}>{view.deletable_from}</time></dd>
              {view.expires_at && (<><dt>Expires</dt><dd><time dateTime={view.expires_at}>{view.expires_at}</time></dd></>)}
              {view.deletion && (
                <>
                  <dt>Deletion</dt>
                  <dd>
                    {view.deletion.state}, {view.deletion.object_count} stored object(s), reason {view.deletion.reason}, started <time dateTime={view.deletion.requested_at}>{view.deletion.requested_at}</time>
                    {view.deletion.completed_at && <>, finished <time dateTime={view.deletion.completed_at}>{view.deletion.completed_at}</time></>}
                  </dd>
                </>
              )}
            </dl>
            <h3>Legal holds</h3>
            {view.holds.length === 0 ? (
              <p>No holds.</p>
            ) : (
              <table>
                <thead><tr><th>Case</th><th>Placed</th><th>Released</th><th></th></tr></thead>
                <tbody>
                  {view.holds.map((h) => (
                    <tr key={h.hold_id}>
                      <td><code>{h.case_reference}</code></td>
                      <td><time dateTime={h.placed_at}>{h.placed_at}</time></td>
                      <td>{h.released_at ? <time dateTime={h.released_at}>{h.released_at}</time> : "active"}</td>
                      <td>{!h.released_at && can("admin", "audit_read") && <button disabled={busy} onClick={() => release(h.hold_id)}>Release hold</button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {can("admin", "audit_read") && view.state !== "deleted" && view.state !== "removing" && (
              <form onSubmit={placeHold}>
                <label>
                  Case reference
                  <input required pattern="[A-Za-z0-9][A-Za-z0-9._:/\-]{0,63}" value={caseReference} disabled={busy} onChange={(e) => setCaseReference(e.target.value)} />
                </label>
                <button disabled={busy}>Place legal hold</button>
              </form>
            )}
            {can("admin", "manage_paths") && view.state !== "deleted" && activeHolds.length === 0 && (
              <form onSubmit={deleteBytes}>
                <label>
                  <input type="checkbox" checked={confirmDelete} disabled={busy} onChange={(e) => setConfirmDelete(e.target.checked)} />
                  I understand this removes every stored copy of these bytes and cannot be undone. Earlier backups are not touched.
                </label>
                <button disabled={busy || !confirmDelete}>{view.state === "removing" ? "Resume deletion" : "Delete stored bytes"}</button>
              </form>
            )}
          </>
        )}
      </section>
    </section>
  );
}
