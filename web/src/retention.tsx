import { useEffect, useRef, useState, type FormEvent } from "react";
import { Api } from "./api";
import type { Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { digestBytes } from "./crypto";
import { caseReferencePattern, MAX_LEDGER_FILE_BYTES, MAX_RETENTION_SECONDS, readDeletionLedger, type DeletionLedger, type FileRetention, type ReapplyResult, type RetentionPolicy, type RetentionState } from "./retention-types";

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
  deletion_incomplete_retry: "Some stored copies were still present after removal. The file stays unavailable; delete again to resume.",
  invalid_deletion_ledger: "That file is not a deletion ledger for this tenant and partner. Choose a ledger saved here or by freightctl retention-ledger-export.",
  deletion_ledger_too_large: "The ledger has more than 100000 entries. Use freightctl retention-ledger-export and re-apply it from the CLI.",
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
    [refusedDays, setRefusedDays] = useState(""),
    [fileID, setFileID] = useState(""),
    [view, setView] = useState<FileRetention | null>(null),
    [caseReference, setCaseReference] = useState(""),
    [confirmDelete, setConfirmDelete] = useState(false),
    [busy, setBusy] = useState(false),
    [ledgerURL, setLedgerURL] = useState(""),
    [ledgerCount, setLedgerCount] = useState(0),
    [ledger, setLedger] = useState<DeletionLedger | null>(null),
    [confirmReapply, setConfirmReapply] = useState(false),
    [reapplied, setReapplied] = useState(0),
    [reapplyResult, setReapplyResult] = useState<ReapplyResult | null>(null);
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
    setRefusedDays(p?.expire_refused_after_seconds ? String(Math.ceil(p.expire_refused_after_seconds / DAY)) : "");
  }
  useEffect(() => {
    owner.current = stamp;
    setView(null);
    setConfirmDelete(false);
    setLedger(null);
    setReapplyResult(null);
    setConfirmReapply(false);
    void run(() => api.retentionPolicy(), showPolicy);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, stamp, refresh]);

  function savePolicy(event: FormEvent) {
    event.preventDefault();
    const minimum = Number(minimumDays) * DAY,
      expiry = expiryDays.trim() === "" ? null : Number(expiryDays) * DAY,
      refused = refusedDays.trim() === "" ? null : Number(refusedDays) * DAY;
    if (!Number.isSafeInteger(minimum) || minimum < 0 || minimum > MAX_RETENTION_SECONDS || (expiry !== null && (!Number.isSafeInteger(expiry) || expiry < Math.max(DAY, minimum) || expiry > MAX_RETENTION_SECONDS)) ||
      (refused !== null && (!Number.isSafeInteger(refused) || refused < Math.max(DAY, minimum) || refused > (expiry ?? MAX_RETENTION_SECONDS)))) {
      onNotice(retentionMessages.invalid_retention_command!);
      return;
    }
    void run(() => api.setRetentionPolicy(policy?.revision ?? 0, minimum, expiry, refused), (r) => {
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

  useEffect(() => () => { if (ledgerURL) URL.revokeObjectURL(ledgerURL); }, [ledgerURL]);
  function saveLedger() {
    void run(() => api.exportDeletionLedger(), (l) => {
      setLedgerCount(l.entries.length);
      setLedgerURL(URL.createObjectURL(new Blob([JSON.stringify(l) + "\n"], { type: "application/json" })));
    });
  }
  async function chooseLedger(file: File | undefined) {
    setLedger(null);
    setReapplyResult(null);
    setConfirmReapply(false);
    if (!file) return;
    if (file.size > MAX_LEDGER_FILE_BYTES) {
      onNotice(retentionMessages.invalid_deletion_ledger!);
      return;
    }
    void run(async () => readDeletionLedger(await file.text(), session.identity.tenant_id, session.identity.partner_id), (l) => {
      if (l.entries.length === 0) onNotice("This ledger records no deletions, so there is nothing to re-apply.");
      else setLedger(l);
    });
  }
  function reapply(event: FormEvent) {
    event.preventDefault();
    if (!ledger || !confirmReapply) return;
    setReapplied(0);
    void run(() => api.reapplyDeletionLedger(ledger, (n) => { if (current()) setReapplied(n); }), (r) => {
      setReapplyResult(r);
      setConfirmReapply(false);
      onNotice(r.deleted === 0 ? "Nothing needed deleting again." : `${r.deleted} file(s) deleted again.`);
    });
  }
  const outcomeCounts = reapplyResult ? Object.values(reapplyResult.outcomes).reduce<Record<string, number>>((m, o) => ({ ...m, [o]: (m[o] ?? 0) + 1 }), {}) : {};
  const needsAttention = reapplyResult ? Object.entries(reapplyResult.outcomes).filter(([, o]) => !["deleted", "resumed", "already_deleted", "absent"].includes(o)) : [];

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
            {policy.expire_after_seconds !== null ? `; sweep files older than ${days(policy.expire_after_seconds)}` : "; files never expire by themselves"}
            {policy.expire_refused_after_seconds !== undefined && `; sweep files that failed their check after ${days(policy.expire_refused_after_seconds)}`}. Changed <time dateTime={policy.changed_at}>{policy.changed_at}</time>.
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
            <label>
              Delete files that failed their check after (days, empty to treat them like all files)
              <input inputMode="numeric" pattern="[0-9]{0,4}" value={refusedDays} disabled={busy} onChange={(e) => setRefusedDays(e.target.value)} />
            </label>
            <button disabled={busy}>Record new policy revision</button>
          </form>
        )}
      </section>
      <section aria-label="Deletion ledger">
        <h2>Deletion ledger</h2>
        <p>
          The ledger is a copy of the shredding orders: every deleted file's ID, size and SHA-256. Save it somewhere your backups do not reach. If database and storage are ever restored from before some deletions, those bytes come back; re-applying the ledger deletes exactly those bytes again.
        </p>
        <button disabled={busy} onClick={saveLedger}>Prepare deletion ledger</button>
        {ledgerURL && (
          <p>
            <a href={ledgerURL} download="freightctl-deletion-ledger.json">Save deletion ledger</a> ({ledgerCount} deleted file(s)).
          </p>
        )}
        {can("admin", "manage_paths") && (
          <>
            <label>
              Re-apply a saved ledger after a restore
              <input type="file" accept="application/json" disabled={busy} onChange={(e) => { void chooseLedger(e.target.files?.[0]); e.target.value = ""; }} />
            </label>
            {ledger && (
              <form onSubmit={reapply}>
                <p>
                  Ledger exported <time dateTime={ledger.exported_at}>{ledger.exported_at}</time> with {ledger.entries.length} deleted file(s). Only files whose exact size and SHA-256 match are deleted; legal holds, the minimum period and files in use still refuse. A hold placed after the backup was lost by the restore: place it again first.
                </p>
                <label>
                  <input type="checkbox" checked={confirmReapply} disabled={busy} onChange={(e) => setConfirmReapply(e.target.checked)} />
                  I understand this deletes again every matching file in this ledger and cannot be undone.
                </label>
                <button disabled={busy || !confirmReapply}>Delete these bytes again</button>
                {busy && <p role="status">{reapplied} of {ledger.entries.length} sent</p>}
              </form>
            )}
            {reapplyResult && (
              <section aria-label="Re-apply result">
                <h3>Re-apply result</h3>
                <ul>
                  {Object.entries(outcomeCounts).map(([o, n]) => (
                    <li key={o}><code>{o}</code>: {n}</li>
                  ))}
                </ul>
                {needsAttention.length > 0 && (
                  <>
                    <p>These were not deleted. Resolve the reason, then re-apply the same ledger to resume.</p>
                    <ul>
                      {needsAttention.slice(0, 50).map(([f, o]) => (
                        <li key={f}><code>{f}</code>: {o}</li>
                      ))}
                    </ul>
                  </>
                )}
              </section>
            )}
          </>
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
                {view.refused && " Its content failed its check, so nobody can release it."}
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
