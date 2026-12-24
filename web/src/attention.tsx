import { useEffect, useRef, useState, type FormEvent } from "react";
import { Api } from "./api";
import type { Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import type { Attention as AttentionList, AttentionKind } from "./attention-types";
import { AttentionDigests } from "./attention-digests";

const titles: Record<AttentionKind, [string, string]> = {
  credential_expiry: ["Credentials expiring", "Unrevoked credentials that stop working inside the horizon, or already stopped. Rotate or extend them before a partner is locked out."],
  report_schedule_overdue: ["Report schedules with no worker", "Active schedules past their due time and grace with no live lease. Start or repair the report worker; the next pass records the missed window."],
  report_windows_missed: ["Report windows missed", "Windows the worker journaled as missed inside the horizon. They are never backfilled; request a one-time signed report if you need that period."],
  partner_certificate_expiry: ["Partner certificates expiring", "Receivers whose certificate, as your newest successful delivery to them over TLS recorded it, stops being valid inside the horizon or already has. Ask the partner to renew it before deliveries start failing."],
  guest_registration_requests: ["Sign-up requests waiting for you", "People who asked for a guest account through your sign-up forms (or any form, for an account manager) and are still waiting. Approve or decline them under Guests; nobody deciding within seven days lets a request expire."],
  accounts_stopping: ["Accounts stopping unless used", "Accounts the partner's unused-accounts rule stops inside the horizon unless someone signs in with them first, or has stopped already. Ask whether each is still needed: reactivate those that are and revoke the rest under Accounts."],
  stop_notices_failed: ["Stop notices that did not arrive", "Accounts whose mailed stop notice the relay refused or never answered, and that still stop on that date inside the horizon. The warning never reached the person and is not sent twice for the same date: tell them another way, and fix their notice address under Accounts for next time."],
  storage_near_limit: ["Storage nearly full", "Partners, or your whole organization, that hold at least 80 percent of what they may store. When it is all used, new files are refused; stored files are kept. Remove files nobody needs, or raise the partner's limit under Partners; only the server's operator can raise your organization's. If this section is not shown to an administrator, the storage has not been counted yet; look again in a few minutes."],
  delivery_attention: ["Deliveries needing a decision", "Ambiguous deliveries (the receiver may or may not have the file), blocked deliveries and those waiting to retry. Check the delivery receipt before acting."],
  collection_missing: ["Expected files not collected", "Partner collections past or near their cutoff without a captured file. A past-cutoff collection is never retried by itself; contact the partner or start a new collection."],
  arrival_missing: ["Scheduled files late or missing", "Calendar-expected partner files past their late boundary, past their arrival cutoff, recorded missing, ready but never run, or blocked by a failed probe. A cutoff nobody recorded usually means the schedule worker is stopped."],
  held_files: ["Files held by intake checks", "Files under your root that intake checks held, rejected or failed, and, if you manage intake, files of other accounts that wait for a check. Review the check evidence, then rerun or make a separate release decision."],
};
const horizons: [number, string][] = [
  [3600, "1 hour"],
  [86400, "24 hours"],
  [7 * 86400, "7 days"],
  [30 * 86400, "30 days"],
  [90 * 86400, "90 days"],
];

// Attention is a read of current rows at one database instant. Each section
// is filtered by the caller's own permission; a hidden section says so
// instead of looking empty. Nothing here changes state.
export function Attention({ api, session, refresh, onError }: { api: Api; session: Session; refresh: number; onError: (error: unknown) => void }) {
  const [horizon, setHorizon] = useState(86400),
    [busy, setBusy] = useState(false),
    [list, setList] = useState<AttentionList | null>(null);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp),
    active = useRef<AbortController | null>(null),
    generation = useRef(0);
  const current = () => api.session === session && owner.current === stamp && auditHistorySessionStamp(api.session) === stamp;
  async function load(seconds: number) {
    const serial = ++generation.current,
      controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    setList(null);
    setBusy(true);
    try {
      const result = await api.attention(seconds, controller.signal);
      if (serial === generation.current && !controller.signal.aborted && current()) setList(result);
    } catch (error) {
      if (serial === generation.current && !controller.signal.aborted && current()) onError(error);
    } finally {
      if (serial === generation.current) setBusy(false);
    }
  }
  useEffect(() => {
    const changed = owner.current !== stamp;
    owner.current = stamp;
    if (changed) setHorizon(86400);
    void load(changed ? 86400 : horizon);
    return () => {
      generation.current++;
      active.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, stamp, refresh]);
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!busy) void load(horizon);
  }
  return (
    <section aria-label="Operational attention">
      <p>
        A permission-filtered list computed from current records. It never marks an item handled; fix the cause and refresh. Each section shows at most 20 items.
      </p>
      <form onSubmit={submit}>
        <label>
          Look ahead and back
          <select value={horizon} disabled={busy} onChange={(e) => { setHorizon(Number(e.target.value)); setList(null); }}>
            {horizons.map(([seconds, label]) => (
              <option key={seconds} value={seconds}>{label}</option>
            ))}
          </select>
        </label>
        <button disabled={busy}>{busy ? "Loading attention" : "Show attention"}</button>
      </form>
      {list && (
        <>
          <p>
            Observed at <time dateTime={list.observed_at}>{list.observed_at}</time>
          </p>
          {list.sections.map((section) => {
            const [title, help] = titles[section.kind];
            return (
              <section key={section.kind} aria-label={title}>
                <h2>{title}</h2>
                <p>{help}</p>
                {!section.visible ? (
                  <p>Not shown to you. Your current permissions do not cover this section, so it may not be empty.</p>
                ) : section.items.length === 0 ? (
                  <p>Nothing needs attention here.</p>
                ) : (
                  <table>
                    <thead>
                      <tr><th>Resource</th><th>Name</th><th>Time</th><th>Detail</th></tr>
                    </thead>
                    <tbody>
                      {section.items.map((item) => (
                        <tr key={item.resource_id + item.at + item.detail}>
                          <td><code>{item.resource_id}</code></td>
                          <td>{item.label ?? ""}</td>
                          <td><time dateTime={item.at}>{item.at}</time></td>
                          <td>{item.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
                {section.truncated && <p>More items exist than shown. Resolve these first, or use the section’s own list.</p>}
              </section>
            );
          })}
        </>
      )}
      <AttentionDigests
        api={api}
        refresh={refresh}
        sectionTitle={(kind) => titles[kind][0]}
        canMake={["admin", "connections_manage"].some((p) => session.identity.permissions.includes(p))}
      />
    </section>
  );
}
