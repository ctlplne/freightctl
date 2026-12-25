import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { operationKey } from "./crypto";
import { approvalPost } from "./onboarding-approvals";
import { RunTimelinePanel } from "./run-timeline";
import { ApiError } from "./types";
import {
  asRunPage,
  runStates,
  runStateWords,
  type RunListItem,
  type RunPage,
} from "./runs-types";

// Runs that may still be cancelled: nothing more of them is sent.
const cancellable = ["queued", "running", "attention"];

// The words for refusals a cancel from the list can meet.
const cancelRefusals: Record<string, string> = {
  revision_conflict: "This run changed since the list was read. Refresh the runs and review it again.",
  operation_state_conflict: "This run can no longer be cancelled: a step is being published, or its outcome is uncertain and must be observed first, or the run already ended.",
  permission_denied: "Your account may not cancel this run.",
};
// Runs whose next step may be waiting for another try.
const waiting = ["running", "attention"];
const retryRefusals: Record<string, string> = {
  revision_conflict: cancelRefusals.revision_conflict as string,
  operation_state_conflict: "No step of it waits for another try: it is being sent, its outcome is uncertain and must be observed first, or the run already ended.",
  dispatch_approval_required: "The person who approved this delivery agreed to a number of attempts, and those are used up. It needs a new run and a new approval.",
  permission_denied: "Your account may not try this run again.",
};

// The account's own workflow runs, like the job tickets in one's own tray:
// each run's workflow, input file, recorded state and latest change, twenty
// at a time, and its timeline on request. It lists what was recorded;
// a run's own view gives the live observation. An account that may
// execute workflows can cancel an unfinished run from its row, after a
// review, with the same cancel as everywhere else.
export function WorkflowRuns({
  api,
  refresh,
  canCancel = false,
  canRetry = false,
  onError,
}: {
  api: Api;
  refresh: number;
  canCancel?: boolean;
  canRetry?: boolean;
  onError: (e: unknown) => void;
}) {
  const [page, setPage] = useState<RunPage | null>(null),
    [after, setAfter] = useState(""),
    [state, setState] = useState(""),
    [shown, setShown] = useState<RunListItem | null>(null),
    [reload, setReload] = useState(0),
    // The run under review keeps one operation key, so a retry after a
    // lost answer replays the same cancel instead of making another.
    [reviewing, setReviewing] = useState<{ run: RunListItem; key: string } | null>(null),
    [busy, setBusy] = useState(false),
    [notice, setNotice] = useState("");
  // One key per run and revision, so a repeat after a lost answer is the same
  // request. It sends nothing itself: the waiting step is due, that is all.
  const retryKeys = useRef(new Map<string, string>());
  async function retry(r: RunListItem) {
    if (busy) return;
    setBusy(true);
    setNotice("");
    const at = `${r.id}:${r.revision}`,
      key = retryKeys.current.get(at) ?? "browser-run-retry-" + operationKey();
    retryKeys.current.set(at, key);
    try {
      await approvalPost(api, `${api.prefix}/workflow-runs/${r.id}/retry`, { definition_hash: r.workflow.hash, expected_revision: r.revision }, key, (v) => {
        const o = v as { replayed?: unknown };
        if (typeof o !== "object" || o === null || typeof o.replayed !== "boolean") throw new ApiError("invalid_server_response", 502);
        return o;
      });
      setNotice(`The step that run ${r.id} waits for is due now. The next worker that comes round tries it.`);
      setReload((n) => n + 1);
    } catch (e) {
      const words = e instanceof ApiError ? retryRefusals[e.code] : undefined;
      if (words) setNotice(`Run ${r.id} is not tried again. ${words}`);
      else onError(e);
    } finally {
      setBusy(false);
    }
  }
  async function cancel(p: { run: RunListItem; key: string }) {
    if (busy) return;
    setBusy(true);
    try {
      await approvalPost(
        api,
        `${api.prefix}/workflow-runs/${p.run.id}/cancel`,
        { definition_hash: p.run.workflow.hash, expected_revision: p.run.revision },
        p.key,
        (v) => {
          const o = v as { replayed?: unknown };
          if (typeof o !== "object" || o === null || typeof o.replayed !== "boolean") throw new ApiError("invalid_server_response", 502);
          return o;
        },
      );
      setReviewing(null);
      setNotice(`Run ${p.run.id} is cancelled. Steps not yet started will not start; anything already delivered stays delivered.`);
      setReload((n) => n + 1);
    } catch (e) {
      const words = e instanceof ApiError ? cancelRefusals[e.code] : undefined;
      if (words) setNotice(`Run ${p.run.id} was not cancelled. ${words}`);
      else onError(e);
    } finally {
      setBusy(false);
    }
  }
  const timelineHeading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    const c = new AbortController(),
      limit = 20;
    api
      .request(
        `${api.prefix}/workflow-runs?limit=${limit}&after=${after}${state ? `&state=${state}` : ""}`,
        { signal: c.signal },
        (v) => asRunPage(v, after, limit, state),
      )
      .then((p) => {
        if (!c.signal.aborted) setPage(p);
      })
      .catch((e) => {
        if (!c.signal.aborted) onError(e);
      });
    return () => c.abort();
  }, [api, refresh, reload, after, state]);
  useEffect(() => {
    if (shown) timelineHeading.current?.focus();
  }, [shown]);
  return (
    <section aria-labelledby="workflow-runs-heading">
      <h2 id="workflow-runs-heading">Workflow runs</h2>
      <p>
        The runs you started, by schedule, collection or by hand, as they were
        last recorded. Open a run's timeline to see every moment from its file
        to its outcome.
      </p>
      <label>
        Show runs{" "}
        <select
          value={state}
          onChange={(e) => {
            // A new filter starts again from the first page.
            setAfter("");
            setState(e.target.value);
          }}
        >
          <option value="">in every state</option>
          {runStates.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </label>
      {page === null ? (
        <p>Loading your runs…</p>
      ) : (
        <table>
          <caption>Your workflow runs</caption>
          <thead>
            <tr>
              <th scope="col">Run</th>
              <th scope="col">Workflow and file</th>
              <th scope="col">State</th>
              <th scope="col">Last change</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody>
            {page.runs.length === 0 && (
              <tr>
                <td colSpan={5}>
                  {after
                    ? "No more runs."
                    : state
                      ? `You have no ${state} runs your current permissions can read.`
                      : "You have no runs your current permissions can read."}
                </td>
              </tr>
            )}
            {page.runs.map((r) => (
              <tr key={r.id}>
                <td>
                  <code>{r.id}</code>
                </td>
                <td>
                  workflow <code>{r.workflow.id}</code> version{" "}
                  {r.workflow.version}
                  <br />
                  file <code>{r.file_id}</code>
                </td>
                <td>{runStateWords(r)}</td>
                <td>{r.changed_at}</td>
                <td>
                  <button
                    aria-label={`Show timeline of run ${r.id}`}
                    onClick={() => setShown(r)}
                  >
                    Show timeline
                  </button>
                  {canRetry && waiting.includes(r.state) && (
                    <button className="secondary" aria-label={`Try again now: run ${r.id}`} disabled={busy} onClick={() => void retry(r)}>
                      Try again now
                    </button>
                  )}
                  {canCancel && cancellable.includes(r.state) && (
                    <button
                      className="secondary"
                      aria-label={`Review cancelling run ${r.id}`}
                      disabled={busy}
                      onClick={() => {
                        setNotice("");
                        setReviewing({ run: r, key: "browser-run-cancel-" + operationKey() });
                      }}
                    >
                      Review cancelling
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {notice && <p role="status">{notice}</p>}
      {reviewing && (
        <section aria-label="Review cancelling a run" className="review">
          <h3>Cancel run {reviewing.run.id}?</h3>
          <p>
            Nothing more is sent for this run: steps not yet started will not
            start, and a step that is staging stops before it delivers. A step
            whose file is being published, or whose outcome is uncertain, must
            be observed first, so the cancel is then refused. Anything already
            delivered stays delivered; nothing at a receiver is recalled.
          </p>
          <div className="actions">
            <button disabled={busy} onClick={() => void cancel(reviewing)}>
              Cancel this run
            </button>
            <button className="secondary" disabled={busy} onClick={() => setReviewing(null)}>
              Keep it
            </button>
          </div>
        </section>
      )}
      {page?.blocked_by_access_change && (
        <p>
          Some unfinished runs were started under an earlier grant. Your
          current permissions can neither read nor work them, so they are not
          listed; an administrator can restore your access.
        </p>
      )}
      <div className="actions">
        {after && (
          <button className="secondary" onClick={() => setAfter("")}>
            First runs
          </button>
        )}
        {page?.next && (
          <button
            className="secondary"
            onClick={() => setAfter(page.next ?? "")}
          >
            Next runs
          </button>
        )}
        <button className="secondary" onClick={() => setReload((n) => n + 1)}>
          Refresh runs
        </button>
      </div>
      {shown && (
        <section aria-labelledby="workflow-run-shown">
          <h3 id="workflow-run-shown" tabIndex={-1} ref={timelineHeading}>
            Run {shown.id}
          </h3>
          <RunTimelinePanel
            api={api}
            run={shown.id}
            moved={`${shown.state}:${shown.revision}:${reload}`}
          />
        </section>
      )}
    </section>
  );
}
