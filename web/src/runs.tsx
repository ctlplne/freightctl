import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { RunTimelinePanel } from "./run-timeline";
import {
  asRunPage,
  runStates,
  runStateWords,
  type RunListItem,
  type RunPage,
} from "./runs-types";

// The account's own workflow runs, like the job tickets in one's own tray:
// each run's workflow, input file, recorded state and latest change, twenty
// at a time, and its timeline on request. It lists what was recorded;
// a run's own view gives the live observation.
export function WorkflowRuns({
  api,
  refresh,
  onError,
}: {
  api: Api;
  refresh: number;
  onError: (e: unknown) => void;
}) {
  const [page, setPage] = useState<RunPage | null>(null),
    [after, setAfter] = useState(""),
    [state, setState] = useState(""),
    [shown, setShown] = useState<RunListItem | null>(null),
    [reload, setReload] = useState(0);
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
                </td>
              </tr>
            ))}
          </tbody>
        </table>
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
