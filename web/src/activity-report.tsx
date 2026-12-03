import { useEffect, useRef, useState, type FormEvent } from "react";
import { Api } from "./api";
import { operationKey } from "./crypto";
import { ApiError, type Session } from "./types";
import {
  auditHistoryAllowed,
  auditHistorySessionStamp,
} from "./audit-history-types";
import {
  normalizeActivityReport,
  normalizeActivityReportDefinition,
  normalizeActivityReportSchedule,
  type ActivityReportDefinition,
  type ActivityReportResult,
  type ActivityReportSchedule,
} from "./activity-report-types";

export function ActivityReport({
  api,
  session,
  refresh,
  onError,
}: {
  api: Api;
  session: Session;
  refresh: number;
  onError: (error: unknown) => void;
}) {
  const [actor, setActor] = useState(""),
    [resource, setResource] = useState(""),
    [kinds, setKinds] = useState(""),
    [from, setFrom] = useState(""),
    [until, setUntil] = useState(""),
    [definitionName, setDefinitionName] = useState(""),
    [windowSeconds, setWindowSeconds] = useState("86400"),
    [definitions, setDefinitions] = useState<ActivityReportDefinition[]>([]),
    [definitionNext, setDefinitionNext] = useState(""),
    [schedules, setSchedules] = useState<ActivityReportSchedule[]>([]),
    [scheduleNext, setScheduleNext] = useState(""),
    [firstDue, setFirstDue] = useState(""),
    [everySeconds, setEverySeconds] = useState("86400"),
    [graceSeconds, setGraceSeconds] = useState("900"),
    [resultDue, setResultDue] = useState(""),
    [busy, setBusy] = useState(false),
    [report, setReport] = useState<ActivityReportResult | null>(null),
    [download, setDownload] = useState<{ reportURL: string; selectorsURL: string } | null>(null);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp),
    apiOwner = useRef(api),
    active = useRef<AbortController | null>(null),
    generation = useRef(0),
    pendingSave = useRef(""),
    pendingSchedule = useRef(""),
    urls = useRef<string[]>([]);
  const clearDownloads = () => {
    for (const url of urls.current) URL.revokeObjectURL(url);
    urls.current = [];
    setDownload(null);
  };
  const selectors = () => normalizeActivityReport({
    from,
    until,
    kinds: kinds.split(",").map((kind) => kind.trim()),
    ...(actor ? { actor_id: actor } : {}),
    ...(resource ? { resource_id: resource } : {}),
  });
  const current = () =>
    apiOwner.current === api &&
    api.session === session &&
    owner.current === stamp &&
    auditHistorySessionStamp(api.session) === stamp &&
    auditHistoryAllowed(session.identity);
  useEffect(() => {
    const changed = owner.current !== stamp || apiOwner.current !== api;
    owner.current = stamp;
    apiOwner.current = api;
    generation.current++;
    active.current?.abort();
    setReport(null);
    setDefinitions([]);
    setDefinitionNext("");
    setSchedules([]);
    setScheduleNext("");
    pendingSave.current = "";
    pendingSchedule.current = "";
    clearDownloads();
    setBusy(false);
    if (changed) {
      setActor("");
      setResource("");
      setKinds("");
      setFrom("");
      setUntil("");
      setDefinitionName("");
      setWindowSeconds("86400");
      setFirstDue("");
      setEverySeconds("86400");
      setGraceSeconds("900");
      setResultDue("");
    }
    return () => {
      generation.current++;
      active.current?.abort();
      for (const url of urls.current) URL.revokeObjectURL(url);
      urls.current = [];
    };
  }, [api, stamp, refresh]);
  function change(action: () => void) {
    action();
    pendingSave.current = "";
    pendingSchedule.current = "";
    setReport(null);
    clearDownloads();
  }
  async function saveDefinition() {
    if (!current() || busy) return;
    const serial = ++generation.current, controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    setBusy(true);
    try {
      if (!pendingSave.current) pendingSave.current = operationKey();
      const input = normalizeActivityReportDefinition({
        request_key: pendingSave.current, name: definitionName, window_seconds: Number(windowSeconds),
        kinds: kinds.split(",").map((kind) => kind.trim()),
        ...(actor ? { actor_id: actor } : {}),
        ...(resource ? { resource_id: resource } : {}),
      });
      const saved = await api.saveActivityReportDefinition(input, controller.signal);
      if (serial !== generation.current || controller.signal.aborted || !current()) return;
      pendingSave.current = "";
      setDefinitions((prior) => prior.some((d) => d.id === saved.id) ? prior : [...prior, saved].sort((a, b) => a.id.localeCompare(b.id)));
    } catch (error) {
      if (serial === generation.current && !controller.signal.aborted && current()) onError(error);
    } finally {
      if (serial === generation.current) setBusy(false);
    }
  }
  async function loadDefinitions(after = "") {
    if (!current() || busy) return;
    const serial = ++generation.current, controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    setBusy(true);
    try {
      const page = await api.activityReportDefinitions(after, controller.signal);
      if (serial !== generation.current || controller.signal.aborted || !current()) return;
      setDefinitions((prior) => after ? [...prior, ...page.definitions] : page.definitions);
      setDefinitionNext(page.next ?? "");
    } catch (error) {
      if (serial === generation.current && !controller.signal.aborted && current()) onError(error);
    } finally {
      if (serial === generation.current) setBusy(false);
    }
  }
  async function exportDefinition(definition: ActivityReportDefinition) {
    if (!current() || busy) return;
    const serial = ++generation.current, controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    clearDownloads();
    setBusy(true);
    try {
      const result = await api.exportActivityReportDefinition(definition, controller.signal);
      if (serial !== generation.current || controller.signal.aborted || !current()) return;
      const reportURL = URL.createObjectURL(new Blob([JSON.stringify(result.envelope) + "\n"], { type: "application/json" })),
        selectorsURL = URL.createObjectURL(new Blob([JSON.stringify(result.selectors) + "\n"], { type: "application/json" }));
      urls.current = [reportURL, selectorsURL];
      setDownload({ reportURL, selectorsURL });
    } catch (error) {
      if (serial === generation.current && !controller.signal.aborted && current()) onError(error);
    } finally {
      if (serial === generation.current) setBusy(false);
    }
  }
  // Every schedule action shares one generation, so a stale reply after a
  // session change or a newer click can never update the visible state.
  async function run(action: (signal: AbortSignal) => Promise<(() => void) | void>, downloads = false) {
    if (!current() || busy) return;
    const serial = ++generation.current, controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    if (downloads) clearDownloads();
    setBusy(true);
    try {
      const apply = await action(controller.signal);
      if (serial !== generation.current || controller.signal.aborted || !current()) return;
      apply?.();
    } catch (error) {
      if (serial === generation.current && !controller.signal.aborted && current()) onError(error);
    } finally {
      if (serial === generation.current) setBusy(false);
    }
  }
  const scheduleDefinition = (definition: ActivityReportDefinition) => run(async (signal) => {
    if (!pendingSchedule.current) pendingSchedule.current = operationKey();
    const input = normalizeActivityReportSchedule({ request_key: pendingSchedule.current, definition_id: definition.id,
      first_due: firstDue, every_seconds: Number(everySeconds), late_grace_seconds: Number(graceSeconds) });
    const created = await api.createActivityReportSchedule(input, signal);
    return () => {
      pendingSchedule.current = "";
      setSchedules((prior) => [...prior.filter((s) => s.id !== created.id), created].sort((a, b) => a.id.localeCompare(b.id)));
    };
  });
  const loadSchedules = (after = "") => run(async (signal) => {
    const page = await api.activityReportSchedules(after, signal);
    return () => {
      setSchedules((prior) => after ? [...prior, ...page.schedules] : page.schedules);
      setScheduleNext(page.next ?? "");
    };
  });
  const setScheduleState = (schedule: ActivityReportSchedule, activeState: boolean) => run(async (signal) => {
    const updated = await api.setActivityReportScheduleState(schedule, activeState, signal);
    return () => setSchedules((prior) => prior.map((s) => s.id === updated.id ? updated : s));
  });
  const scheduledResult = (schedule: ActivityReportSchedule) => run(async (signal) => {
    const definition = definitions.find((d) => d.id === schedule.definition_id);
    if (!definition) throw new ApiError("activity_report_definition_not_loaded", 400);
    const result = await api.scheduledActivityReportResult(schedule, definition, resultDue, signal);
    return () => {
      const reportURL = URL.createObjectURL(new Blob([JSON.stringify(result.envelope) + "\n"], { type: "application/json" })),
        selectorsURL = URL.createObjectURL(new Blob([JSON.stringify(result.selectors) + "\n"], { type: "application/json" }));
      urls.current = [reportURL, selectorsURL];
      setDownload({ reportURL, selectorsURL });
    };
  }, true);
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!current() || busy) return;
    const serial = ++generation.current,
      controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    setReport(null);
    setBusy(true);
    try {
      const input = selectors();
      const result = await api.activityReport(input, controller.signal);
      if (
        serial === generation.current &&
        !controller.signal.aborted &&
        current()
      )
        setReport(result);
    } catch (error) {
      if (
        serial === generation.current &&
        !controller.signal.aborted &&
        current()
      )
        onError(error);
    } finally {
      if (serial === generation.current) setBusy(false);
    }
  }
  async function exportReport() {
    if (!current() || busy) return;
    const serial = ++generation.current,
      controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    clearDownloads();
    setBusy(true);
    try {
      const result = await api.activityReportExport(selectors(), controller.signal);
      if (serial !== generation.current || controller.signal.aborted || !current()) return;
      const reportURL = URL.createObjectURL(new Blob([JSON.stringify(result.envelope) + "\n"], { type: "application/json" })),
        selectorsURL = URL.createObjectURL(new Blob([JSON.stringify(result.selectors) + "\n"], { type: "application/json" }));
      urls.current = [reportURL, selectorsURL];
      setDownload({ reportURL, selectorsURL });
    } catch (error) {
      if (serial === generation.current && !controller.signal.aborted && current()) onError(error);
    } finally {
      if (serial === generation.current) setBusy(false);
    }
  }
  if (!current())
    return (
      <p role="alert">
        Reconnect with current root audit permission to count recorded actions.
      </p>
    );
  return (
    <section aria-label="Activity report">
      <h2>Count recorded actions</h2>
      <p>
        Name one to sixteen event types and a UTC window of at most 31 days.
        Counts come from recorded events. They do not confirm file delivery,
        receiver processing or a business outcome.
      </p>
      <form onSubmit={(event) => void submit(event)}>
        <label>
          Event types, separated by commas
          <input
            value={kinds}
            onChange={(event) => change(() => setKinds(event.target.value))}
            disabled={busy}
            required
            maxLength={2064}
            placeholder="FileAccepted, DeliveryTransitioned"
          />
        </label>
        <label>
          From UTC, inclusive
          <input
            value={from}
            onChange={(event) => change(() => setFrom(event.target.value))}
            disabled={busy}
            required
            maxLength={27}
            placeholder="2026-11-05T00:00:00Z"
          />
        </label>
        <label>
          Until UTC, exclusive
          <input
            value={until}
            onChange={(event) => change(() => setUntil(event.target.value))}
            disabled={busy}
            required
            maxLength={27}
            placeholder="2026-11-06T00:00:00Z"
          />
        </label>
        <label>
          Report actor ID (optional)
          <input
            value={actor}
            onChange={(event) => change(() => setActor(event.target.value))}
            disabled={busy}
            maxLength={36}
          />
        </label>
        <label>
          Report file or resource ID (optional)
          <input
            value={resource}
            onChange={(event) => change(() => setResource(event.target.value))}
            disabled={busy}
            maxLength={36}
          />
        </label>
        <button type="submit" disabled={busy}>
          {busy ? "Counting…" : "Count recorded actions"}
        </button>
        <button type="button" disabled={busy} onClick={() => void exportReport()}>
          Prepare signed report
        </button>
      </form>
      <section aria-label="Saved activity reports">
        <h3>Saved report definitions</h3>
        <p>Save these event types and exact filters with a rolling window. Each run ends at its current database time and signs that fixed window.</p>
        <label>
          Saved report name
          <input value={definitionName} onChange={(event) => change(() => setDefinitionName(event.target.value))} disabled={busy} maxLength={80} />
        </label>
        <label>
          Window in seconds, up to 31 days
          <input type="number" min="1" max="2678400" step="1" value={windowSeconds} onChange={(event) => change(() => setWindowSeconds(event.target.value))} disabled={busy} />
        </label>
        <button type="button" disabled={busy} onClick={() => void saveDefinition()}>Save definition</button>{" "}
        <button type="button" disabled={busy} onClick={() => void loadDefinitions()}>Load saved reports</button>
        {definitions.length > 0 && <ul>{definitions.map((definition) => <li key={definition.id}>
          {definition.name}: {definition.window_seconds} seconds ending when run. {definition.kinds.join(", ")}.{" "}
          <button type="button" disabled={busy} onClick={() => void exportDefinition(definition)}>Prepare {definition.name}</button>
        </li>)}</ul>}
        {definitionNext && <button type="button" disabled={busy} onClick={() => void loadDefinitions(definitionNext)}>More saved reports</button>}
      </section>
      <section aria-label="Scheduled activity reports">
        <h3>Scheduled reports</h3>
        <p>
          A schedule works like an alarm clock for a saved report. At each due time, a separate
          freightctl worker signs the window that ends exactly then and keeps the signed file.
          The browser never signs. If no worker runs within the late grace, that window is
          recorded as missed and is not filled in later.
        </p>
        <label>
          First due time, UTC whole second
          <input value={firstDue} onChange={(event) => change(() => setFirstDue(event.target.value))} disabled={busy} maxLength={20} placeholder="2026-12-04T08:00:00Z" />
        </label>
        <label>
          Repeat every, in seconds (60 to 366 days)
          <input type="number" min="60" max="31622400" step="1" value={everySeconds} onChange={(event) => change(() => setEverySeconds(event.target.value))} disabled={busy} />
        </label>
        <label>
          Late grace, in seconds (shorter than the repeat)
          <input type="number" min="1" max="86400" step="1" value={graceSeconds} onChange={(event) => change(() => setGraceSeconds(event.target.value))} disabled={busy} />
        </label>
        {definitions.length > 0 && <ul>{definitions.map((definition) => <li key={definition.id}>
          <button type="button" disabled={busy} onClick={() => void scheduleDefinition(definition)}>Schedule {definition.name}</button>
        </li>)}</ul>}
        <button type="button" disabled={busy} onClick={() => void loadSchedules()}>Load schedules</button>
        <label>
          Signed result due time, UTC whole second
          <input value={resultDue} onChange={(event) => change(() => setResultDue(event.target.value))} disabled={busy} maxLength={20} placeholder="2026-12-04T08:00:00Z" />
        </label>
        {schedules.length > 0 && <ul>{schedules.map((schedule) => {
          const definition = definitions.find((d) => d.id === schedule.definition_id);
          return <li key={schedule.id}>
            {definition ? definition.name : "Saved report " + schedule.definition_id}: {schedule.state}, every {schedule.every_seconds} seconds, next due{" "}
            <time dateTime={schedule.next_due}>{schedule.next_due}</time>.{" "}
            <button type="button" disabled={busy} onClick={() => void setScheduleState(schedule, schedule.state !== "active")}>
              {schedule.state === "active" ? "Pause" : "Resume"} schedule
            </button>{" "}
            <button type="button" disabled={busy || !resultDue} onClick={() => void scheduledResult(schedule)}>Get signed result for due time</button>
          </li>;
        })}</ul>}
        {scheduleNext && <button type="button" disabled={busy} onClick={() => void loadSchedules(scheduleNext)}>More schedules</button>}
      </section>
      {busy && (
        <p role="status">
          Checking current audit permission and reading event metadata…
        </p>
      )}
      {download && (
        <div role="status">
          <p>Save both files. Verify the signed report with the separately trusted audit public key and these exact selectors.</p>
          <a href={download.reportURL} download="freightctl-activity-report-snapshot.json">Save signed report</a>{" "}
          <a href={download.selectorsURL} download="freightctl-activity-report-selectors.json">Save selectors</a>
        </div>
      )}
      {report && (
        <>
          <p role="status">
            {report.total} recorded actions from{" "}
            <time dateTime={report.from}>{report.from}</time> to{" "}
            <time dateTime={report.until}>{report.until}</time>. Observed{" "}
            <time dateTime={report.observed_at}>{report.observed_at}</time>.
          </p>
          <table>
            <caption>Recorded event counts, including zero counts</caption>
            <thead>
              <tr>
                <th scope="col">Event type</th>
                <th scope="col">Recorded actions</th>
              </tr>
            </thead>
            <tbody>
              {report.counts.map(({ kind, count }) => (
                <tr key={kind}>
                  <td>{kind}</td>
                  <td>{count}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p>
            Each request reads one current database snapshot. Run it again to
            see later events. Use receipts to check delivery or processing
            outcomes.
          </p>
        </>
      )}
    </section>
  );
}
