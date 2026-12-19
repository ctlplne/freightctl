import { useEffect, useState } from "react";
import { Api } from "./api";
import { asRunTimeline, expectedWords, outcomeWords, timelineAt, timelineWords, type RunTimeline } from "./run-timeline-types";

// A run's timeline: every recorded moment in order, from when its file was
// expected to the outcome it observed, like a parcel's tracking page. It is
// read again whenever the run moves (`moved` names its current states).
export function RunTimelinePanel({ api, run, moved }: { api: Api; run: string; moved: string }) {
  const [timeline, setTimeline] = useState<RunTimeline | null>(null),
    [notice, setNotice] = useState("");
  useEffect(() => {
    let live = true;
    setTimeline(null);
    setNotice("");
    api
      .request(`${api.prefix}/workflow-runs/${encodeURIComponent(run)}/timeline`, {}, (v) => asRunTimeline(v, run))
      .then((t) => live && setTimeline(t))
      .catch(() => live && setNotice("This run's timeline could not be read."));
    return () => {
      live = false;
    };
  }, [api, run, moved]);
  return (
    <section aria-labelledby={`timeline-${run}`}>
      <h4 id={`timeline-${run}`}>Timeline</h4>
      {notice && <p role="status">{notice}</p>}
      {timeline && (
        <>
          {timeline.expected && <p>{expectedWords(timeline.expected)}.</p>}
          <table aria-label="Run timeline">
            <thead>
              <tr>
                <th scope="col">When</th>
                <th scope="col">What happened</th>
              </tr>
            </thead>
            <tbody>
              {timeline.entries.map((e, i) => (
                <tr key={i}>
                  <td>{timelineAt(e)}</td>
                  <td>{timelineWords(e, timeline.expected)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {timeline.truncated && <p className="help">Only the first 500 moments are shown.</p>}
          <p>{outcomeWords(timeline.outcome)}.</p>
        </>
      )}
    </section>
  );
}
