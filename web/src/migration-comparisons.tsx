import { useEffect, useState } from "react";
import { Api } from "./api";
import {
  asMigrationComparisonDetail,
  asMigrationComparisonPage,
  comparisonDifferences,
  comparisonTitle,
  comparisonWords,
  differenceWords,
  visiblePath,
  type MigrationComparison,
  type MigrationDifference,
  type MigrationWave,
} from "./migration-wave-types";

// The recorded comparisons of one wave, newest first. Each is one
// walk-through of the old server and the copy: a check the operator ran
// with migration-compare-sftp, or the last look migration-cutover-sftp
// took. Like a moving-house checklist filed with the move, it says when the
// rooms were compared, how many matched and exactly which did not, so
// anyone deciding whether to cut over can read it here.
export function WaveComparisons({ api, wave }: { api: Api; wave: MigrationWave }) {
  const base = `${api.prefix}/migration-waves/${encodeURIComponent(wave.wave_id)}/comparisons`;
  const [comparisons, setComparisons] = useState<MigrationComparison[] | null>(null),
    [next, setNext] = useState(""),
    [notice, setNotice] = useState(""),
    [busy, setBusy] = useState(false),
    [shown, setShown] = useState<MigrationComparison | null>(null);
  useEffect(() => {
    let live = true;
    setComparisons(null);
    setShown(null);
    setNotice("");
    api
      .request(base, {}, asMigrationComparisonPage)
      .then((p) => {
        if (!live) return;
        setComparisons(p.comparisons);
        setNext(p.next ?? "");
      })
      .catch(() => live && setNotice("This wave's comparisons could not be read."));
    return () => {
      live = false;
    };
  }, [api, base]);
  async function more() {
    setBusy(true);
    try {
      const p = await api.request(`${base}?after=${encodeURIComponent(next)}`, {}, asMigrationComparisonPage);
      setComparisons((c) => [...(c ?? []), ...p.comparisons]);
      setNext(p.next ?? "");
    } catch {
      setNotice("Older comparisons could not be read.");
    } finally {
      setBusy(false);
    }
  }
  const title = `comparisons-${wave.wave_id}`;
  return (
    <section aria-labelledby={title}>
      <h4 id={title}>{`Comparisons of ${wave.target}`}</h4>
      {notice && <p role="status">{notice}</p>}
      {comparisons && comparisons.length === 0 && (
        <p>No comparison has been recorded for this wave yet. The operator records one each time they run migration-compare-sftp or cut over.</p>
      )}
      {comparisons && comparisons.length > 0 && (
        <table aria-label={`Comparisons of ${wave.target}`}>
          <thead>
            <tr>
              <th scope="col">What it found</th>
              <th scope="col">Report</th>
              <th scope="col">Differences</th>
            </tr>
          </thead>
          <tbody>
            {comparisons.map((c) => (
              <tr key={c.comparison_id}>
                <td>{comparisonWords(c)}</td>
                <td>
                  <span className="help">{`SHA-256 ${c.report_sha256.slice(0, 12)}…`}</span>
                </td>
                <td>
                  {comparisonDifferences(c) === 0 ? (
                    "None"
                  ) : (
                    <button type="button" aria-expanded={shown?.comparison_id === c.comparison_id} onClick={() => setShown(shown?.comparison_id === c.comparison_id ? null : c)}>
                      {shown?.comparison_id === c.comparison_id ? "Hide differences" : "Show differences"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {next && (
        <p>
          <button type="button" disabled={busy} onClick={() => void more()}>
            Show older comparisons
          </button>
        </p>
      )}
      {shown && <ComparisonDifferences key={shown.comparison_id} api={api} base={base} comparison={shown} />}
    </section>
  );
}

// The files one comparison found different, in the report's path order, a
// page at a time, each with what it means and the usual next step.
function ComparisonDifferences({ api, base, comparison }: { api: Api; base: string; comparison: MigrationComparison }) {
  const url = `${base}/${encodeURIComponent(comparison.comparison_id)}`;
  const [differences, setDifferences] = useState<MigrationDifference[] | null>(null),
    [next, setNext] = useState(0),
    [notice, setNotice] = useState(""),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    let live = true;
    api
      .request(url, {}, asMigrationComparisonDetail)
      .then((d) => {
        if (!live) return;
        setDifferences(d.differences);
        setNext(d.next ?? 0);
      })
      .catch(() => live && setNotice("This comparison's differences could not be read."));
    return () => {
      live = false;
    };
  }, [api, url]);
  async function more() {
    setBusy(true);
    try {
      const d = await api.request(`${url}?after=${next}`, {}, asMigrationComparisonDetail);
      setDifferences((x) => [...(x ?? []), ...d.differences]);
      setNext(d.next ?? 0);
    } catch {
      setNotice("More differences could not be read.");
    } finally {
      setBusy(false);
    }
  }
  const label = `Differences found (${comparisonTitle(comparison)})`;
  return (
    <div>
      {notice && <p role="status">{notice}</p>}
      {differences && (
        <table aria-label={label}>
          <thead>
            <tr>
              <th scope="col">File at the old server</th>
              <th scope="col">What differs</th>
              <th scope="col">Usual next step</th>
            </tr>
          </thead>
          <tbody>
            {differences.map((d) => {
              const words = differenceWords(d.status);
              return (
                <tr key={d.ordinal}>
                  <td>{visiblePath(d.path)}</td>
                  <td>
                    <span>{words.meaning}</span>
                    {(d.source_sha256 || d.copied_sha256) && (
                      <>
                        <br />
                        <span className="help">
                          {[d.source_sha256 && `now ${d.source_sha256.slice(0, 12)}…`, d.copied_sha256 && `copied ${d.copied_sha256.slice(0, 12)}…`].filter(Boolean).join(", ")}
                        </span>
                      </>
                    )}
                  </td>
                  <td>{words.next}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {next > 0 && (
        <p>
          <button type="button" disabled={busy} onClick={() => void more()}>
            Show more differences
          </button>
        </p>
      )}
    </div>
  );
}
