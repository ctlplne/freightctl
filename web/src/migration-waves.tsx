import { useEffect, useState } from "react";
import { Api } from "./api";
import { WaveComparisons } from "./migration-comparisons";
import { FreezeWindows } from "./migration-freeze";
import { PartnerAutomationPanel } from "./partner-automation";
import { asMigrationWavePage, waveCountWords, waveStateWords, type MigrationWave } from "./migration-wave-types";

// The account's own migration waves, newest first. A wave moves one old
// server account's files into one folder here; the operator copies, cuts
// over and rolls back with the migration commands, because each step signs
// in to the old server. This page shows where each wave stands and, for a
// chosen wave, every comparison those commands recorded.
export function MigrationWaves({ api, refresh, manager = false }: { api: Api; refresh: number; manager?: boolean }) {
  const [waves, setWaves] = useState<MigrationWave[] | null>(null),
    [next, setNext] = useState(""),
    [notice, setNotice] = useState(""),
    [busy, setBusy] = useState(false),
    [open, setOpen] = useState<MigrationWave | null>(null);
  useEffect(() => {
    let live = true;
    setWaves(null);
    setOpen(null);
    setNotice("");
    api
      .request(`${api.prefix}/migration-waves`, {}, asMigrationWavePage)
      .then((p) => {
        if (!live) return;
        setWaves(p.waves);
        setNext(p.next ?? "");
      })
      .catch(() => live && setNotice("Your migration waves could not be read."));
    return () => {
      live = false;
    };
  }, [api, refresh]);
  async function more() {
    setBusy(true);
    try {
      const p = await api.request(`${api.prefix}/migration-waves?after=${encodeURIComponent(next)}`, {}, asMigrationWavePage);
      setWaves((w) => [...(w ?? []), ...p.waves]);
      setNext(p.next ?? "");
    } catch {
      setNotice("More migration waves could not be read.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="waves-title">
      <h3 id="waves-title">Migration waves</h3>
      <p className="help">
        A wave moves one account's files from an old server into a folder here, like moving house one room at a time. It is copied first, then cut over once the
        old server and the copy compare identical, and can be rolled back. The operator runs those steps with the migration commands; this list shows where each
        of your waves stands.
      </p>
      <PartnerAutomationPanel api={api} manager={manager} refresh={refresh} />
      <FreezeWindows api={api} manager={manager} refresh={refresh} />
      {notice && <p role="status">{notice}</p>}
      {waves && waves.length === 0 && <p>You have no migration waves.</p>}
      {waves && waves.length > 0 && (
        <table aria-label="Migration waves">
          <thead>
            <tr>
              <th scope="col">Folder</th>
              <th scope="col">From</th>
              <th scope="col">Copied</th>
              <th scope="col">Where it stands</th>
              <th scope="col">Comparisons</th>
            </tr>
          </thead>
          <tbody>
            {waves.map((w) => (
              <tr key={w.wave_id}>
                <td>{w.target}</td>
                <td>
                  <span>{`${w.source_user} at ${w.source_address}`}</span>
                  <br />
                  <span className="help">{`${w.source_root} (host key ${w.source_host_fingerprint.slice(0, 19)}…)`}</span>
                </td>
                <td>{waveCountWords(w)}</td>
                <td>
                  <span>{waveStateWords(w)}</span>
                  <br />
                  <span className="help">{`manifest ${w.manifest_sha256.slice(0, 12)}…`}</span>
                </td>
                <td>
                  <button type="button" aria-expanded={open?.wave_id === w.wave_id} onClick={() => setOpen(open?.wave_id === w.wave_id ? null : w)}>
                    {open?.wave_id === w.wave_id ? "Hide comparisons" : "Show comparisons"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {next && (
        <p>
          <button type="button" disabled={busy} onClick={() => void more()}>
            Show older waves
          </button>
        </p>
      )}
      {open && <WaveComparisons key={open.wave_id} api={api} wave={open} />}
    </section>
  );
}
