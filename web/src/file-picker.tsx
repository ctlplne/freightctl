import { useEffect, useState } from "react";
import { Api } from "./api";
import { baseName } from "./file-manager-plan";
import type { Entry } from "./types";

export type PickedFile = { id: string; name: string; path: string };

// Choosing a file by browsing instead of typing its ID: one folder at a
// time, its subfolders to open and its published files to choose, from the
// first page of its listing, with a way up. Like pointing at a box on the
// shelf instead of reading out its serial number. Choosing only fills in
// the form; nothing is sent or proposed until that form is submitted, and
// the server checks the chosen file again then.
export function FilePicker({ api, label, start, onPick, onClose }: { api: Api; label: string; start: string; onPick: (file: PickedFile) => void; onClose: () => void }) {
  const [at, setAt] = useState(start),
    [entries, setEntries] = useState<Entry[] | null>(null),
    [partial, setPartial] = useState(false),
    [notice, setNotice] = useState("");
  useEffect(() => {
    let live = true;
    setEntries(null);
    setNotice("");
    api
      .entries(at)
      .then((p) => {
        if (!live) return;
        setEntries(p.entries.filter((e) => e.kind === "dir" || (e.kind === "file" && Boolean(e.file_id))));
        setPartial(Boolean(p.next));
      })
      .catch(() => live && setNotice("The files here could not be read."));
    return () => {
      live = false;
    };
  }, [api, at]);
  const up = at === "/" ? null : at.slice(0, at.lastIndexOf("/")) || "/";
  return (
    <div role="group" aria-label={label}>
      <p>
        Looking in <strong>{at}</strong>
      </p>
      {up && (
        <p>
          <button type="button" className="quiet" onClick={() => setAt(up)}>
            Up to {up}
          </button>
        </p>
      )}
      {notice && <p role="alert">{notice}</p>}
      {entries === null && !notice && <p role="status">Reading this folder…</p>}
      {entries !== null && entries.length === 0 && <p>No files or folders here.</p>}
      {entries !== null && entries.length > 0 && (
        <ul>
          {entries.map((e) =>
            e.kind === "dir" ? (
              <li key={e.path}>
                <button type="button" className="quiet" onClick={() => setAt(e.path)}>
                  Open folder {baseName(e.path)}
                </button>
              </li>
            ) : (
              <li key={e.path}>
                <button type="button" className="secondary" onClick={() => onPick({ id: e.file_id!, name: baseName(e.path), path: e.path })}>
                  Choose {baseName(e.path)}
                </button>
              </li>
            ),
          )}
        </ul>
      )}
      {partial && <p className="help">Only the first 100 entries of this folder are shown. Open a subfolder, or type the file ID instead.</p>}
      <p>
        <button type="button" className="quiet" onClick={onClose}>
          Close without choosing
        </button>
      </p>
    </div>
  );
}
