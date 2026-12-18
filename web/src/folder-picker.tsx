import { useEffect, useState } from "react";
import { Api } from "./api";
import { baseName } from "./file-manager-plan";
import type { Entry } from "./types";

// Choosing a destination folder by browsing instead of typing its path: one
// folder's subfolders at a time, from the first page of its listing, with a
// way up. Folders being moved cannot be opened, because nothing moves into
// itself. Choosing only fills in the destination; nothing moves until the
// Move button is pressed.
export function FolderPicker({ api, start, exclude, onPick }: { api: Api; start: string; exclude: string[]; onPick: (path: string) => void }) {
  const [at, setAt] = useState(start),
    [folders, setFolders] = useState<Entry[] | null>(null),
    [partial, setPartial] = useState(false),
    [notice, setNotice] = useState("");
  useEffect(() => {
    let live = true;
    setFolders(null);
    setNotice("");
    api
      .entries(at)
      .then((p) => {
        if (!live) return;
        setFolders(p.entries.filter((e) => e.kind === "dir"));
        setPartial(Boolean(p.next));
      })
      .catch(() => live && setNotice("The folders here could not be read."));
    return () => {
      live = false;
    };
  }, [api, at]);
  const up = at === "/" ? null : at.slice(0, at.lastIndexOf("/")) || "/";
  const moving = (path: string) => exclude.some((x) => path === x || path.startsWith(x + "/"));
  return (
    <div role="group" aria-label="Choose a folder">
      <p>
        Looking in <strong>{at}</strong>
      </p>
      {up && (
        <p>
          <button type="button" onClick={() => setAt(up)}>
            Up to {up}
          </button>
        </p>
      )}
      {notice && <p role="status">{notice}</p>}
      {folders && folders.length === 0 && <p>No folders inside.</p>}
      {folders && folders.length > 0 && (
        <ul aria-label={`Folders in ${at}`}>
          {folders.map((f) => (
            <li key={f.id}>
              <button type="button" disabled={moving(f.path)} onClick={() => setAt(f.path)} aria-label={`Open ${baseName(f.path)}`}>
                {baseName(f.path)}
                {moving(f.path) ? " (being moved)" : ""}
              </button>
            </li>
          ))}
        </ul>
      )}
      {partial && <p className="help">Only folders among this folder's first 100 entries are shown; type the path if yours is not listed.</p>}
      <p>
        <button type="button" className="primary" disabled={moving(at)} onClick={() => onPick(at)}>
          Use {at}
        </button>
      </p>
    </div>
  );
}
