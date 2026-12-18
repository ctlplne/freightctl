import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, type Entry } from "./types";

// Find files and folders by name below the current folder. The server shows
// each one only where a listing of its own folder would show it, so the
// results never name something you could not otherwise see.
export function FileSearch({ api, folder, canRead, messages, onOpenFolder }: { api: Api; folder: string; canRead: boolean; messages: Record<string, string>; onOpenFolder: (path: string) => void }) {
  const [query, setQuery] = useState(""),
    [results, setResults] = useState<Entry[] | null>(null),
    [next, setNext] = useState(""),
    [searched, setSearched] = useState(""),
    [status, setStatus] = useState(""),
    [busy, setBusy] = useState(false);
  const active = useRef<AbortController | null>(null);
  useEffect(() => {
    active.current?.abort();
    setResults(null);
    setNext("");
    setStatus("");
  }, [folder]);
  useEffect(() => () => active.current?.abort(), []);
  async function search(after: string) {
    const q = query.trim();
    if (busy || [...q].length < 2) return;
    active.current?.abort();
    const c = new AbortController();
    active.current = c;
    setBusy(true);
    try {
      const page = await api.searchEntries(folder, q, after, c.signal);
      if (c.signal.aborted) return;
      const all = after ? [...(results ?? []), ...page.entries] : page.entries;
      setResults(all);
      setNext(page.next ?? "");
      setSearched(q);
      setStatus(`${all.length} result${all.length === 1 ? "" : "s"} for “${q}” in ${folder}${page.next ? ", more available" : ""}.`);
    } catch (e) {
      if (!c.signal.aborted) setStatus(e instanceof ApiError ? messages[e.code] ?? `Search refused (${e.code}).` : "Search did not work. Try again.");
    } finally {
      if (!c.signal.aborted) setBusy(false);
    }
  }
  const name = (path: string) => path.split("/").at(-1) || "/";
  const parent = (path: string) => path.slice(0, path.lastIndexOf("/")) || "/";
  return (
    <section aria-label="Find files by name" className="file-search">
      <form role="search" aria-label="Find files by name" onSubmit={(e) => { e.preventDefault(); void search(""); }}>
        <label>Find by name below {folder}<input type="search" value={query} onChange={(e) => setQuery(e.target.value)} maxLength={100} spellCheck={false} /></label>
        <button type="submit" disabled={busy || [...query.trim()].length < 2}>Search</button>
      </form>
      <p role="status" aria-live="polite" className="help">{status}</p>
      {results && results.length > 0 && (
        <table aria-label={`Search results for ${searched}`}>
          <thead><tr><th scope="col">Name</th><th scope="col">Folder</th><th scope="col">Action</th></tr></thead>
          <tbody>
            {results.map((entry) => (
              <tr key={entry.id}>
                <td>{name(entry.path)}{entry.kind === "dir" && <span className="help"> (folder)</span>}</td>
                <td><code>{parent(entry.path)}</code></td>
                <td>
                  {entry.kind === "dir" ? (
                    <button type="button" className="secondary" onClick={() => onOpenFolder(entry.path)}>Open<span className="sr-only"> {name(entry.path)}</span></button>
                  ) : (
                    <>
                      <button type="button" className="secondary" onClick={() => onOpenFolder(parent(entry.path))}>Open folder<span className="sr-only"> of {name(entry.path)}</span></button>
                      {canRead && (
                        <a className="download" href={`${api.prefix}/namespace/file?${new URLSearchParams({ path: entry.path })}`}>Download<span className="sr-only"> {name(entry.path)}</span></a>
                      )}
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {next && <button type="button" className="quiet" disabled={busy} onClick={() => void search(next)}>More results</button>}
    </section>
  );
}
