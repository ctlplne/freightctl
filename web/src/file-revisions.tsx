import { useEffect, useState } from "react";
import { Api } from "./api";
import { ApiError, type Entry } from "./types";
import { baseName } from "./file-manager-plan";
import { revisionState, revisionTime, type FileRevisionHistory } from "./file-revisions-types";

// The revisions published at one file's path, newest first. Uploading to a
// path that already holds a file adds a revision and keeps the old one, the
// way a shelf label keeps pointing at newer boxes while the older ones stay
// in the back room. Each earlier revision whose bytes still exist can be
// downloaded as it was; one retention deleted keeps its size and SHA-256.
export function FileRevisions({ api, entry }: { api: Api; entry: Entry }) {
  const [history, setHistory] = useState<FileRevisionHistory | null>(null),
    [problem, setProblem] = useState("");
  const name = baseName(entry.path);
  useEffect(() => {
    const stop = new AbortController();
    setHistory(null);
    setProblem("");
    api.revisions(entry.path, stop.signal).then(setHistory, (e: unknown) => {
      if (stop.signal.aborted) return;
      setProblem(e instanceof ApiError && e.code === "permission_denied" ? `This account may not read ${name}.` : `The revisions of ${name} could not be read. Try again.`);
    });
    return () => stop.abort();
  }, [api, entry.path, name]);
  if (problem) return <p role="alert">{problem}</p>;
  if (!history) return <p role="status">Reading the revisions of {name}…</p>;
  return (
    <section aria-label={`Revisions of ${name}`}>
      <table aria-label={`Revisions of ${name}`}>
        <caption>
          {history.revisions.length === 1 ? "1 revision" : `${history.revisions.length} revisions`} of {name}, newest first{history.truncated ? "; older ones are not shown" : ""}.
        </caption>
        <thead>
          <tr>
            <th scope="col">Published</th>
            <th scope="col">State</th>
            <th scope="col">Size</th>
            <th scope="col">SHA-256</th>
            <th scope="col">By account</th>
            <th scope="col">Bytes</th>
          </tr>
        </thead>
        <tbody>
          {history.revisions.map((r) => (
            <tr key={r.entry_revision}>
              <td>{revisionTime(r)}</td>
              <td>{revisionState(r)}</td>
              <td>{r.size_bytes} bytes</td>
              <td><code title={r.sha256}>{r.sha256.slice(0, 12)}…</code></td>
              <td><code title={r.published_by}>{r.published_by.slice(0, 8)}</code></td>
              <td>
                {r.bytes_deleted ? (
                  "Deleted"
                ) : (
                  <a className="download" href={`${api.prefix}/files/${r.revision_id}`} aria-label={`Download the revision of ${name} published ${revisionTime(r)}`}>
                    Download
                  </a>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
