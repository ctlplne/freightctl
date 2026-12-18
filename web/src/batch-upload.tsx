import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, type Session, type Upload } from "./types";
import { digestBytes, digestFile, operationKey } from "./crypto";
import { maxBatchFiles, planBatch, savedKey, savedUploads, type BatchItem } from "./batch-upload-plan";

type Status = "waiting" | "hashing" | "sending" | "completing" | "accepted" | "held" | "failed" | "stopped" | "refused";
interface Row extends BatchItem {
  key: string;
  file: File;
  status: Status;
  done: number;
  message: string;
}

const batchMessages: Record<string, string> = {
  batch_destination_exists: "Something with this name already exists in this folder. A batch upload never replaces anything: rename the file, or replace it from its own file view.",
};

const statusWords: Record<Status, string> = {
  waiting: "Waiting",
  hashing: "Checking",
  sending: "Sending",
  completing: "Finishing",
  accepted: "Uploaded",
  held: "Uploaded, held for checks",
  failed: "Failed",
  stopped: "Stopped",
  refused: "Not uploaded",
};

// Upload several files into the current folder, chosen or dropped at once.
// Each file is its own durable upload, sent in order: it is hashed, given a
// saved upload with its exact size and SHA-256, sent in chunks the server
// confirms, and completed. Stop leaves the current file as a saved upload;
// retrying a file reuses its key, so it continues the same saved upload.
//
// After an interruption (a reload, a crash, a closed laptop) the page keeps
// nothing, but the server keeps every saved upload. Choosing or dropping the
// same files again matches each one, after hashing, to this account's saved
// upload with the same destination, size and SHA-256: an unfinished one
// continues from the server's confirmed position, and one that finished
// before the interruption is reported as uploaded if the folder still holds
// exactly that file. Nothing is matched by name alone.
export function BatchUpload({ api, session, folder, messages, onDone }: { api: Api; session: Session; folder: string; messages: Record<string, string>; onDone: () => void }) {
  const [rows, setRows] = useState<Row[]>([]),
    [running, setRunning] = useState(false),
    [over, setOver] = useState(false),
    [announcement, setAnnouncement] = useState("");
  const active = useRef<AbortController | null>(null);
  const saved = useRef(new Map<string, Upload>());
  const input = useRef<HTMLInputElement | null>(null);
  useEffect(() => () => active.current?.abort(), []);
  useEffect(() => {
    if (!running) setRows([]);
  }, [folder]);
  const explain = (e: unknown) => (e instanceof ApiError ? batchMessages[e.code] ?? messages[e.code] ?? `Refused (${e.code}).` : e instanceof Error && e.message ? e.message : "That did not work.");
  function choose(list: FileList | File[] | null) {
    if (!list || running) return;
    const files = Array.from(list);
    const plan = planBatch(files.map((f) => ({ name: f.name, size: f.size })), folder, session.limits.max_file_bytes);
    setRows(plan.map((p, i) => ({ ...p, key: operationKey(), file: files[i]!, status: p.problem ? "refused" : "waiting", done: 0, message: p.problem ? `This file ${p.problem}.` : "" })));
    setAnnouncement(`${plan.filter((p) => !p.problem).length} of ${plan.length} files ready to upload into ${folder}.`);
  }
  const update = (index: number, change: Partial<Row>) => setRows((all) => all.map((r) => (r.index === index ? { ...r, ...change } : r)));
  async function uploadOne(row: Row, signal: AbortSignal) {
    update(row.index, { status: "hashing", done: 0, message: "" });
    const digest = await digestFile(row.file, (n) => update(row.index, { done: n }), signal);
    const prior = saved.current.get(savedKey(row.destination, row.file.size, digest));
    if (prior?.state === "completed" && prior.file_id) {
      const entry = await api.statEntry(row.destination, signal).catch((e) => {
        if (e instanceof DOMException && e.name === "AbortError") throw e;
        return null;
      });
      if (entry?.file_id === prior.file_id) {
        update(row.index, { status: prior.acceptance === "durable-held-pending-checks-and-release" ? "held" : "accepted", done: row.file.size, message: "Uploaded before the interruption." });
        return;
      }
    }
    let upload: Upload | undefined;
    if (prior?.state === "open") {
      upload = await api.upload(prior.id, signal);
      if (upload.state === "open") update(row.index, { message: `Continuing its saved upload from byte ${upload.committed_offset}.` });
    }
    if (upload === undefined || (upload.state !== "open" && upload.state !== "completed")) {
      try {
        ({ upload } = await api.createUpload(row.destination, row.file.size, digest, row.key, signal));
      } catch (e) {
        // A batch never names a revision to replace, so an existing
        // destination is the only reason the server can give for these.
        if (e instanceof ApiError && (e.code === "revision_conflict" || e.code === "path_exists")) throw new ApiError("batch_destination_exists", 409);
        throw e;
      }
    }
    if (upload.state !== "open" && upload.state !== "completed") throw new ApiError("operation_state_conflict", 409);
    update(row.index, { status: "sending", done: upload.committed_offset });
    const chunk = Math.max(session.limits.min_chunk_bytes, Math.min(1048576, session.limits.max_chunk_bytes));
    while (upload.state === "open" && upload.committed_offset < row.file.size) {
      if (signal.aborted) throw new DOMException("Stopped", "AbortError");
      const data: Uint8Array<ArrayBuffer> = new Uint8Array(await row.file.slice(upload.committed_offset, Math.min(row.file.size, upload.committed_offset + chunk)).arrayBuffer());
      const before = upload.committed_offset;
      try {
        upload = (await api.append(upload, data, digestBytes(data), signal)).upload;
      } finally {
        data.fill(0);
      }
      if (upload.committed_offset <= before) throw new ApiError("invalid_server_response", 502);
      update(row.index, { done: upload.committed_offset });
    }
    update(row.index, { status: "completing" });
    const result = await api.complete(upload.id, signal);
    update(row.index, { status: result.acceptance === "durable-held-pending-checks-and-release" ? "held" : "accepted", done: row.file.size });
  }
  async function start() {
    if (running) return;
    const c = new AbortController();
    active.current = c;
    setRunning(true);
    let sent = 0,
      failed = 0;
    const todo = rows.filter((r) => r.status === "waiting" || r.status === "failed" || r.status === "stopped");
    // This account's saved uploads, read once per run (at most 1,000).
    saved.current = await savedUploads(api, c.signal).catch(() => new Map<string, Upload>());
    for (const row of todo) {
      if (c.signal.aborted) break;
      try {
        await uploadOne(row, c.signal);
        sent++;
        setAnnouncement(`Uploaded ${row.name}: ${sent} of ${todo.length} done.`);
      } catch (e) {
        if (e instanceof DOMException && e.name === "AbortError") {
          update(row.index, { status: "stopped", message: "Stopped. Choose or drop the same files again to continue each from where it stopped." });
          break;
        }
        failed++;
        update(row.index, { status: "failed", message: explain(e) });
      }
    }
    if (c.signal.aborted) setRows((all) => all.map((r) => (r.status === "waiting" ? { ...r, status: "stopped", message: "Not started." } : r)));
    setAnnouncement(c.signal.aborted ? `Stopped after ${sent} of ${todo.length} files.` : `Finished: ${sent} of ${todo.length} uploaded${failed ? `, ${failed} failed` : ""}.`);
    active.current = null;
    setRunning(false);
    onDone();
  }
  const ready = rows.filter((r) => r.status === "waiting" || r.status === "failed" || r.status === "stopped").length;
  return (
    <section aria-label="Upload several files" className="batch-upload">
      <h3>Upload several files into {folder}</h3>
      <div
        className={over ? "drop-zone over" : "drop-zone"}
        data-testid="drop-zone"
        onDragOver={(e) => {
          e.preventDefault();
          if (!running) setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          const items = Array.from(e.dataTransfer.items ?? []);
          if (items.some((i) => i.webkitGetAsEntry?.()?.isDirectory)) {
            setAnnouncement("Folders are not uploaded. Open the folder and drop the files inside it.");
            return;
          }
          choose(e.dataTransfer.files);
        }}
      >
        <p>Drop files here, or choose them. Up to {maxBatchFiles} at a time; each is uploaded and verified on its own.</p>
        <label>Choose files<input ref={input} type="file" multiple disabled={running} onChange={(e) => choose(e.target.files)} /></label>
      </div>
      <p role="status" aria-live="polite" className="help">{announcement}</p>
      {rows.length > 0 && (
        <>
          <table aria-label="Files in this batch">
            <thead><tr><th scope="col">File</th><th scope="col">Size</th><th scope="col">Progress</th><th scope="col">Status</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.index}>
                  <td>{r.name}</td>
                  <td>{r.size} bytes</td>
                  <td>{r.status !== "refused" && <progress max={Math.max(1, r.size)} value={r.status === "accepted" || r.status === "held" ? Math.max(1, r.size) : r.done} aria-label={`Progress of ${r.name}`} />}</td>
                  <td><span>{statusWords[r.status]}</span>{r.message && <><br /><span className="help">{r.message}</span></>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="actions">
            <button type="button" className="primary" disabled={running || ready === 0} onClick={() => void start()}>Upload {ready} file{ready === 1 ? "" : "s"}</button>
            <button type="button" className="secondary" disabled={!running} onClick={() => active.current?.abort()}>Stop</button>
            <button type="button" className="quiet" disabled={running} onClick={() => { setRows([]); setAnnouncement(""); if (input.current) input.current.value = ""; }}>Clear</button>
          </div>
        </>
      )}
    </section>
  );
}
