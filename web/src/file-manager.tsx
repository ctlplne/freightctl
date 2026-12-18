import { useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, type Entry } from "./types";
import { operationKey } from "./crypto";
import { baseName, deleteCommand, itemRefusal, moveCommand, newFolderCommand, renameCommand, type PathCommandInput } from "./file-manager-plan";

// A new folder in the current folder. By default only its creator may add
// to it (mode 0750); the checkbox lets every account of the partner add
// files (0770).
export function NewFolder({ api, folder, onDone, onNotice }: { api: Api; folder: string; onDone: () => void; onNotice: (m: string) => void }) {
  const [name, setName] = useState(""),
    [shared, setShared] = useState(false),
    [problem, setProblem] = useState(""),
    [busy, setBusy] = useState(false);
  const key = useRef<{ command: string; key: string } | null>(null);
  async function create() {
    const { command, problem } = newFolderCommand(folder, name, shared);
    if (!command) return setProblem(problem ?? "");
    const meaning = JSON.stringify(command);
    if (key.current?.command !== meaning) key.current = { command: meaning, key: operationKey() };
    setBusy(true);
    setProblem("");
    try {
      const r = await api.pathCommand(command, key.current.key);
      key.current = null;
      setName("");
      onNotice(`Made the folder ${r.path}.`);
      onDone();
    } catch (e) {
      setProblem(e instanceof ApiError ? itemRefusal(e.code, "mkdir") : "The folder was not confirmed. Try again; the same request is replayed, not repeated.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <form aria-label="New folder" className="inline-form" onSubmit={(e) => { e.preventDefault(); void create(); }}>
      <label>New folder name<input value={name} maxLength={255} spellCheck={false} disabled={busy} onChange={(e) => { setName(e.target.value); setProblem(""); }} /></label>
      <label className="schedule-checkbox"><input type="checkbox" checked={shared} disabled={busy} onChange={(e) => setShared(e.target.checked)} />Other accounts of this partner may add files here</label>
      <button type="submit" disabled={busy || name.trim() === ""}>Create folder</button>
      {problem && <p role="alert">{problem}</p>}
    </form>
  );
}

type Mode = "rename" | "move" | "delete" | null;
interface ItemResult {
  name: string;
  ok: boolean;
  text: string;
}

// Rename, move or delete the selected items. Each item is its own command
// naming the revision the list showed; a refusal names that item and the
// others continue. Retrying after a lost answer reuses each item's key.
export function SelectionActions({ api, folder, selected, onClear, onDone, onNotice }: { api: Api; folder: string; selected: Entry[]; onClear: () => void; onDone: () => void; onNotice: (m: string) => void }) {
  const [mode, setMode] = useState<Mode>(null),
    [name, setName] = useState(""),
    [destination, setDestination] = useState(folder),
    [results, setResults] = useState<ItemResult[]>([]),
    [problem, setProblem] = useState(""),
    [busy, setBusy] = useState(false);
  const keys = useRef(new Map<string, string>());
  const one = selected.length === 1 ? selected[0]! : null;
  const count = `${selected.length} ${selected.length === 1 ? "item" : "items"}`;
  function open(next: Mode) {
    setMode(next);
    setProblem("");
    setResults([]);
    if (next === "rename" && one) setName(baseName(one.path));
    if (next === "move") setDestination(folder);
  }
  async function run(plans: { entry: Entry; command?: PathCommandInput; problem?: string }[], verb: string) {
    setBusy(true);
    setProblem("");
    const out: ItemResult[] = [];
    let done = 0;
    for (const p of plans) {
      const label = baseName(p.entry.path);
      if (!p.command) {
        out.push({ name: label, ok: false, text: p.problem ?? "Not changed." });
        continue;
      }
      const meaning = JSON.stringify(p.command);
      const key = keys.current.get(meaning) ?? operationKey();
      keys.current.set(meaning, key);
      try {
        const r = await api.pathCommand(p.command, key);
        keys.current.delete(meaning);
        done++;
        out.push({ name: label, ok: true, text: p.command.operation === "rename" ? `Now ${r.path}.` : "Deleted." });
      } catch (e) {
        if (!(e instanceof ApiError)) {
          out.push({ name: label, ok: false, text: "Not confirmed. Try again: the same request is replayed, not repeated." });
          break;
        }
        keys.current.delete(meaning);
        out.push({ name: label, ok: false, text: itemRefusal(e.code, p.command.operation) });
      }
      setResults([...out]);
    }
    setResults(out);
    setBusy(false);
    onNotice(`${verb}: ${done} of ${plans.length} done${done < plans.length ? `, ${plans.length - done} not changed` : ""}.`);
    if (done > 0) onDone();
    if (done === plans.length) {
      setMode(null);
      onClear();
    }
  }
  return (
    <section aria-label="Selected items" className="selection-actions">
      <p role="status">{count} selected in {folder}.</p>
      <div className="actions">
        <button type="button" disabled={busy || !one} onClick={() => open("rename")}>Rename…</button>
        <button type="button" disabled={busy} onClick={() => open("move")}>Move…</button>
        <button type="button" className="secondary" disabled={busy} onClick={() => open("delete")}>Delete…</button>
        <button type="button" className="quiet" disabled={busy} onClick={() => { setMode(null); setResults([]); onClear(); }}>Clear selection</button>
      </div>
      {mode === "rename" && one && (
        <form aria-label={`Rename ${baseName(one.path)}`} onSubmit={(e) => { e.preventDefault(); const p = renameCommand(one, name); if (!p.command) setProblem(p.problem ?? ""); else void run([{ entry: one, ...p }], "Rename"); }}>
          <label>New name<input value={name} maxLength={255} spellCheck={false} disabled={busy} onChange={(e) => setName(e.target.value)} /></label>
          <button type="submit" className="primary" disabled={busy}>Rename</button>
        </form>
      )}
      {mode === "move" && (
        <form aria-label={`Move ${count}`} onSubmit={(e) => { e.preventDefault(); void run(selected.map((entry) => ({ entry, ...moveCommand(entry, destination) })), "Move"); }}>
          <label>Move to folder<input value={destination} spellCheck={false} disabled={busy} onChange={(e) => setDestination(e.target.value)} /></label>
          <button type="submit" className="primary" disabled={busy}>Move {count}</button>
        </form>
      )}
      {mode === "delete" && (
        <div role="group" aria-label={`Delete ${count}`}>
          <p>
            Delete {count}? Each name is removed from this folder at the revision shown; its stored file is kept until the partner's retention policy allows deleting it. Folders must be empty.
          </p>
          <button type="button" className="primary" disabled={busy} onClick={() => void run(selected.map((entry) => ({ entry, command: deleteCommand(entry) })), "Delete")}>Delete {count}</button>
          <button type="button" className="quiet" disabled={busy} onClick={() => setMode(null)}>Cancel</button>
        </div>
      )}
      {problem && <p role="alert">{problem}</p>}
      {results.length > 0 && (
        <table aria-label="Results">
          <thead><tr><th scope="col">Item</th><th scope="col">Result</th></tr></thead>
          <tbody>{results.map((r) => <tr key={r.name}><td>{r.name}</td><td>{r.ok ? r.text : `Not changed: ${r.text}`}</td></tr>)}</tbody>
        </table>
      )}
    </section>
  );
}
