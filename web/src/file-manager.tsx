import { useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, asAccountPage, type Account, type Entry } from "./types";
import { operationKey } from "./crypto";
import { accessCommand, accessWords, baseName, deleteCommand, folderAccess, groupAccessWords, itemRefusal, moveCommand, newFolderCommand, ownerCommand, renameCommand, type PathCommandInput } from "./file-manager-plan";
import type { AccountGroup } from "./account-group-types";
import { FolderPicker } from "./folder-picker";
import { FileRevisions } from "./file-revisions";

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

type Mode = "rename" | "move" | "delete" | "access" | "revisions" | "owner" | null;
interface ItemResult {
  name: string;
  ok: boolean;
  text: string;
}

// Rename, move or delete the selected items. Each item is its own command
// naming the revision the list showed; a refusal names that item and the
// others continue. Retrying after a lost answer reuses each item's key.
export function SelectionActions({ api, folder, selected, admin = false, onClear, onDone, onNotice }: { api: Api; folder: string; selected: Entry[]; admin?: boolean; onClear: () => void; onDone: () => void; onNotice: (m: string) => void }) {
  const [mode, setMode] = useState<Mode>(null),
    [name, setName] = useState(""),
    [destination, setDestination] = useState(folder),
    [browsing, setBrowsing] = useState(false),
    [results, setResults] = useState<ItemResult[]>([]),
    [withContents, setWithContents] = useState(false),
    [typed, setTyped] = useState(""),
    [access, setAccess] = useState<number>(0o750),
    // null: this account cannot list groups, so the group is left as it is.
    [groups, setGroups] = useState<AccountGroup[] | null>(null),
    [group, setGroup] = useState(""),
    // The accounts an administrator may give the item to (active ones).
    [accounts, setAccounts] = useState<Account[] | null>(null),
    [owner, setOwner] = useState(""),
    [problem, setProblem] = useState(""),
    [busy, setBusy] = useState(false);
  const keys = useRef(new Map<string, string>());
  const one = selected.length === 1 ? selected[0]! : null;
  const folders = selected.filter((e) => e.kind === "dir");
  const count = `${selected.length} ${selected.length === 1 ? "item" : "items"}`;
  function open(next: Mode) {
    setMode(next);
    setProblem("");
    setResults([]);
    if (next === "rename" && one) setName(baseName(one.path));
    if (next === "move") {
      setDestination(folder);
      setBrowsing(false);
    }
    if (next === "delete") {
      setWithContents(false);
      setTyped("");
    }
    if (next === "access") {
      setAccess(one?.mode !== undefined && folderAccess.some((a) => a.mode === one.mode) ? one.mode : 0o750);
      setGroup(one?.group_id ?? "");
      setGroups(null);
      // Only account managers may list groups; for anyone else the folder
      // keeps its group.
      api.accountGroups().then((g) => setGroups(g.filter((x) => x.state === "active")), () => setGroups(null));
    }
    if (next === "owner") {
      setOwner("");
      setAccounts(null);
      api
        .request(`${api.prefix}/accounts?${new URLSearchParams({ limit: "100" })}`, {}, asAccountPage)
        .then((p) => setAccounts(p.accounts.filter((a) => a.state === "active")))
        .catch(() => setProblem("The account list could not be read."));
    }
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
        const c = p.command;
        let text = "Deleted.";
        if (c.operation === "rename") text = `Now ${r.path}.`;
        else if (c.operation === "setstat" && "owner_id" in c) text = `Now belongs to ${accounts?.find((a) => a.id === c.owner_id)?.label ?? c.owner_id}.`;
        else if (c.operation === "setstat") {
          const named = c.group_id;
          text = `${named ? groupAccessWords(c.mode, groups?.find((g) => g.id === named)?.label ?? "the group") : accessWords(c.mode)}.`;
        } else if (c.operation === "remove_tree" && r.changed > 1) text = `Deleted, with ${r.changed - 1} ${r.changed === 2 ? "entry" : "entries"} inside.`;
        out.push({ name: label, ok: true, text });
      } catch (e) {
        if (!(e instanceof ApiError)) {
          out.push({ name: label, ok: false, text: "Not confirmed. Try again: the same request is replayed, not repeated." });
          break;
        }
        keys.current.delete(meaning);
        out.push({ name: label, ok: false, text: itemRefusal(e.code, p.command.operation, "owner_id" in p.command) });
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
        <button type="button" disabled={busy || folders.length !== selected.length} onClick={() => open("access")}>Access…</button>
        <button type="button" disabled={busy || !one || one.kind !== "file"} onClick={() => open("revisions")}>Revisions…</button>
        {admin && <button type="button" disabled={busy || !one} onClick={() => open("owner")}>Give to account…</button>}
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
          {!browsing && <button type="button" disabled={busy} onClick={() => setBrowsing(true)}>Browse folders…</button>}
          {browsing && <FolderPicker api={api} start={folder} exclude={folders.map((f) => f.path)} onPick={(path) => { setDestination(path); setBrowsing(false); }} />}
          <button type="submit" className="primary" disabled={busy}>Move {count}</button>
        </form>
      )}
      {mode === "access" && (
        <form aria-label={`Set access for ${count}`} onSubmit={(e) => { e.preventDefault(); void run(selected.map((entry) => ({ entry, ...accessCommand(entry, access, groups === null ? undefined : group) })), "Access"); }}>
          {groups !== null && (
            <label>Limit to a group<select value={group} disabled={busy} onChange={(e) => setGroup(e.target.value)}>
              <option value="">No group: every account of this partner</option>
              {groups.map((g) => <option key={g.id} value={g.id}>{g.label}</option>)}
            </select></label>
          )}
          <fieldset>
            <legend>Who may use {one ? baseName(one.path) : "these folders"}</legend>
            {folderAccess.map((a) => {
              const label = group && groups ? groupAccessWords(a.mode, groups.find((g) => g.id === group)?.label ?? "the group") : a.words;
              return <label key={a.mode} className="schedule-checkbox"><input type="radio" name="folder-access" checked={access === a.mode} disabled={busy} onChange={() => setAccess(a.mode)} />{label}</label>;
            })}
          </fieldset>
          <button type="submit" className="primary" disabled={busy}>Set access for {count}</button>
        </form>
      )}
      {mode === "revisions" && one && one.kind === "file" && <FileRevisions api={api} entry={one} />}
      {mode === "owner" && one && (
        <form aria-label={`Give ${baseName(one.path)} to another account`} onSubmit={(e) => { e.preventDefault(); const p = ownerCommand(one, owner); if (!p.command) setProblem(p.problem ?? ""); else void run([{ entry: one, ...p }], "Give"); }}>
          <p>
            Like handing over a key: the account you choose becomes the owner of {baseName(one.path)}, so its owner access applies to that account. The current owner then has only what the access level gives every other account. The change is recorded with your account's name.
          </p>
          {accounts === null ? (
            <p role="status">Reading accounts…</p>
          ) : (
            <label>New owner<select value={owner} disabled={busy} onChange={(e) => { setOwner(e.target.value); setProblem(""); }}>
              <option value="">Choose an account</option>
              {accounts.filter((a) => a.id !== one.owner_actor_id).map((a) => <option key={a.id} value={a.id}>{a.label}</option>)}
            </select></label>
          )}
          <button type="submit" className="primary" disabled={busy || owner === ""}>Give {baseName(one.path)} to {accounts?.find((a) => a.id === owner)?.label ?? "this account"}</button>
        </form>
      )}
      {mode === "delete" && (
        <div role="group" aria-label={`Delete ${count}`}>
          <p>
            Delete {count}? Each name is removed from this folder at the revision shown; its stored file is kept until the partner's retention policy allows deleting it. Folders must be empty unless you choose otherwise below.
          </p>
          {folders.length > 0 && (
            <>
              <label className="schedule-checkbox"><input type="checkbox" checked={withContents} disabled={busy} onChange={(e) => { setWithContents(e.target.checked); setTyped(""); }} />Also delete everything inside the selected folders</label>
              {withContents && <label>Type delete to confirm<input value={typed} disabled={busy} autoComplete="off" spellCheck={false} onChange={(e) => setTyped(e.target.value)} /></label>}
            </>
          )}
          <button type="button" className="primary" disabled={busy || (withContents && typed.trim().toLowerCase() !== "delete")} onClick={() => void run(selected.map((entry) => ({ entry, command: deleteCommand(entry, withContents) })), "Delete")}>
            Delete {count}{withContents ? " and everything inside" : ""}
          </button>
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

// Moving by drag and drop: the dragged items go into the folder they are
// dropped on, each through the same guarded rename as Move…, bound to the
// revision the list showed. It is a convenience beside Move… and its folder
// picker, which work from the keyboard. Each item reports its own refusal.
export async function moveDropped(api: Api, entries: Entry[], destination: string): Promise<{ done: number; refused: string[] }> {
  let done = 0;
  const refused: string[] = [];
  for (const entry of entries) {
    const { command, problem } = moveCommand(entry, destination);
    if (!command) {
      refused.push(`${baseName(entry.path)}: ${problem}`);
      continue;
    }
    try {
      await api.pathCommand(command, operationKey());
      done++;
    } catch (e) {
      refused.push(`${baseName(entry.path)}: ${e instanceof ApiError ? itemRefusal(e.code, "rename") : "not confirmed; refresh the list to see where it is."}`);
    }
  }
  return { done, refused };
}
