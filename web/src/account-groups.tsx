import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { asAccountPage, type Account, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { validGroupInput, type AccountGroup } from "./account-group-types";
import { GroupInactivityPanel } from "./account-group-inactivity";

export const groupMessages: Record<string, string> = {
  invalid_account_group: "That group was not valid. Use a name of 1 to 64 characters and choose members among this partner's accounts.",
  account_group_not_found: "That group does not exist. Refresh the list.",
  account_group_retired: "That group is retired. Make a new group instead.",
};

// Account groups, in the Accounts tab: named sets of this partner's
// accounts. A folder that names a group (Files > Access…) lets only the
// group's members use its group permissions; everyone else gets its
// "others" permissions.
export function AccountGroups({ api, session, onError, onNotice }: { api: Api; session: Session; onError: (e: unknown) => void; onNotice: (m: string) => void }) {
  const [groups, setGroups] = useState<AccountGroup[]>([]),
    [accounts, setAccounts] = useState<Account[]>([]),
    [reload, setReload] = useState(0),
    [editing, setEditing] = useState<AccountGroup | null>(null),
    [open, setOpen] = useState(false),
    [label, setLabel] = useState(""),
    [members, setMembers] = useState<string[]>([]),
    [busy, setBusy] = useState(false);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current = () => api.session === session && owner.current === stamp;
  useEffect(() => {
    const c = new AbortController();
    api.accountGroups(c.signal).then((g) => current() && setGroups(g)).catch((e) => current() && !c.signal.aborted && onError(e));
    api.request(`${api.prefix}/accounts?limit=50&after=`, { signal: c.signal }, asAccountPage)
      .then((p) => current() && setAccounts(p.accounts.filter((a) => a.state === "active")))
      .catch((e) => current() && !c.signal.aborted && onError(e));
    return () => c.abort();
  }, [api, session, reload]);
  // An account's label, or "account" and its ID's start when it has none.
  const name = (id: string) => accounts.find((a) => a.id === id)?.label || `account ${id.slice(0, 8)}`;
  function edit(g: AccountGroup | null) {
    setEditing(g);
    setOpen(true);
    setLabel(g?.label ?? "");
    setMembers(g?.members ?? []);
  }
  async function run(work: () => Promise<unknown>, notice: string) {
    if (busy) return;
    setBusy(true);
    try {
      await work();
      if (!current()) return;
      setOpen(false);
      setEditing(null);
      setReload((v) => v + 1);
      onNotice(notice);
    } catch (e) {
      if (current()) onError(e);
    } finally {
      if (current()) setBusy(false);
    }
  }
  const input = { label: label.trim(), members: [...members].sort() };
  return (
    <section aria-label="Account groups" className="panel">
      <h2>Account groups</h2>
      <p className="help">
        A group is a named set of this partner's accounts. A folder that names a group (Files, Access…) gives its "group" permissions only to the group's members, and everyone else gets its "others" permissions. New files in such a folder belong to the same group. Changes apply at each member's next action.
      </p>
      <table aria-label="Groups">
        <thead><tr><th scope="col">Group</th><th scope="col">Members</th><th scope="col">State</th><th scope="col"><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {groups.map((g) => (
            <tr key={g.id}>
              <td>{g.label}</td>
              <td>{g.members.length === 0 ? "None" : g.members.map(name).join(", ")}</td>
              <td>{g.state === "active" ? `Active, revision ${g.revision}` : "Retired"}</td>
              <td>
                {g.state === "active" && <button type="button" className="quiet" disabled={busy} onClick={() => edit(g)}>Edit<span className="sr-only"> {g.label}</span></button>}
                {g.state === "active" && <button type="button" className="secondary" disabled={busy} onClick={() => void run(() => api.saveAccountGroup("retire", g.id, g.revision, null), `Retired ${g.label}. Folders that name it now give their group permissions to nobody.`)}>Retire<span className="sr-only"> {g.label}</span></button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {groups.length === 0 && <p>No groups yet.</p>}
      {!open && <button type="button" disabled={busy} onClick={() => edit(null)}>New group</button>}
      {open && (
        <form aria-label={editing ? `Edit group ${editing.label}` : "New account group"} onSubmit={(e) => {
          e.preventDefault();
          if (!validGroupInput(input)) return;
          const id = editing?.id ?? crypto.randomUUID();
          void run(() => api.saveAccountGroup(editing ? "update" : "create", id, editing?.revision ?? 0, input), `Saved the group ${input.label}.`);
        }}>
          <label>Group name<input value={label} maxLength={64} disabled={busy} onChange={(e) => setLabel(e.target.value)} /></label>
          <fieldset>
            <legend>Members</legend>
            {accounts.length === 0 && <p className="help">No accounts to choose.</p>}
            {accounts.map((a) => (
              // An account made without a label (such as the first, provisioned
              // one) still needs a name for its checkbox.
              <label key={a.id} className="schedule-checkbox"><input type="checkbox" checked={members.includes(a.id)} disabled={busy} onChange={(e) => setMembers((m) => (e.target.checked ? [...m, a.id] : m.filter((x) => x !== a.id)))} />{name(a.id)}</label>
            ))}
          </fieldset>
          <button type="submit" className="primary" disabled={busy || !validGroupInput(input)}>{editing ? "Save group" : "Create group"}</button>
          <button type="button" className="quiet" onClick={() => { setOpen(false); setEditing(null); }}>Cancel</button>
        </form>
      )}
      {open && editing && editing.state === "active" && <GroupInactivityPanel api={api} group={editing.id} label={editing.label} onNotice={onNotice} />}
    </section>
  );
}
