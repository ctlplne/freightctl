import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { newAccountCredential, operationKey } from "./crypto";
import { homeFolderName, validTemplateInput, type AccountTemplate, type TemplateAccount } from "./account-template-types";
import { AccountImport } from "./account-import";
import type { AccountGroup } from "./account-group-types";

export const templateMessages: Record<string, string> = {
  invalid_account_template: "That template was not valid. Use a label of 1 to 64 characters, a folder that starts with /, at least one permission, and a lifetime of 1 to 3,650 days or none. With home folders, the account's label must contain letters or digits.",
  account_template_not_found: "That template does not exist. Refresh the list.",
  account_template_retired: "That template is retired. Choose an active template.",
};

// Account templates, in the Accounts tab: approved shapes for new accounts,
// and making an account from one. The new account's credential is made in
// this browser and must be saved before the account is created.
export function AccountTemplates({ api, session, onError, onNotice, onCreated }: { api: Api; session: Session; onError: (e: unknown) => void; onNotice: (m: string) => void; onCreated: () => void }) {
  const [list, setList] = useState<AccountTemplate[]>([]),
    [reload, setReload] = useState(0),
    [editing, setEditing] = useState<AccountTemplate | null>(null),
    [editorOpen, setEditorOpen] = useState(false),
    [label, setLabel] = useState(""),
    [root, setRoot] = useState("/"),
    [home, setHome] = useState(false),
    [grants, setGrants] = useState<string[]>(["list", "read"]),
    [days, setDays] = useState(""),
    [group, setGroup] = useState(""),
    [groups, setGroups] = useState<AccountGroup[]>([]),
    [chosen, setChosen] = useState(""),
    [person, setPerson] = useState(""),
    [prepared, setPrepared] = useState<{ accountID: string; key: string; fingerprint: string; template: AccountTemplate; label: string } | null>(null),
    [saved, setSaved] = useState(false),
    [made, setMade] = useState<TemplateAccount | null>(null),
    [busy, setBusy] = useState(false);
  const credential = useRef<Uint8Array | null>(null);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current = () => api.session === session && owner.current === stamp;
  const clearCredential = () => {
    credential.current?.fill(0);
    credential.current = null;
  };
  useEffect(() => () => clearCredential(), []);
  useEffect(() => {
    const c = new AbortController();
    api.accountTemplates(c.signal).then((l) => current() && setList(l)).catch((e) => current() && !c.signal.aborted && onError(e));
    api.accountGroups(c.signal).then((g) => current() && setGroups(g)).catch(() => undefined);
    return () => c.abort();
  }, [api, session, reload]);
  async function run<T>(work: () => Promise<T>, done: (v: T) => void) {
    if (busy) return;
    setBusy(true);
    try {
      const v = await work();
      if (current()) done(v);
    } catch (e) {
      if (current()) onError(e);
    } finally {
      if (current()) setBusy(false);
    }
  }
  const input = { label: label.trim(), namespace_root: root.trim(), home_folders: home, permissions: [...grants].sort(), lifetime_days: days === "" ? null : Number(days), ...(group ? { group_id: group } : {}) };
  const groupName = (id: string | undefined) => (id ? groups.find((g) => g.id === id)?.label ?? "a group" : "");
  const valid = validTemplateInput(input);
  function save() {
    const id = editing?.id ?? crypto.randomUUID();
    void run(() => api.saveAccountTemplate(editing ? "update" : "create", id, editing?.revision ?? 0, input), (r) => {
      setEditing(null);
      setEditorOpen(false);
      setReload((v) => v + 1);
      onNotice(`Saved template ${r.template.label} as revision ${r.template.revision}. Accounts already made from it keep their own policy.`);
    });
  }
  function retire(t: AccountTemplate) {
    void run(() => api.saveAccountTemplate("retire", t.id, t.revision, null), () => {
      setReload((v) => v + 1);
      onNotice(`Retired ${t.label}. It makes no more accounts; accounts made from it are unchanged.`);
    });
  }
  // The editor, with its permission checkboxes, exists only while open, so
  // the Accounts tab's own account form keeps the only checkboxes and
  // labels of those names until a manager asks for a template.
  function edit(t: AccountTemplate | null) {
    setEditing(t);
    setEditorOpen(true);
    setLabel(t?.label ?? "");
    setRoot(t?.namespace_root ?? "/");
    setHome(t?.home_folders ?? false);
    setGrants(t?.permissions ?? ["list", "read"]);
    setDays(t?.lifetime_days == null ? "" : String(t.lifetime_days));
    setGroup(t?.group_id ?? "");
  }
  const active = list.filter((t) => t.state === "active");
  const template = active.find((t) => t.id === chosen) ?? null;
  const folderPreview = template ? (template.home_folders ? `${template.namespace_root === "/" ? "" : template.namespace_root}/${homeFolderName(person.trim())}` : template.namespace_root) : "";
  function prepare() {
    if (!template || person.trim() === "" || (template.home_folders && homeFolderName(person.trim()) === "")) return;
    clearCredential();
    const c = newAccountCredential();
    credential.current = c.bytes;
    setSaved(false);
    setMade(null);
    setPrepared({ accountID: crypto.randomUUID(), key: operationKey(), fingerprint: c.fingerprint, template, label: person.trim() });
  }
  function download() {
    if (!credential.current || !prepared) return;
    const url = URL.createObjectURL(new Blob([credential.current.slice().buffer], { type: "application/octet-stream" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `freightctl-${prepared.accountID}.token`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setSaved(true);
  }
  function create() {
    if (!prepared || !saved) return;
    void run(() => api.createAccountFromTemplate(prepared.template, prepared.accountID, prepared.label, prepared.fingerprint, prepared.key), (a) => {
      clearCredential();
      setPrepared(null);
      setMade(a);
      setPerson("");
      onCreated();
      onNotice(`Created ${a.label} from ${prepared.template.label}${a.home_folder ? ` with its own folder ${a.home_folder}` : ""}. Give them the credential file you saved.`);
    });
  }
  return (
    <section aria-label="Account templates" className="panel">
      <h2>Account templates</h2>
      <p className="help">
        A template is a rubber stamp for new accounts: the folder they open (or a new folder of their own inside it, named from their label), what they may do there, and how long they last. Every account made from it comes out the same. Making one is still an ordinary account creation that you review.
      </p>
      <table aria-label="Templates">
        <thead><tr><th scope="col">Template</th><th scope="col">Folder</th><th scope="col">May</th><th scope="col">Lasts</th><th scope="col">Group</th><th scope="col">State</th><th scope="col"><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {list.map((t) => (
            <tr key={t.id}>
              <td>{t.label}</td>
              <td><code>{t.namespace_root}</code>{t.home_folders && <span className="help"> (a folder of their own inside)</span>}</td>
              <td>{t.permissions.join(", ")}</td>
              <td>{t.lifetime_days === null ? "No expiry" : `${t.lifetime_days} days`}</td>
              <td>{groupName(t.group_id) || "None"}</td>
              <td>{t.state === "active" ? `Active, revision ${t.revision}` : "Retired"}</td>
              <td>
                {t.state === "active" && <button type="button" className="quiet" disabled={busy} onClick={() => edit(t)}>Edit<span className="sr-only"> {t.label}</span></button>}
                {t.state === "active" && <button type="button" className="secondary" disabled={busy} onClick={() => retire(t)}>Retire<span className="sr-only"> {t.label}</span></button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.length === 0 && <p>No templates yet.</p>}
      {!editorOpen && <button type="button" disabled={busy} onClick={() => edit(null)}>New template</button>}
      {editorOpen && <form aria-label={editing ? `Edit template ${editing.label}` : "New account template"} onSubmit={(e) => { e.preventDefault(); if (valid) save(); }}>
        <h3>{editing ? `Edit ${editing.label}` : "New template"}</h3>
        <label>Template name<input value={label} onChange={(e) => setLabel(e.target.value)} maxLength={64} /></label>
        <label>Folder<input value={root} onChange={(e) => setRoot(e.target.value)} spellCheck={false} /></label>
        <label className="schedule-checkbox"><input type="checkbox" checked={home} onChange={(e) => setHome(e.target.checked)} />Give each account a new folder of its own inside this folder</label>
        <fieldset>
          <legend>Accounts may</legend>
          {session.identity.permissions.map((p) => (
            <label key={p} className="schedule-checkbox"><input type="checkbox" checked={grants.includes(p)} onChange={(e) => setGrants((g) => (e.target.checked ? [...g, p] : g.filter((v) => v !== p)))} />{p}</label>
          ))}
        </fieldset>
        <label>Lifetime in days (empty for no expiry)<input type="number" min={1} max={3650} value={days} onChange={(e) => setDays(e.target.value)} /></label>
        <label>Account group (optional)<select value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">No group</option>
          {groups.filter((g) => g.state === "active" || g.id === group).map((g) => <option key={g.id} value={g.id}>{g.label}</option>)}
        </select></label>
        <button type="submit" className="primary" disabled={busy || !valid}>{editing ? "Save template" : "Create template"}</button>
        <button type="button" className="quiet" onClick={() => { setEditing(null); setEditorOpen(false); }}>Cancel</button>
      </form>}
      <form aria-label="New account from a template" onSubmit={(e) => { e.preventDefault(); prepare(); }}>
        <h3>New account from a template</h3>
        <label>Template<select value={chosen} onChange={(e) => { setChosen(e.target.value); setPrepared(null); }}>
          <option value="">Choose a template</option>
          {active.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
        </select></label>
        <label>New account's label<input value={person} onChange={(e) => { setPerson(e.target.value); setPrepared(null); }} maxLength={128} /></label>
        {template && person.trim() !== "" && <p className="help">It will open <code>{folderPreview}</code> with {template.permissions.join(", ")}{template.lifetime_days === null ? "" : ` for ${template.lifetime_days} days`}.</p>}
        <button type="submit" disabled={busy || !template || person.trim() === "" || (!!template?.home_folders && homeFolderName(person.trim()) === "")}>Prepare account</button>
      </form>
      {prepared && (
        <section aria-label="Prepared account" className="notice-box">
          <p>Save the new account's credential first. It is made in this browser and shown only once; freightctl keeps only its fingerprint.</p>
          <button type="button" onClick={download}>Download credential file</button>
          {saved && <span role="status"> Saved.</span>}
          <button type="button" className="primary" disabled={busy || !saved} onClick={create}>Create account</button>
        </section>
      )}
      {made && <p role="status">Account {made.label} opens <code>{made.namespace_root}</code>{made.replayed ? " (it had already been created)" : ""}.</p>}
      <AccountImport api={api} session={session} templates={active} onError={onError} onNotice={onNotice} onCreated={onCreated} />
    </section>
  );
}
