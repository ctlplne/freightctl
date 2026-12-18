import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { ApiError, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { newAccountCredential } from "./crypto";
import type { AccountTemplate } from "./account-template-types";
import { importAccountID, importRequestKey, maxImportBytes, planImport, type ImportPlan, type ImportRow } from "./account-import-plan";
import { storedZip } from "./zip";

type Outcome = { kind: "created" | "confirmed" | "earlier" | "refused"; detail: string };
interface PreparedRow extends ImportRow {
  id: string;
  key: string;
  fingerprint: string;
  file: string;
}
interface Prepared {
  template: AccountTemplate;
  rows: PreparedRow[];
  url: string;
  name: string;
}

const outcomeText: Record<Outcome["kind"], string> = {
  created: "Created",
  confirmed: "Created (confirmed on retry)",
  earlier: "Already created by an earlier import: the credential file saved then opens it, not the one in this download",
  refused: "Refused",
};

function refusal(e: ApiError): string | null {
  if (e.status === 400 && e.code === "invalid_account_template") return "the server did not accept this label";
  if (e.status === 409 && e.code === "path_exists") return "an account or folder for this name already exists";
  return null;
}

function stopped(e: unknown, row: number): string {
  if (e instanceof ApiError) {
    if (e.code === "revision_conflict") return "The template changed after the list was checked, so nothing more was created. Check the list again with its current revision.";
    if (e.code === "account_template_retired") return "The template was retired, so nothing more was created.";
    if (e.code === "account_template_not_found") return "The template no longer exists, so nothing more was created.";
    if (e.status === 401 || e.status === 403) return "This account can no longer create accounts, so nothing more was created.";
  }
  return `The import stopped at row ${row} without a confirmed answer. Retry sends the same requests, so nothing is created twice.`;
}

// Import a list of people as accounts made from one template. The list is
// checked in this browser first; each person's credential is made here and
// saved as its own file in one download before anything is created, and
// only fingerprints are sent. Account IDs and request keys come from the
// template and label, so a retry or a repeated list never makes duplicates.
export function AccountImport({ api, session, templates, onError, onNotice, onCreated }: { api: Api; session: Session; templates: AccountTemplate[]; onError: (e: unknown) => void; onNotice: (m: string) => void; onCreated: () => void }) {
  const [chosen, setChosen] = useState(""),
    [text, setText] = useState(""),
    [plan, setPlan] = useState<ImportPlan | null>(null),
    [prepared, setPrepared] = useState<Prepared | null>(null),
    [saved, setSaved] = useState(false),
    [outcomes, setOutcomes] = useState<(Outcome | undefined)[]>([]),
    [halt, setHalt] = useState(""),
    [busy, setBusy] = useState(false);
  const attempted = useRef(new Set<number>());
  const results = useRef<(Outcome | undefined)[]>([]);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current = () => api.session === session && owner.current === stamp;
  const template = templates.find((t) => t.id === chosen) ?? null;
  const discard = () => {
    if (prepared) URL.revokeObjectURL(prepared.url);
    attempted.current = new Set();
    results.current = [];
    setPrepared(null);
    setSaved(false);
    setOutcomes([]);
    setHalt("");
  };
  useEffect(() => () => { if (prepared) URL.revokeObjectURL(prepared.url); }, [prepared]);
  function change(next: () => void) {
    if (busy) return;
    next();
    setPlan(null);
    discard();
  }
  async function readFile(file: File | undefined) {
    if (!file) return;
    if (file.size > maxImportBytes) {
      change(() => setText(""));
      setPlan({ rows: [], problems: ["The file is larger than 64 KiB. Split it into smaller lists."] });
      return;
    }
    const body = await file.text();
    if (current()) change(() => setText(body));
  }
  async function prepare() {
    if (!template || !plan || plan.problems.length > 0 || busy) return;
    setBusy(true);
    try {
      const rows: PreparedRow[] = [];
      const files = [];
      const lines = ["row,label,account_id,folder,credential_file"];
      for (const r of plan.rows) {
        const id = await importAccountID(session.identity.tenant_id, session.identity.partner_id, template.id, r.label);
        const key = await importRequestKey(template.id, r.label);
        const credential = newAccountCredential();
        const file = `freightctl-${id}.token`;
        files.push({ name: file, bytes: credential.bytes.slice() });
        credential.bytes.fill(0);
        rows.push({ ...r, id, key, fingerprint: credential.fingerprint, file });
        lines.push([String(r.row), `"${r.label.replace(/"/g, '""')}"`, id, `"${r.folder.replace(/"/g, '""')}"`, file].join(","));
      }
      files.push({ name: "accounts.csv", bytes: new TextEncoder().encode(lines.join("\r\n") + "\r\n") });
      const zip = storedZip(files, new Date());
      for (const f of files) f.bytes.fill(0);
      const url = URL.createObjectURL(new Blob([zip.buffer as ArrayBuffer], { type: "application/zip" }));
      zip.fill(0);
      if (!current()) return URL.revokeObjectURL(url);
      discard();
      setPrepared({ template, rows, url, name: `freightctl-import-${template.id.slice(0, 8)}.zip` });
    } catch (e) {
      if (current()) onError(e);
    } finally {
      if (current()) setBusy(false);
    }
  }
  function download() {
    if (!prepared) return;
    const a = document.createElement("a");
    a.href = prepared.url;
    a.download = prepared.name;
    a.click();
    setSaved(true);
  }
  function record(i: number, o: Outcome) {
    results.current[i] = o;
    setOutcomes([...results.current]);
  }
  async function create() {
    if (!prepared || !saved || busy) return;
    setBusy(true);
    setHalt("");
    try {
      for (let i = 0; i < prepared.rows.length; i++) {
        if (!current()) return;
        if (results.current[i]) continue;
        const r = prepared.rows[i]!;
        const tried = attempted.current.has(i);
        attempted.current.add(i);
        try {
          const a = await api.createAccountFromTemplate(prepared.template, r.id, r.label, r.fingerprint, r.key);
          if (!current()) return;
          record(i, { kind: !a.replayed ? "created" : tried ? "confirmed" : "earlier", detail: a.namespace_root });
        } catch (e) {
          if (!current()) return;
          const reason = e instanceof ApiError ? refusal(e) : null;
          if (reason) {
            record(i, { kind: "refused", detail: reason });
            continue;
          }
          setHalt(stopped(e, r.row));
          onError(e);
          return;
        }
      }
      const done = results.current.filter((o) => o?.kind === "created" || o?.kind === "confirmed").length;
      const earlier = results.current.filter((o) => o?.kind === "earlier").length;
      const refused = results.current.filter((o) => o?.kind === "refused").length;
      onCreated();
      onNotice(`Import finished: ${done} created, ${earlier} already created by an earlier import, ${refused} refused. Give each person their own credential file from the download.`);
    } finally {
      if (current()) setBusy(false);
    }
  }
  const finished = prepared !== null && outcomes.filter(Boolean).length === prepared.rows.length;
  return (
    <section aria-label="Import accounts from a list" className="panel">
      <h3>Import a list of people</h3>
      <p className="help">
        Paste one name per line, or a CSV whose header row has a <code>label</code> column (up to 200 people here; <code>freightctl account-import</code> takes up to 1,000). Each person becomes an account from the template, with their own credential file. Running the same list again finds the accounts already made instead of making duplicates.
      </p>
      <label>Template<select value={chosen} disabled={busy} onChange={(e) => change(() => setChosen(e.target.value))}>
        <option value="">Choose a template</option>
        {templates.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
      </select></label>
      <label>People to import<textarea value={text} rows={6} disabled={busy} spellCheck={false} onChange={(e) => change(() => setText(e.target.value))} /></label>
      <label>Or choose a CSV file<input type="file" accept=".csv,.txt,text/csv,text/plain" disabled={busy} onChange={(e) => void readFile(e.target.files?.[0])} /></label>
      <button type="button" disabled={busy || !template || text.trim() === ""} onClick={() => template && (discard(), setPlan(planImport(text, template)))}>Check list</button>
      {plan && plan.problems.length > 0 && (
        <div role="alert">
          <p>Fix these before importing:</p>
          <ul>{plan.problems.slice(0, 20).map((p) => <li key={p}>{p}</li>)}</ul>
          {plan.problems.length > 20 && <p>and {plan.problems.length - 20} more.</p>}
        </div>
      )}
      {plan && plan.problems.length === 0 && template && (
        <>
          <table aria-label="Import preview">
            <thead><tr><th scope="col">Row</th><th scope="col">Label</th><th scope="col">Folder</th>{prepared && <th scope="col">Result</th>}</tr></thead>
            <tbody>
              {plan.rows.map((r, i) => (
                <tr key={r.row}>
                  <td>{r.row}</td>
                  <td>{r.label}</td>
                  <td><code>{r.folder}</code></td>
                  {prepared && <td>{outcomes[i] ? `${outcomeText[outcomes[i]!.kind]}${outcomes[i]!.kind === "refused" ? `: ${outcomes[i]!.detail}` : ""}` : "Waiting"}</td>}
                </tr>
              ))}
            </tbody>
          </table>
          {!prepared && <button type="button" disabled={busy} onClick={() => void prepare()}>Prepare {plan.rows.length} {plan.rows.length === 1 ? "account" : "accounts"}</button>}
        </>
      )}
      {prepared && !finished && (
        <section aria-label="Prepared import" className="notice-box">
          <p>Save the credentials first: one download holds a file for each person and a list of who gets which. They are made in this browser and shown only once; freightctl keeps only their fingerprints.</p>
          <button type="button" disabled={busy} onClick={download}>Download credentials (.zip)</button>
          {saved && <span role="status"> Saved.</span>}
          <button type="button" className="primary" disabled={busy || !saved} onClick={() => void create()}>{halt ? "Retry import" : `Create ${prepared.rows.length} ${prepared.rows.length === 1 ? "account" : "accounts"}`}</button>
          {busy && <p role="status">Created {outcomes.filter(Boolean).length} of {prepared.rows.length}.</p>}
          {halt && <p role="alert">{halt}</p>}
        </section>
      )}
      {finished && <p role="status">Import finished. The results are in the table.</p>}
    </section>
  );
}
