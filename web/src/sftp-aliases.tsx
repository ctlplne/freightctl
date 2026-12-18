import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { asAccountPage, type Account, type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { validLoginName, type SFTPLoginName } from "./sftp-alias-types";

export const loginNameMessages: Record<string, string> = {
  invalid_sftp_login_alias: "That login name cannot be used. Use 1 to 64 letters, digits, _ . @ or -, starting with a letter, digit or _.",
  sftp_login_alias_taken: "That login name belongs to another account, or this account already has a login name. Names are set once.",
};

// SFTP login names, in the Accounts tab: a short username for an account,
// set once, so a partner signs in to SFTP as "acme" instead of the long
// tenant.partner.account login. The account's own key still has to verify.
export function SFTPLoginNames({ api, session, onError, onNotice }: { api: Api; session: Session; onError: (e: unknown) => void; onNotice: (m: string) => void }) {
  const [names, setNames] = useState<SFTPLoginName[]>([]),
    [accounts, setAccounts] = useState<Account[]>([]),
    [reload, setReload] = useState(0),
    [account, setAccount] = useState(""),
    [name, setName] = useState(""),
    [busy, setBusy] = useState(false);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current = () => api.session === session && owner.current === stamp;
  useEffect(() => {
    const c = new AbortController();
    api.sftpLoginNames("", c.signal).then((p) => current() && setNames(p.aliases)).catch((e) => current() && !c.signal.aborted && onError(e));
    api.request(`${api.prefix}/accounts?limit=50&after=`, { signal: c.signal }, asAccountPage)
      .then((p) => current() && setAccounts(p.accounts.filter((a) => a.state === "active")))
      .catch((e) => current() && !c.signal.aborted && onError(e));
    return () => c.abort();
  }, [api, session, reload]);
  const label = (id: string) => accounts.find((a) => a.id === id)?.label ?? `account ${id.slice(0, 8)}`;
  const without = accounts.filter((a) => !names.some((n) => n.account_id === a.id));
  async function set() {
    if (busy || !account || !validLoginName(name.trim())) return;
    setBusy(true);
    try {
      const r = await api.setSFTPLoginName(account, name.trim());
      if (!current()) return;
      setName("");
      setAccount("");
      setReload((v) => v + 1);
      onNotice(`${label(r.account_id)} now signs in to SFTP as ${r.alias}.`);
    } catch (e) {
      if (current()) onError(e);
    } finally {
      if (current()) setBusy(false);
    }
  }
  const tenant = session.identity.tenant_id,
    partner = session.identity.partner_id;
  return (
    <section aria-label="SFTP login names" className="panel">
      <h2>SFTP login names</h2>
      <p className="help">
        Give an account a short SFTP username, such as the one a partner used with its previous server. It works on an SFTP listener started with <code>--sftp-login-alias-scope {tenant}/{partner}</code>, the account's own key must still verify, and the full login keeps working. A name is set once and cannot be changed or removed.
      </p>
      <table aria-label="Login names">
        <thead><tr><th scope="col">Login name</th><th scope="col">Account</th><th scope="col">Set</th></tr></thead>
        <tbody>{names.map((n) => <tr key={n.alias}><td><code>{n.alias}</code></td><td>{label(n.account_id)}</td><td>{n.set_at}</td></tr>)}</tbody>
      </table>
      {names.length === 0 && <p>No login names yet.</p>}
      <form aria-label="Set a login name" onSubmit={(e) => { e.preventDefault(); void set(); }}>
        <label>Account<select value={account} disabled={busy} onChange={(e) => setAccount(e.target.value)}>
          <option value="">Choose an account</option>
          {without.map((a) => <option key={a.id} value={a.id}>{a.label}</option>)}
        </select></label>
        <label>Login name<input value={name} maxLength={64} spellCheck={false} autoComplete="off" disabled={busy} onChange={(e) => setName(e.target.value)} /></label>
        <button type="submit" disabled={busy || !account || !validLoginName(name.trim())}>Set login name</button>
      </form>
    </section>
  );
}
