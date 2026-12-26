import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { operationKey } from "./crypto";
import type { Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import { readKeyText, type SSHAccess, type SSHKey } from "./ssh-key-types";

export const sshKeyMessages: Record<string, string> = {
  invalid_ssh_key: "That is not an SSH public key. Paste the one line of the file that ends in .pub, or choose that file.",
  unsupported_ssh_key: "This kind of key cannot be used. Make an Ed25519 key, or an RSA key of at least 3072 bits.",
  ssh_private_key: "That was the private half of the key. The server did not keep it, but it has left your computer. Make a new pair, and add its .pub file.",
  invalid_ssh_key_label: "Give the key a printable name of up to 128 UTF-8 bytes. Some characters take several bytes.",
  ssh_key_taken: "This key was registered here before, for this or another account, or it was removed since. Make a new one.",
  ssh_key_limit: "This account keeps as many keys as it may. Remove one that nobody uses.",
};
const kinds: Record<string, string> = { "ssh-ed25519": "Ed25519", "ecdsa-sha2-nistp256": "ECDSA P-256", "ssh-rsa": "RSA" };

// How one account signs in over SFTP: its user name and its keys. Without account
// it is the signed-in person's own; a manager looks after those of others in the
// Accounts tab.
export function SSHKeys({ api, session, account, onError, onNotice }: { api: Api; session: Session; account?: { id: string; label: string }; onError: (e: unknown) => void; onNotice: (m: string) => void }) {
  const [access, setAccess] = useState<SSHAccess | null>(null),
    [reload, setReload] = useState(0),
    [name, setName] = useState(""),
    [text, setText] = useState(""),
    [removing, setRemoving] = useState<SSHKey | null>(null),
    [busy, setBusy] = useState(false);
  const stamp = auditHistorySessionStamp(session),
    nonce = useRef(operationKey()),
    owner = useRef(stamp),
    whose = account?.id ?? "";
  const current = () => api.session === session && owner.current === stamp;
  useEffect(() => {
    const c = new AbortController();
    setAccess(null);
    setRemoving(null);
    api.sshKeys(whose, c.signal).then((a) => current() && setAccess(a)).catch((e) => current() && !c.signal.aborted && onError(e));
    return () => c.abort();
  }, [api, session, whose, reload]);
  const key = readKeyText(text);
  // Whoever has typed no name yet gets the one that stands in the key.
  function take(raw: string) {
    const next = readKeyText(raw);
    setText(next.problem === "private" ? "PRIVATE KEY" : raw);
    if (next.problem === null && name === "") setName(next.name);
  }
  async function run(work: () => Promise<string>) {
    if (busy) return;
    setBusy(true);
    try {
      const said = await work();
      if (!current()) return;
      setReload((v) => v + 1);
      onNotice(said);
    } catch (e) {
      if (current()) onError(e);
    } finally {
      if (current()) setBusy(false);
    }
  }
  const add = () =>
    run(async () => {
      if (key.problem !== null) throw new Error("no key");
      const r = await api.addSSHKey(whose, name.trim(), key.text, nonce.current);
      nonce.current = operationKey();
      setName("");
      setText("");
      return r.replayed ? `The server already recorded ${r.key.label || r.key.fingerprint}. Check the refreshed list to see whether the key is still active.` : `${r.key.label} can sign in over SFTP from now on.`;
    });
  const remove = (k: SSHKey) =>
    run(async () => {
      await api.removeSSHKey(k.key_id);
      return `${k.label || k.fingerprint} can no longer sign in.`;
    });
  const title = account ? `SSH keys of ${account.label}` : "SFTP access";
  return (
    <section aria-label={title} className="panel">
      <h2>{title}</h2>
      <p className="help">
        An SSH key has two halves. The private one stays on the computer that signs in, and nobody else ever gets it. The public one, a file that ends in <code>.pub</code>, is registered here, like a lock that you hand in and to which only you have the key.
      </p>
      {access && (
        <>
          <p>
            User name for SFTP: <code>{access.login_name ?? access.ssh_username}</code>
            {access.login_name && <> (or <code>{access.ssh_username}</code>)</>}
          </p>
          <div className="table-wrap"><table aria-label={title + ", registered"}>
            <thead><tr><th scope="col">Name</th><th scope="col">Key</th><th scope="col">Added</th><th scope="col">Last used</th><th scope="col"><span className="sr-only">Remove</span></th></tr></thead>
            <tbody>
              {access.keys.map((k) => (
                <tr key={k.key_id}>
                  <td>{k.label || "(no name)"}</td>
                  <td>{kinds[k.algorithm] ?? k.algorithm} <code>{k.fingerprint}</code></td>
                  <td>{k.added_at ?? "at the server"}</td>
                  <td>{k.last_used_at ?? "never"}</td>
                  <td><button type="button" className="secondary" disabled={busy} onClick={() => setRemoving(k)}>Remove {k.label || "this key"}</button></td>
                </tr>
              ))}
            </tbody>
          </table></div>
          {access.keys.length === 0 && <p>No keys yet, so {account ? "this account" : "you"} cannot sign in over SFTP.</p>}
        </>
      )}
      {removing && (
        <div role="group" aria-label="Confirm removing the key">
          <p>Remove <strong>{removing.label || removing.fingerprint}</strong>? Whoever uses it is signed out and can no longer sign in with it. The same key cannot be added again.</p>
          <button type="button" className="primary" disabled={busy} onClick={() => void remove(removing)}>Remove the key</button>
          <button type="button" className="secondary" disabled={busy} onClick={() => setRemoving(null)}>Keep it</button>
        </div>
      )}
      <form aria-label={"Add a key to " + title} onSubmit={(e) => { e.preventDefault(); void add(); }}>
        <label>Public key, the text of the <code>.pub</code> file<textarea value={key.problem === "private" ? "" : text} rows={3} spellCheck={false} autoComplete="off" disabled={busy} onChange={(e) => take(e.target.value)} /></label>
        <label>or choose the file<input type="file" accept=".pub,text/plain" disabled={busy} onChange={(e) => { const file = e.target.files?.[0]; e.target.value = ""; if (file) void file.slice(0, 20000).text().then(take); }} /></label>
        {key.problem === "private" && <p role="alert">That is the private half. It was not sent anywhere; keep it to yourself. Take the file with the same name that ends in <code>.pub</code>.</p>}
        {key.problem === "none" && text.trim() !== "" && <p role="alert">{sshKeyMessages.invalid_ssh_key}</p>}
        <label>Name, such as the computer it is on<input value={name} maxLength={128} autoComplete="off" disabled={busy} onChange={(e) => setName(e.target.value)} /></label>
        <button type="submit" className="primary" disabled={busy || key.problem !== null || name.trim() === ""}>Add key</button>
      </form>
      <details>
        <summary>How do I make a key?</summary>
        <p>On Windows, macOS and Linux, open a terminal and run <code>ssh-keygen -t ed25519 -f freightctl-key</code>. It writes two files: <code>freightctl-key</code>, which stays with you, and <code>freightctl-key.pub</code> for here. With PuTTY, use PuTTYgen and <em>Save public key</em>.</p>
        <p>Then sign in with <code>sftp -i freightctl-key USER@SERVER</code>. Ask whoever runs this server for its address, and for the fingerprint of its host key, which <code>sftp</code> shows you the first time.</p>
      </details>
    </section>
  );
}
