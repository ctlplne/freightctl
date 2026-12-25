import { useState, type FormEvent } from "react";
import { Api } from "./api";
import { asAttentionDigest, cadenceWords, digestRequest, durationWords, type AttentionDigest } from "./attention-digest-types";
import { attentionKinds, type AttentionKind } from "./attention-types";
import { maxServerAddress } from "./server-address";
import { ApiError } from "./types";

const cadences = [3600, 4 * 3600, 12 * 3600, 86400, 7 * 86400];
const lookAheads = [3600, 86400, 3 * 86400, 7 * 86400, 30 * 86400, 90 * 86400];
const pin = "[0-9a-fA-F]{64}";

// Making a digest names the operator's mail relay: its address and port, the
// name its certificate carries, and the CA file (and, if it asks for a user,
// the password file) on the freightctl server with their SHA-256 pins.
// freightctl stores those names and pins and opens the files only when it
// sends, so the values come from the operator. The digest_id is picked once
// per form: sending the same form again after a lost answer gets the same
// digest back instead of a second one.
export function AttentionDigestForm({ api, sectionTitle, onMade }: { api: Api; sectionTitle: (kind: AttentionKind) => string; onMade: (d: AttentionDigest, message: string) => void }) {
  const [open, setOpen] = useState(false),
    [digestID, setDigestID] = useState(() => crypto.randomUUID()),
    [busy, setBusy] = useState(false),
    [notice, setNotice] = useState(""),
    [to, setTo] = useState(""),
    [everySeconds, setEvery] = useState(86400),
    [horizonSeconds, setHorizon] = useState(86400),
    [sections, setSections] = useState<AttentionKind[]>([]),
    [address, setAddress] = useState(""),
    [serverName, setServerName] = useState(""),
    [caReference, setCAReference] = useState(""),
    [caSHA256, setCASHA256] = useState(""),
    [starttls, setStartTLS] = useState(false),
    [user, setUser] = useState(""),
    [passwordReference, setPasswordReference] = useState(""),
    [passwordSHA256, setPasswordSHA256] = useState(""),
    [from, setFrom] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setNotice("");
    const request = digestRequest({ digestID, to, everySeconds, horizonSeconds, sections, address, serverName, caReference, caSHA256, starttls, user, passwordReference, passwordSHA256, from });
    try {
      const made = await api.request(
        `${api.prefix}/attention-digests`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(request) },
        asAttentionDigest,
      );
      setDigestID(crypto.randomUUID());
      setOpen(false);
      onMade(made, `Your list will be mailed to ${made.to} ${cadenceWords(made.every_seconds)}, looking ${durationWords(made.horizon_seconds)} ahead.`);
    } catch (error) {
      const status = error instanceof ApiError ? error.status : 0;
      if (status === 403) setNotice("Only an administrator or a connections manager can set up a digest, because it names the operator's mail relay.");
      else if (status === 400)
        setNotice("The digest was not made. Check the addresses, the certificate name, and the file names and SHA-256 pins with your operator.");
      else if (status === 409) {
        setDigestID(crypto.randomUUID());
        setNotice("This form already made a digest with other settings. It now starts a new one: send it again to make another.");
      } else setNotice("The digest may not have been made. Sending the same form again is safe: it answers the same digest instead of making a second.");
    } finally {
      setBusy(false);
    }
  }
  if (!open)
    return (
      <p>
        <button type="button" onClick={() => setOpen(true)}>
          Mail this list
        </button>
      </p>
    );
  const toggle = (kind: AttentionKind, on: boolean) => setSections((s) => (on ? [...s.filter((k) => k !== kind), kind] : s.filter((k) => k !== kind)));
  return (
    <form aria-label="Mail this list" onSubmit={(e) => void submit(e)}>
      {notice && <p role="alert">{notice}</p>}
      <label>
        Mail to
        <input type="email" required maxLength={254} value={to} onChange={(e) => setTo(e.target.value)} />
      </label>
      <label>
        How often
        <select value={everySeconds} onChange={(e) => setEvery(Number(e.target.value))}>
          {cadences.map((s) => (
            <option key={s} value={s}>
              {cadenceWords(s)}
            </option>
          ))}
        </select>
      </label>
      <label>
        Looking ahead
        <select value={horizonSeconds} onChange={(e) => setHorizon(Number(e.target.value))}>
          {lookAheads.map((s) => (
            <option key={s} value={s}>
              {durationWords(s)}
            </option>
          ))}
        </select>
      </label>
      <fieldset>
        <legend>Sections to mail</legend>
        <p className="help">Leave every box empty to mail every section you can read. The choice is fixed once the digest is made.</p>
        {attentionKinds.map((kind) => (
          <label key={kind}>
            <input type="checkbox" checked={sections.includes(kind)} onChange={(e) => toggle(kind, e.target.checked)} /> {sectionTitle(kind)}
          </label>
        ))}
      </fieldset>
      <fieldset>
        <legend>Mail relay (from your operator)</legend>
        <p className="help">
          freightctl keeps these names and pins and opens the files on its server only when it sends. A file that no longer matches its pin stops the mail.
        </p>
        <label>
          Relay address and port
          <input required placeholder="mail.example.com:465" maxLength={maxServerAddress} value={address} onChange={(e) => setAddress(e.target.value)} />
        </label>
        <label>
          Name on the relay's certificate
          <input required maxLength={253} value={serverName} onChange={(e) => setServerName(e.target.value)} />
        </label>
        <label>
          CA file on the freightctl server
          <input required placeholder="/etc/freightctl/relay-ca.pem" maxLength={1024} value={caReference} onChange={(e) => setCAReference(e.target.value)} />
        </label>
        <label>
          SHA-256 of the CA file
          <input required pattern={pin} maxLength={64} spellCheck={false} value={caSHA256} onChange={(e) => setCASHA256(e.target.value)} />
        </label>
        <label>
          <input type="checkbox" checked={starttls} onChange={(e) => setStartTLS(e.target.checked)} /> Start TLS after connecting (STARTTLS) instead of from the first byte
        </label>
        <label>
          Relay user, if it asks you to sign in
          <input maxLength={256} autoComplete="off" value={user} onChange={(e) => setUser(e.target.value)} />
        </label>
        {user.trim() !== "" && (
          <>
            <label>
              Password file on the freightctl server
              <input required maxLength={1024} value={passwordReference} onChange={(e) => setPasswordReference(e.target.value)} />
            </label>
            <label>
              SHA-256 of the password file
              <input required pattern={pin} maxLength={64} spellCheck={false} value={passwordSHA256} onChange={(e) => setPasswordSHA256(e.target.value)} />
            </label>
          </>
        )}
        <label>
          From address
          <input type="email" required maxLength={254} value={from} onChange={(e) => setFrom(e.target.value)} />
        </label>
      </fieldset>
      <p>
        <button type="submit" className="primary" disabled={busy}>
          Start mailing
        </button>{" "}
        <button type="button" className="quiet" disabled={busy} onClick={() => setOpen(false)}>
          Cancel
        </button>
      </p>
    </form>
  );
}
