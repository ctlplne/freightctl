import { useEffect, useState } from "react";
import { Api } from "./api";
import {
  asAccountNotice,
  asAccountNoticeResult,
  asNoticeSettings,
  asNoticeSettingsResult,
  asStopNoticePage,
  emptyRelay,
  noticeSettingsRequest,
  stopNoticeWords,
  type AccountNotice,
  type NoticeSettings,
  type RelayForm,
  type StopNotice,
} from "./account-notice-types";
import { maxServerAddress } from "./server-address";
import { ApiError } from "./types";

const noticeRefusal = (e: unknown, what: string) => {
  const status = e instanceof ApiError ? e.status : 0;
  if (status === 400) return `The ${what} was not saved: check the address and the relay settings.`;
  if (status === 403) return `Only an account manager, or the account itself for its own address, may change the ${what}.`;
  if (status === 409) return `The ${what} changed since it was shown. It has been read again; try once more.`;
  return `The ${what} was not confirmed. Saving the same again is safe.`;
};

// Where one account's stop notice goes: like a forwarding address written
// on its folder. Its account and account managers see and change it.
export function NoticeAddressEditor({ api, accountId, own, label = "" }: { api: Api; accountId: string; own: boolean; label?: string }) {
  const [notice, setNotice] = useState<AccountNotice | null>(null),
    [address, setAddress] = useState(""),
    [message, setMessage] = useState(""),
    [busy, setBusy] = useState(false),
    [loads, setLoads] = useState(0);
  useEffect(() => {
    let live = true;
    api
      .request(`${api.prefix}/accounts/${accountId}/notice-address`, {}, asAccountNotice)
      .then((n) => {
        if (!live) return;
        setNotice(n);
        setAddress(n.address ?? "");
      })
      .catch(() => live && setMessage("The notice address could not be read."));
    return () => {
      live = false;
    };
  }, [api, accountId, loads]);
  async function save(next: string) {
    if (!notice) return;
    setBusy(true);
    setMessage("");
    try {
      const r = await api.request(
        `${api.prefix}/accounts/${accountId}/notice-address`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ address: next.trim(), expected_revision: notice.revision }) },
        asAccountNoticeResult,
      );
      setNotice(r.notice);
      setAddress(r.notice.address ?? "");
      const to = r.notice.address;
      setMessage(own ? (to ? `Your stop notice goes to ${to}.` : "Your account has no notice address now.") : to ? `Stop notices for ${label} go to ${to}.` : `${label} has no notice address now.`);
    } catch (e) {
      setMessage(noticeRefusal(e, "notice address"));
      if (e instanceof ApiError && e.status === 409) setLoads((v) => v + 1);
    } finally {
      setBusy(false);
    }
  }
  const title = own ? "Where your stop notice goes" : `Stop notice address for ${label}`;
  return (
    <section aria-label={title}>
      <h3>{title}</h3>
      <p className="help">
        If the partner's unused-accounts rule would stop {own ? "your account" : "this account"}, freightctl can mail this address a few days before, once an account manager
        turns notices on. Only {own ? "you" : "the account"} and account managers see it.
      </p>
      {message && <p role="status">{message}</p>}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save(address);
        }}
      >
        <label>
          Notice address
          <input type="email" maxLength={254} value={address} disabled={busy || !notice} onChange={(e) => setAddress(e.target.value)} />
        </label>{" "}
        <button type="submit" disabled={busy || !notice || address.trim() === "" || address.trim() === (notice.address ?? "")}>
          Save address
        </button>{" "}
        {notice?.address && (
          <button type="button" className="quiet" disabled={busy} onClick={() => void save("")}>
            Remove address
          </button>
        )}
      </form>
    </section>
  );
}

const leadChoices = [3, 7, 14, 30];
const pin = "[0-9a-fA-F]{64}";

// Mailing stop notices for the partner: on with how many days ahead and the
// operator's relay (named by file reference and pin, which only the worker
// opens), or off. An account manager's account-notice-worker does the
// mailing.
export function NoticeSettingsPanel({ api, onNotice }: { api: Api; onNotice: (m: string) => void }) {
  const [settings, setSettings] = useState<NoticeSettings | null>(null),
    [lead, setLead] = useState(7),
    [relay, setRelay] = useState<RelayForm>(emptyRelay),
    [problem, setProblem] = useState(""),
    [busy, setBusy] = useState(false),
    [loads, setLoads] = useState(0);
  useEffect(() => {
    let live = true;
    api
      .request(`${api.prefix}/account-notice-settings`, {}, asNoticeSettings)
      .then((s) => live && setSettings(s))
      .catch(() => live && setProblem("The stop notice settings could not be read."));
    return () => {
      live = false;
    };
  }, [api, loads]);
  async function change(on: boolean) {
    if (!settings) return;
    setBusy(true);
    setProblem("");
    try {
      const r = await api.request(
        `${api.prefix}/account-notice-settings`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(noticeSettingsRequest(on ? lead : null, on ? relay : null, settings.revision)) },
        asNoticeSettingsResult,
      );
      setSettings(r.settings);
      onNotice(on ? `Stop notices are mailed ${lead} days before an account stops.` : "Stop notices are off.");
    } catch (e) {
      setProblem(noticeRefusal(e, "stop notice setting"));
      if (e instanceof ApiError && e.status === 409) setLoads((v) => v + 1);
    } finally {
      setBusy(false);
    }
  }
  const field = (key: keyof RelayForm, label: string, extra: Record<string, unknown> = {}) => (
    <label>
      {label}
      <input
        value={relay[key] as string}
        disabled={busy}
        spellCheck={false}
        onChange={(e) => setRelay((r) => ({ ...r, [key]: e.target.value }))}
        {...extra}
      />
    </label>
  );
  return (
    <section aria-labelledby="stop-notices-title">
      <h4 id="stop-notices-title">Mail stop notices</h4>
      {problem && <p role="alert">{problem}</p>}
      {settings?.lead_days != null && settings.mail ? (
        <p>
          On: an account with a notice address is mailed {settings.lead_days} days before it stops, from {settings.mail.from} through {settings.mail.address}.{" "}
          <button type="button" disabled={busy} onClick={() => void change(false)}>
            Turn stop notices off
          </button>
        </p>
      ) : (
        settings && (
          <form
            aria-label="Turn stop notices on"
            onSubmit={(e) => {
              e.preventDefault();
              void change(true);
            }}
          >
            <p className="help">Off. Turn them on with your operator's relay settings; account-notice-worker then mails them.</p>
            <label>
              Days ahead
              <select value={lead} disabled={busy} onChange={(e) => setLead(Number(e.target.value))}>
                {leadChoices.map((d) => (
                  <option key={d} value={d}>
                    {d} days
                  </option>
                ))}
              </select>
            </label>
            <fieldset>
              <legend>Mail relay (from your operator)</legend>
              {field("address", "Relay address and port", { required: true, placeholder: "mail.example.com:465", maxLength: maxServerAddress })}
              {field("serverName", "Name on the relay's certificate", { required: true, maxLength: 253 })}
              {field("caReference", "CA file on the freightctl server", { required: true, maxLength: 1024 })}
              {field("caSHA256", "SHA-256 of the CA file", { required: true, pattern: pin, maxLength: 64 })}
              <label>
                <input type="checkbox" checked={relay.starttls} disabled={busy} onChange={(e) => setRelay((r) => ({ ...r, starttls: e.target.checked }))} /> Start TLS after
                connecting (STARTTLS) instead of from the first byte
              </label>
              {field("user", "Relay user, if it asks you to sign in", { maxLength: 256, autoComplete: "off" })}
              {relay.user.trim() !== "" && field("passwordReference", "Password file on the freightctl server", { required: true, maxLength: 1024 })}
              {relay.user.trim() !== "" && field("passwordSHA256", "SHA-256 of the password file", { required: true, pattern: pin, maxLength: 64 })}
              {field("from", "From address", { required: true, type: "email", maxLength: 254 })}
            </fieldset>
            <button type="submit" className="primary" disabled={busy}>
              Turn stop notices on
            </button>
          </form>
        )
      )}
      <StopNoticeList api={api} />
    </section>
  );
}

// What became of each stop notice, newest first, ten at a time: like the
// post office's receipts for registered letters.
function StopNoticeList({ api }: { api: Api }) {
  const [notices, setNotices] = useState<StopNotice[] | null>(null),
    [next, setNext] = useState(""),
    [problem, setProblem] = useState(""),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    let live = true;
    api
      .request(`${api.prefix}/account-stop-notices?limit=10`, {}, asStopNoticePage)
      .then((p) => {
        if (!live) return;
        setNotices(p.notices);
        setNext(p.next ?? "");
      })
      .catch(() => live && setProblem("The stop notices could not be read."));
    return () => {
      live = false;
    };
  }, [api]);
  async function older() {
    setBusy(true);
    setProblem("");
    try {
      const p = await api.request(`${api.prefix}/account-stop-notices?limit=10&after=${encodeURIComponent(next)}`, {}, asStopNoticePage);
      setNotices((n) => [...(n ?? []), ...p.notices]);
      setNext(p.next ?? "");
    } catch {
      setProblem("Older stop notices could not be read. Try again.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {problem && <p role="alert">{problem}</p>}
      {notices !== null &&
        (notices.length === 0 ? (
          <p>No stop notices yet.</p>
        ) : (
          <table>
            <caption>Recent stop notices</caption>
            <thead>
              <tr>
                <th scope="col">Account</th>
                <th scope="col">Stops on</th>
                <th scope="col">What happened</th>
              </tr>
            </thead>
            <tbody>
              {notices.map((n) => (
                <tr key={n.notice_id}>
                  <td>{n.label || "Unlabeled account"}</td>
                  <td>{n.stops_at.slice(0, 10)}</td>
                  <td>{stopNoticeWords(n)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      {next && (
        <button type="button" disabled={busy} onClick={() => void older()}>
          Show older notices
        </button>
      )}
    </>
  );
}
