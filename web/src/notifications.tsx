import { useEffect, useRef, useState } from "react";
import { Api } from "./api";
import { type Session } from "./types";
import { auditHistorySessionStamp } from "./audit-history-types";
import {
  notificationStateWords,
  notificationStates,
  type NotificationStatus,
  type NotificationSubscription,
} from "./notification-types";

// Refusals the notification routes return, in words that say what to do.
export const notificationMessages: Record<string, string> = {
  invalid_notification_subscription: "That subscription request was not valid.",
};

export function notificationsAllowed(session: Session): boolean {
  return session.identity.permissions.includes("list");
}

// File-published notifications: a doorbell on a folder. This screen shows
// the account's own doorbells (an administrator's: everyone's), what each
// last rang about and with what answer, and lets you disconnect one.
export function Notifications({
  api,
  session,
  onError,
  onNotice,
}: {
  api: Api;
  session: Session;
  onError: (error: unknown) => void;
  onNotice: (message: string) => void;
}) {
  const [list, setList] = useState<NotificationSubscription[]>([]),
    [detail, setDetail] = useState<NotificationStatus | null>(null),
    [confirming, setConfirming] = useState(""),
    [busy, setBusy] = useState(false),
    [reload, setReload] = useState(0);
  const stamp = auditHistorySessionStamp(session),
    owner = useRef(stamp);
  const current = () => api.session === session && owner.current === stamp;
  async function run<T>(work: () => Promise<T>, done: (value: T) => void) {
    if (busy) return;
    setBusy(true);
    try {
      const value = await work();
      if (current()) done(value);
    } catch (error) {
      if (current()) onError(error);
    } finally {
      if (current()) setBusy(false);
    }
  }
  useEffect(() => {
    const c = new AbortController();
    api
      .notificationSubscriptions(c.signal)
      .then((s) => current() && setList(s))
      .catch((e) => current() && !c.signal.aborted && onError(e));
    return () => c.abort();
  }, [api, session, reload]);
  function inspect(s: NotificationSubscription) {
    void run(() => api.notificationStatus(s.subscription_id), setDetail);
  }
  function revoke(s: NotificationSubscription) {
    void run(
      () => api.revokeNotificationSubscription(s.subscription_id),
      () => {
        setConfirming("");
        setReload((v) => v + 1);
        if (detail?.subscription.subscription_id === s.subscription_id)
          setDetail(null);
        onNotice(
          `Revoked the notifications for ${s.folder}. Nothing new is queued, and anything still waiting is not sent.`,
        );
      },
    );
  }
  const watches = (s: NotificationSubscription) =>
    `${s.folder}${s.recursive ? " and below" : ""}, names matching ${s.filename_regex}`;
  const target = (s: NotificationSubscription) =>
    s.endpoint
      ? `https://${s.endpoint.server_name}${s.endpoint.path} at ${s.endpoint.address}`
      : `mail to ${s.mail?.to} through ${s.mail?.server_name} at ${s.mail?.address}`;
  return (
    <section aria-label="File notifications" className="panel">
      <h2>File notifications</h2>
      <p className="help">
        A notification is a doorbell on a folder. When a complete file lands
        there, freightctl sends a signed note to the receiver: the file's path,
        ID, size and SHA-256, never its contents. Fetching the file is a
        separate step with its own permission. The receiver can get the same
        note twice if an answer was lost, so it should keep the notification IDs
        it has seen.
      </p>
      <p className="help">
        To add a doorbell, an operator who manages connections runs{" "}
        <code>freightctl notification-subscribe</code> (or the HTTPS call): it
        names the receiver's certificate and signing secret by files on the
        server, which this page never asks for.
      </p>
      <table aria-label="Your notification subscriptions">
        <thead>
          <tr>
            <th>Watches</th>
            <th>Sends to</th>
            <th>State</th>
            <th>
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {list.map((s) => (
            <tr key={s.subscription_id}>
              <td>{watches(s)}</td>
              <td>{target(s)}</td>
              <td>{s.state === "active" ? "Active" : "Revoked"}</td>
              <td>
                <button
                  type="button"
                  className="quiet"
                  disabled={busy}
                  onClick={() => inspect(s)}
                  aria-label={`Details for ${s.folder}`}
                >
                  Details
                </button>
                {s.state === "active" &&
                  (confirming === s.subscription_id ? (
                    <>
                      <button
                        type="button"
                        className="secondary"
                        disabled={busy}
                        onClick={() => revoke(s)}
                        aria-label={`Confirm revoking notifications for ${s.folder}`}
                      >
                        Yes, revoke
                      </button>
                      <button
                        type="button"
                        className="quiet"
                        disabled={busy}
                        onClick={() => setConfirming("")}
                      >
                        Keep
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="secondary"
                      disabled={busy}
                      onClick={() => setConfirming(s.subscription_id)}
                      aria-label={`Revoke notifications for ${s.folder}`}
                    >
                      Revoke
                    </button>
                  ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.length === 0 && <p>No notification subscriptions.</p>}
      {detail && (
        <section aria-label="Notification details">
          <h3>{watches(detail.subscription)}</h3>
          {detail.subscription.endpoint ? (
            <p>
              Sends to {target(detail.subscription)}. Receiver CA SHA-256{" "}
              <code>{detail.subscription.endpoint.ca_sha256}</code>; signing
              secret SHA-256{" "}
              <code>{detail.subscription.endpoint.secret_sha256}</code>.
            </p>
          ) : (
            <p>
              Sends a {detail.subscription.mail?.starttls ? "STARTTLS" : "TLS"}{" "}
              mail from {detail.subscription.mail?.from} as{" "}
              {target(detail.subscription)}. Relay CA SHA-256{" "}
              <code>{detail.subscription.mail?.ca_sha256}</code>
              {detail.subscription.mail?.user
                ? `; signs in as ${detail.subscription.mail.user}`
                : ""}
              .
            </p>
          )}
          <ul aria-label="Notifications by outcome">
            {notificationStates
              .filter((state) => (detail.counts[state] ?? 0) > 0)
              .map((state) => (
                <li key={state}>
                  {notificationStateWords[state]}: {detail.counts[state]}
                </li>
              ))}
          </ul>
          {detail.latest.length === 0 ? (
            <p>No file has rung this doorbell yet.</p>
          ) : (
            <ol aria-label="Latest notifications">
              {detail.latest.map((r) => (
                <li key={r.notification_id}>
                  <code>{r.path}</code>: {notificationStateWords[r.state]}
                  {r.attempts > 0
                    ? `, ${r.attempts} ${r.attempts === 1 ? "try" : "tries"}`
                    : ""}
                  {r.last_status !== undefined
                    ? `, last answer ${r.last_status}`
                    : ""}
                  {r.state === "queued" && r.attempts > 0
                    ? `, next try ${r.next_attempt_at}`
                    : ""}{" "}
                  (queued {r.created_at})
                </li>
              ))}
            </ol>
          )}
          <p className="help">
            "Delivered" means the receiver's server answered; it does not mean
            the receiver fetched or processed the file.
          </p>
        </section>
      )}
    </section>
  );
}
