import { ApiError, object, uuid } from "./types";
import { instant } from "./audit-history-types";

// File-published notifications (docs/notifications.md). A subscription is a
// doorbell on one folder: when a complete file lands there, freightctl posts
// a signed note to the subscriber's HTTPS endpoint. The browser reads and
// revokes subscriptions; registering a destination stays an operator action
// (CLI or HTTPS), because it names files on the server. Decoders accept only
// the exact server shapes.
export const notificationStates = [
  "queued",
  "delivered",
  "failed",
  "superseded",
  "suppressed",
  "skipped_backlog",
] as const;
export type NotificationState = (typeof notificationStates)[number];

export interface NotificationEndpoint {
  address: string;
  server_name: string;
  path: string;
  ca_reference: string;
  ca_sha256: string;
  secret_reference: string;
  secret_sha256: string;
}
export interface NotificationMail {
  address: string;
  server_name: string;
  ca_reference: string;
  ca_sha256: string;
  starttls: boolean;
  user: string;
  password_reference: string;
  password_sha256: string;
  from: string;
  to: string;
}
export interface NotificationSubscription {
  subscription_id: string;
  folder: string;
  recursive: boolean;
  filename_regex: string;
  // Exactly one channel.
  endpoint?: NotificationEndpoint;
  mail?: NotificationMail;
  endpoint_sha256: string;
  state: "active" | "revoked";
}
export interface NotificationRecord {
  notification_id: string;
  path: string;
  file_id: string;
  state: NotificationState;
  attempts: number;
  last_status?: number;
  last_error?: string;
  created_at: string;
  next_attempt_at: string;
}
export interface NotificationStatus {
  subscription: NotificationSubscription;
  counts: Partial<Record<NotificationState, number>>;
  latest: NotificationRecord[];
}

function bad(): never {
  throw new ApiError("invalid_server_response", 502);
}
function exact(value: unknown, required: string[], optional: string[] = []) {
  let o: Record<string, unknown>;
  try {
    o = object(value);
  } catch {
    bad();
  }
  if (
    required.some((k) => !Object.hasOwn(o, k)) ||
    Object.keys(o).some((k) => !required.includes(k) && !optional.includes(k))
  )
    bad();
  return o;
}
function id(value: unknown): string {
  if (typeof value !== "string" || !uuid(value)) bad();
  return value;
}
function text(value: unknown, maximum: number, empty = false): string {
  if (
    typeof value !== "string" ||
    (!empty && value === "") ||
    [...value].length > maximum ||
    /[\u0000-\u001f\u007f]/.test(value)
  )
    bad();
  return value;
}
function digest(value: unknown): string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) bad();
  return value;
}
function count(value: unknown, maximum: number): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > maximum
  )
    bad();
  return value;
}
function when(value: unknown): string {
  try {
    return instant(value);
  } catch {
    bad();
  }
}
function path(value: unknown): string {
  const p = text(value, 768);
  if (
    !p.startsWith("/") ||
    (p !== "/" && p.endsWith("/")) ||
    p.split("/").some((part) => part === "." || part === "..")
  )
    bad();
  return p;
}

function asEndpoint(value: unknown): NotificationEndpoint {
  const o = exact(value, [
    "address",
    "server_name",
    "path",
    "ca_reference",
    "ca_sha256",
    "secret_reference",
    "secret_sha256",
  ]);
  const e: NotificationEndpoint = {
    address: text(o.address, 64),
    server_name: text(o.server_name, 253),
    path: text(o.path, 512),
    ca_reference: text(o.ca_reference, 1024),
    ca_sha256: digest(o.ca_sha256),
    secret_reference: text(o.secret_reference, 1024),
    secret_sha256: digest(o.secret_sha256),
  };
  if (
    !e.path.startsWith("/") ||
    !/^[^:]+:[0-9]{1,5}$|^\[[0-9a-fA-F:.]+\]:[0-9]{1,5}$/.test(e.address)
  )
    bad();
  return e;
}

function asMail(value: unknown): NotificationMail {
  const o = exact(value, [
    "address",
    "server_name",
    "ca_reference",
    "ca_sha256",
    "starttls",
    "user",
    "password_reference",
    "password_sha256",
    "from",
    "to",
  ]);
  if (typeof o.starttls !== "boolean") bad();
  const mailbox = (v: unknown) => {
    const m = text(v, 254);
    if (!/^[^@<>\s]+@[a-z0-9.-]+$/.test(m)) bad();
    return m;
  };
  const m: NotificationMail = {
    address: text(o.address, 64),
    server_name: text(o.server_name, 253),
    ca_reference: text(o.ca_reference, 1024),
    ca_sha256: digest(o.ca_sha256),
    starttls: o.starttls,
    user: text(o.user, 256, true),
    password_reference: text(o.password_reference, 1024, true),
    password_sha256: o.password_sha256 === "" ? "" : digest(o.password_sha256),
    from: mailbox(o.from),
    to: mailbox(o.to),
  };
  if (
    (m.user === "") !== (m.password_sha256 === "") ||
    (m.user === "") !== (m.password_reference === "")
  )
    bad();
  return m;
}

export function asNotificationSubscription(
  value: unknown,
  expected?: string,
): NotificationSubscription {
  const o = exact(
    value,
    [
      "subscription_id",
      "folder",
      "recursive",
      "filename_regex",
      "endpoint_sha256",
      "state",
    ],
    ["endpoint", "mail"],
  );
  if (
    typeof o.recursive !== "boolean" ||
    (o.state !== "active" && o.state !== "revoked") ||
    (o.endpoint === undefined) === (o.mail === undefined)
  )
    bad();
  const s: NotificationSubscription = {
    subscription_id: id(o.subscription_id),
    folder: path(o.folder),
    recursive: o.recursive,
    filename_regex: text(o.filename_regex, 256),
    ...(o.endpoint !== undefined
      ? { endpoint: asEndpoint(o.endpoint) }
      : { mail: asMail(o.mail) }),
    endpoint_sha256: digest(o.endpoint_sha256),
    state: o.state,
  };
  if (expected !== undefined && s.subscription_id !== expected) bad();
  return s;
}

export function asNotificationList(value: unknown): NotificationSubscription[] {
  const o = exact(value, ["subscriptions"]);
  if (!Array.isArray(o.subscriptions) || o.subscriptions.length > 200) bad();
  const list = o.subscriptions.map((s) => asNotificationSubscription(s));
  if (new Set(list.map((s) => s.subscription_id)).size !== list.length) bad();
  return list;
}

function asRecord(value: unknown): NotificationRecord {
  const o = exact(
    value,
    [
      "notification_id",
      "path",
      "file_id",
      "state",
      "attempts",
      "created_at",
      "next_attempt_at",
    ],
    ["last_status", "last_error"],
  );
  if (
    typeof o.state !== "string" ||
    !(notificationStates as readonly string[]).includes(o.state)
  )
    bad();
  const r: NotificationRecord = {
    notification_id: id(o.notification_id),
    path: path(o.path),
    file_id: id(o.file_id),
    state: o.state as NotificationState,
    attempts: count(o.attempts, 8),
    created_at: when(o.created_at),
    next_attempt_at: when(o.next_attempt_at),
  };
  if (o.last_status !== undefined) {
    const status = count(o.last_status, 599);
    if (status < 100) bad();
    r.last_status = status;
  }
  if (o.last_error !== undefined) r.last_error = text(o.last_error, 256);
  // Delivered means the receiver answered 2xx.
  if (
    r.state === "delivered" &&
    (r.last_status === undefined || r.last_status < 200 || r.last_status > 299)
  )
    bad();
  return r;
}

export function asNotificationStatus(
  value: unknown,
  expected: string,
): NotificationStatus {
  const o = exact(value, ["subscription", "counts", "latest"]);
  const counts: Partial<Record<NotificationState, number>> = {};
  for (const [k, v] of Object.entries(
    exact(o.counts, [], [...notificationStates]),
  ))
    counts[k as NotificationState] = count(v, Number.MAX_SAFE_INTEGER);
  // A subscription with no notifications yet has no latest list.
  if (o.latest !== null && !Array.isArray(o.latest)) bad();
  const latest = ((o.latest ?? []) as unknown[]).map(asRecord);
  if (latest.length > 20) bad();
  return {
    subscription: asNotificationSubscription(o.subscription, expected),
    counts,
    latest,
  };
}

export function asNotificationRevoke(
  value: unknown,
  expected: string,
): { subscription_id: string; state: "revoked" } {
  const o = exact(value, ["subscription_id", "state"]);
  if (id(o.subscription_id) !== expected || o.state !== "revoked") bad();
  return { subscription_id: expected, state: "revoked" };
}

// Words for each outcome, saying what it means for the receiver.
export const notificationStateWords: Record<NotificationState, string> = {
  queued: "Waiting to be sent (or to be tried again)",
  delivered: "Delivered: the receiver answered 2xx",
  failed: "Failed: refused by the receiver or no answer after 8 tries",
  superseded: "Not sent: the file was replaced or removed first",
  suppressed:
    "Not sent: the subscription was revoked or you can no longer see the file",
  skipped_backlog: "Not sent: more than 10,000 were already waiting",
};
