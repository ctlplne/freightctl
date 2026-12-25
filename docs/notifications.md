# File-published notifications

A subscription is a doorbell wired to one folder. When a complete file
appears there, freightctl rings the bell: one signed HTTPS POST to the
receiver you registered. The bell says only "this file is now available":
its path, file id, size and SHA-256. It never carries the bytes, and fetching
them is a separate, separately authorized step.

## What rings the bell

PostgreSQL writes a notification into an outbox **in the same transaction**
that puts the file in the folder (migration 118). So a notification can never
be forgotten after a file is published, and never exists for a file that
was not. A file "appears" when:

- an upload completes (SFTP, FTPS, HTTPS, tus and every other way in),
- a file is copied into the folder, or
- a file is renamed or moved into it (for example a client that uploads
  `report.csv.filepart` and renames it to `report.csv`; only the final name
  is matched).

Changing only a file's properties or mode rings nothing. Uploads still in
progress and freightctl's own `.freightctl…` working files never ring.

The subscription matches the folder itself (or, with `recursive: true`,
everything below it) and a regular expression on the file name.

## Subscribe

The subscribing account needs `connections_manage` and `list` (or `admin`):
registering where freightctl sends requests is like registering a
connection, and you can only watch a folder you can list. A partner has at
most 64 active subscriptions.

```json
{
  "folder": "/inbox",
  "recursive": false,
  "filename_regex": "\\.csv$",
  "endpoint": {
    "address": "hooks.partner.example:8443",
    "server_name": "hooks.partner.example",
    "path": "/hooks/files",
    "ca_reference": "/etc/freightctl/hooks-ca.pem",
    "ca_sha256": "<sha256 of that CA file>",
    "secret_reference": "/etc/freightctl/hooks.secret",
    "secret_sha256": "<sha256 of that secret file>"
  }
}
```

```sh
freightctl notification-subscribe --tenant "$tenant" --partner "$partner" \
  --token-file .private/operator.token --request-file .private/subscription.json
```

- `address` is an IP address or a DNS name with a port. The operator's
  [network rules](networks.md) must allow it; if they do not, or the name has
  no address, nobody is asked and the notification says
  `network_not_allowed` or `receiver_name_unknown`. `server_name` must match
  the receiver's certificate, which must chain to the pinned CA. Redirects are
  not followed.
- The secret file (at least 32 bytes, private permissions) is shared with
  the receiver. freightctl reads it per request into a protected buffer and
  uses it only to sign.
- Add `"subscription_id": "<uuid>"` to make the call safely repeatable: the
  same id and definition returns the existing subscription; a different
  definition is refused.

`notification-status --subscription-id ID` shows the subscription, counts
by state and the latest 20 notifications. `notification-revoke` stops new
notifications; queued ones are then suppressed, not sent.

Over HTTPS the same calls are `POST …/notification-subscriptions` (body as
above plus a required `subscription_id`), `GET …/notification-subscriptions/{id}`
and `POST …/notification-subscriptions/{id}/revoke`
([contract](api/notifications.openapi.json)). Agents get the MCP tools
`notification_subscription` and `revoke_notification_subscription` under
their own credential. There is deliberately no agent tool to create a
subscription: adding a destination stays an operator decision, so text an
agent reads cannot make freightctl send to a new place.

In the browser, **File notifications** lists the account's subscriptions
(an administrator's: everyone's), shows for one how many notes were
delivered, failed or not sent and why, with the latest 20, and revokes it
after a confirmation. It deliberately has no form to add one: that names
files on the server. `GET …/notification-subscriptions` is the list call.

## Notify by mail

Instead of `endpoint`, a subscription may name `mail`: one recipient
through the operator's relay. The relay usually stands in your own network, so
the [network rules](networks.md) must allow its address. Its certificate must
carry `server_name` and chain to the pinned CA; `starttls`
selects submission with STARTTLS instead of implicit TLS; `user`,
`password_reference` and `password_sha256` sign in with AUTH PLAIN after
TLS (all three empty for no sign-in).

```json
"mail": {
  "address": "relay.corp.example:465", "server_name": "relay.corp.example",
  "ca_reference": "/etc/freightctl/relay-ca.pem", "ca_sha256": "<sha256>",
  "starttls": false, "user": "", "password_reference": "", "password_sha256": "",
  "from": "freightctl@corp.example", "to": "ops@partner.example"
}
```

The message is plain text: subject `File available: <path>`, and the
path, file ID, size, SHA-256 and publication time, never the contents.
Its Message-ID is the notification ID on every attempt, so a mailbox can
spot a repeat after a lost reply. The relay's 250 means delivered (to the
relay, not read); a 5xx is a refusal (failed at once); a 4xx or no answer
is retried like HTTPS.

To have your Attention list mailed instead of single files, see
[attention digests](attention-digests.md): the same relay channel, counts
only, on a cadence.

## Run the notifier

```sh
freightctl notify-worker --tenant "$tenant" --partner "$partner" \
  --token-file .private/operator.token --storage .private/custody --poll 1s
```

The worker runs with the subscriber's own token and handles only that
account's subscriptions (`--subscription-id` narrows it; `--once` drains
what is due and exits). For each notification it:

1. takes it under a lease (at most five minutes) and raises its fence, so a
   second worker cannot send the same attempt and a late worker cannot
   overwrite a newer result;
2. checks, under the subscriber's current authority, that the path still
   holds that exact file: a file replaced or deleted since is `superseded`
   (the newer file has its own notification), and a subscriber that can no
   longer see the path is `suppressed`;
3. sends one POST and records the outcome with its event in one
   transaction.

| Receiver answer | Outcome |
| --- | --- |
| 2xx | `delivered` |
| 408, 425, 429, 5xx, or no answer | retried after 5 s, 20 s, 80 s, … (at most 1 hour apart), up to 8 attempts, then `failed` |
| any other 4xx | `failed` at once: the receiver refused it, and repeating the same request cannot change that |

## What the receiver gets

```http
POST /hooks/files HTTP/1.1
Host: hooks.partner.example
Content-Type: application/json
Freightctl-Notification-Id: 6f3c…
Freightctl-Signature: t=1765880000,v1=<hex HMAC-SHA256>

{"schema_version":1,"type":"file.published","notification_id":"6f3c…",
 "subscription_id":"…","tenant_id":"…","partner_id":"…",
 "path":"/inbox/a.csv","file_id":"…","size_bytes":17,
 "sha256":"…","published_at":"2026-12-16T09:00:00Z","attempt":1}
```

The receiver must:

- recompute `HMAC-SHA256(secret, "<t>.<raw body>")`, compare it in constant
  time with `v1`, and refuse timestamps more than five minutes away from
  its clock (so a captured request cannot be replayed later);
- **deduplicate by `notification_id`**. Delivery is at least once: if the
  answer is lost, the same notification (same id, a higher `attempt`) comes
  again. freightctl does not promise exactly once.
- treat the notification as availability only. It is not proof that the
  receiver stored or processed anything.

`path` is in the subscriber's own view (relative to its namespace root).

## Evidence

F731 runs stock OpenSSH sftp into freightctl and an independent receiver
written with Python's standard library only (its own HMAC check). Matching
uploads and a rename into place were delivered. One receiver answered 503
and its file arrived on the second attempt. A 400 was recorded as failed
after one attempt. A replaced file's older notification was superseded.
Non-matching names, subfolders and other folders rang nothing, and another
partner's subscriber heard nothing. Nothing was queued after revocation. The
runtime database role could not insert, settle, repoint or delete
notifications.
