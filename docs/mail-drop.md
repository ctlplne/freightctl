# Mail drop (SMTPS)

`freightctl serve-smtps` lets a partner send files the way they already send
email: attach them to a message and send it to a mail drop address such as
`invoices@files.example.net`. Think of a locked mail slot in the warehouse
wall. Only a partner with a key (its freightctl credential) can open it, each
slot leads to exactly one shelf (a virtual folder), and the receipt ("250 OK")
is handed back only after every attachment and the packing list are on that
shelf.

This is a drop, not a mail server: it never relays mail as it was sent and
keeps no mailboxes. The one exception is opt-in [secure mail](secure-mail.md):
bound senders mail attachments to outside recipients, and freightctl sends
those recipients share links (never the files) through the operator's relay.

## What the three answers mean

Mail has three separate moments, and freightctl keeps them apart:

1. **Server acceptance**: the `250 2.0.0 accepted N attachment(s) as mail-…`
   reply. It means every attachment and the `ready.json` manifest are durably
   in custody. A `4xx` reply means "try again later" and a `5xx` reply means
   "this message will never be accepted as sent".
2. **Retrieval**: a person or system downloading the files later through the
   API, browser, SFTP, FTPS or WebDAV. Those downloads are recorded as their
   own events; a 250 says nothing about them.
3. **Business acknowledgment**: the receiving organization saying it accepted
   the content (an invoice was booked, for example). That needs a receiver
   contract outside SMTP and is never implied by the 250.

## Run it

```bash
sh scripts/go.sh run ./cmd/freightctl serve-smtps \
  --listen 127.0.0.1:28465 \
  --cert .private/localhost.crt --key .private/localhost.key \
  --request-file .private/mail-drop.json \
  --max-file-bytes 16777216 --max-stored-bytes 1073741824
```

`.private/mail-drop.json` (protected, unknown fields refused):

```json
{
  "schema_version": 1,
  "domain": "files.example.net",
  "routes": [{"name": "invoices", "directory": "/inbound/mail"}],
  "max_message_bytes": 10485760,
  "max_attachments": 16,
  "max_sessions": 32,
  "max_receiving": 8,
  "command_timeout_seconds": 60,
  "data_timeout_seconds": 300
}
```

Only `schema_version`, `domain` and `routes` are required; the values shown
for the rest are the defaults. Each route folder must already exist in the
partner's namespace (`namespace` mkdir); until it does, mail to that route
gets `451 4.3.5` so senders retry instead of losing the message.

An optional `as1_reconcile` block (`tenant_id`, `partner_id`,
`credential_reference`) lets the mail drop complete a sent
[AS1 delivery](as1.md#sending) as soon as the partner's signed receipt is
filed. The credential is read once at start from a protected file and never
appears in the configuration itself.

## Sending

The listener speaks TLS 1.3 from the first byte (RFC 8314 implicit TLS, the
`smtps://` scheme, usually port 465). There is no plaintext greeting and no
STARTTLS for a middlebox to strip. Sign in with AUTH PLAIN: the user name is
`<tenant UUID>/<partner UUID>` and the password is that partner's 64-character
token. The credential must hold `write`; a read-only credential is refused at
sign-in.

With stock curl, keeping the token out of the command line:

```bash
curl --ssl-reqd --cacert ca.pem --netrc-file .private/mail.netrc --login-options AUTH=PLAIN --mail-from sender@partner.example --mail-rcpt invoices@files.example.net --upload-file message.eml smtps://files.example.net:465
```

Each message needs exactly one `Message-ID` header and one recipient that
names a configured route at the configured domain. Every leaf MIME part that
is marked `attachment` or carries a file name is stored; text bodies are not.
Base64, quoted-printable, 7bit, 8bit and binary encodings are decoded.

## Where the files land

```
/inbound/mail/mail-<first 24 hex of SHA-256(route + Message-ID)>/
    invoices.bin
    summary.csv
    ready.json
```

`ready.json` is written last. It uses the same fields as the collection
ready manifest (`schema_version`, `batch_id`, `files` with `name`,
`size_bytes`, `sha256`), so a reader can check every file's length and
SHA-256 before using any of them. Treat a folder without `ready.json` as
incomplete. (Collection workflows watch one fixed folder for a
`*.ready.json` name, so they do not yet pick up per-message folders.)

Attachment names keep the sender's base name when it is one safe path
element. Path parts are dropped (`../../etc/passwd` becomes `passwd`); names
with control characters become `attachment-N.bin`; a repeated name or the
reserved name `ready.json` gets an `N-` prefix.

## Resends and conflicts

Mail clients resend when they lose the final reply. Each file's idempotency
key is derived from the route, the Message-ID and the attachment's position.
A resend of the same message therefore replays the same revisions and answers
250 again, with no copies. A different message that reuses a Message-ID is
refused with `554 5.6.0`. Nothing ever replaces a file already in a message
folder.

## Refusals

| Reply | When | What to do |
|---|---|---|
| `535 5.7.8` | Unknown, revoked or read-only credential | Fix the credential; three failures close the session |
| `530 5.7.0` | MAIL before sign-in | Sign in first |
| `550 5.1.1` | Unknown route or other domain | Use a configured address |
| `452 4.5.3` | Second recipient | Send one message per route |
| `552 5.3.4` | Message, attachment count or one attachment over its limit | Split or shrink |
| `550 5.6.0` | No Message-ID, no attachment, malformed MIME, bare CR/LF, line over 1000 octets, unsupported encoding | Fix the message |
| `554 5.6.0` | Message-ID already used with different content | Use a new Message-ID |
| `550 5.7.1` | Credential lost write between sign-in and storage | Restore permission |
| `451 4.3.2` / `421 4.3.2` | Message memory or sessions full | Retry with backoff |
| `452 4.3.1` | Custody quota or namespace budget reached | Retry after capacity is added |
| `451 4.3.5` | Route folder missing | Operator creates the folder |
| `451 4.3.0` | Durable acceptance unavailable | Retry |

## SMTP smuggling

Smuggling works when two servers disagree about where a message ends, for
example one treating `LF . LF` as the end and another not. Here only
`CR LF . CR LF` ends the data, and any bare CR or LF anywhere in the message
refuses the whole message, so a hidden second transaction can never be read
as commands.

## Limits and logs

Sessions, messages being received, message size, line length (1000 octets),
MIME parts (128), nesting depth (4), attachments and timeouts are all bounded.
A message is held in memory until it is stored, but only the part of it that
has arrived. All messages together may hold `max_receiving x
max_message_bytes`: that many of the largest, or many more small or slow ones,
so a sender that stops half way keeps nobody waiting. When there is no memory
left, a message is answered `451` and may be sent again. One address may have a
quarter of `max_sessions` open, and at least four. A client that keeps sending
past twice the size limit is disconnected.

Logs are JSON lines on stderr: `mail_accepted` (route, batch, counts, bytes,
replays), `mail_refused` (reason), `mail_auth_failed`, `mail_capacity` and
`mail_tls_failed`. They never contain credentials, message text or attachment
bytes.

## Not covered yet

Outbound mail (sending files by email), retrieval over IMAP/POP3, OpenPGP
mail encryption, S/MIME outside an [AS1 route](as1.md), DKIM/SPF/DMARC checks on the sender domain, and a
non-loopback production profile are not implemented. The envelope sender
address is self-asserted and is not recorded as identity; the authenticated
credential is.
