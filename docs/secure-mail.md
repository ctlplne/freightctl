# Secure mail

Secure mail lets a person send files to someone outside the organization from
the mail client they already use (Outlook, Apple Mail, Thunderbird, a script).
They attach the files and press send, as usual. The files themselves never
travel in the email. freightctl keeps them in custody and sends the recipient
an email with one [share link](shares.md) per file. The sender gets each
link's passcode in a separate email, to pass on by phone or another channel.

Think of a front desk that will not let parcels leave in a courier's bag. You
hand in the parcel with a covering note. The desk puts each parcel in its own
locker and posts the recipient a card with the locker addresses and your
note. You get the combinations to pass on yourself. The desk tells you "done"
only once the post office has taken both cards. If it cannot be sure the
cards went out, it changes every lock at once, and your mail client simply
tries again later with new lockers.

## What the recipient gets

- **From** the configured notification address (for example
  `secure-mail@files.example.net`), **Reply-To** the sender, and a Subject
  that names the sender and their subject.
- The sender's first plain-text body part, quoted (at most 4,000 characters,
  control characters removed). A message with only an HTML body (as a mail
  client sends rich text without a plain alternative) is quoted as the
  words of its first HTML part: tags, styles, scripts, comments, images and
  link targets are dropped, paragraphs and line breaks kept, character
  references decoded. Like reading a printed letter aloud: the words
  survive, the letterhead, pictures and hidden ink do not. The
  notification itself stays plain text, so no sender markup, tracking
  image or disguised link ever reaches the recipient.
- For each file: its name, size, SHA-256 and a link
  `https://HOST/#share=TENANT/PARTNER/SHARE/SECRET`. The secret is after `#`,
  so the browser never sends it to the server.
- When the links stop working and how many downloads each allows.

The recipient opens a link, types the passcode and downloads the file. The
download page shows the SHA-256 to compare. Everything about share links
applies: one exact file revision, the sender's current authority, a
five-wrong-passcode lock, every attempt recorded, and the sender can recall a
link at any time under **Share links**.

## What the sender gets

A receipt email to their own address listing each file, its passcode and the
link ID. It never contains a link secret, and the recipient's email never
contains a passcode, so one intercepted email is not enough to open a file.

## The three answers

| Reply to the mail client | Meaning | What happens to the links |
| --- | --- | --- |
| `250 2.0.0 N attachment(s) kept as mail-…; secure links sent to …` | The relay accepted both the sender's receipt and the recipient's notification. | Live until they expire or are recalled. |
| `451 4.4.1` relay unavailable, `451 4.4.2` relay did not confirm | The relay could not be reached, or it went silent after the message was handed over (it may still deliver it). | Every link of this try is recalled before the reply. The mail client retries later; the retry issues new links. A recipient who got the unconfirmed email finds its links answer `share_recalled`. |
| `550 5.7.1` relay refused this message | The relay refused the recipient or the message for good. | Recalled. The mail client reports the failure to the sender. |

The sender's receipt goes out before the recipient's notification. If the
notification then fails, only the sender holds withdrawn passcodes; an
outside recipient never holds an explanation-free dead link from a try that
failed cleanly.

A resend of the same message (same Message-ID, same recipient) after a sent
try answers 250 again and mails no one.

**Several recipients.** The attachments are kept once per message; each
recipient gets its own links (all pointing at the one kept copy), its own
notification and its own passcode receipt to the sender, recorded as its
own try. Like one parcel in one locker with a separate key card per
courier: recalling or using up one recipient's card leaves the others
alone. SMTP has one answer for all recipients of a message:

- any temporary failure (relay down, lost reply) is a `451` for the whole
  message; the client sends it again, and recipients already sent are
  recognised and skipped;
- otherwise a permanent refusal is a `550` whose text lists who was not
  sent and who was, so the sender knows exactly who has links. The same Message-ID with different
attachments is refused with `554 5.6.0`.

## Who may send, and to whom

Secure mail is off unless the [mail drop](mail-drop.md) configuration has a
`secure_mail` block:

```json
{
  "schema_version": 1,
  "domain": "files.example.net",
  "routes": [{"name": "invoices", "directory": "/inbound/mail"}],
  "secure_mail": {
    "folder": "/outbound/secure-mail",
    "link_base_url": "https://files.example.net",
    "notify_from": "secure-mail@files.example.net",
    "relay": {
      "address": "192.0.2.25:465",
      "server_name": "relay.example.net",
      "ca_reference": "/etc/freightctl/relay-ca.pem",
      "ca_sha256": "<SHA-256 of that file>"
    },
    "senders": [
      {"address": "alice@example.net", "tenant_id": "<uuid>", "partner_id": "<uuid>", "actor_id": "<credential actor uuid>"}
    ],
    "recipient_domains": ["partner.example"],
    "expires_in_seconds": 604800,
    "max_downloads": 3
  }
}
```

- **Senders** bind one mailbox address to one credential. A session may send
  secure mail only with `MAIL FROM` set to an address bound to the credential
  it signed in with (`550 5.7.1` otherwise). Alice's token cannot send as
  Bob, and Bob's address cannot be used with Alice's token.
- The credential needs `write` (to keep the files), and `read` and `deliver`
  (to lend them out). Without `deliver` the message is refused with
  `550 5.7.1 … (needs read and deliver)` and nothing is mailed.
- **Recipient domains** are an exact allowlist. Subdomains are not included.
  Mail to the listener's own domain still goes to the drop routes.
- Up to 8 outside recipients per message (`452 4.5.3` for a ninth: the
  client sends to the others and tries that one again later). Outside
  recipients and drop addresses never share a message.
- Links last `expires_in_seconds` (5 minutes to 30 days, default 7 days) and
  allow `max_downloads` each (1 to 20, default 3).
- **Relay**: TLS 1.3 to an IP address or DNS name, verified against a CA file
  pinned by SHA-256. A replaced CA file stops sending (`451 4.7.5`). TLS
  starts at once (implicit TLS, port 465), or with `"starttls": true` after
  STARTTLS (submission, port 587): then nothing but the greeting, EHLO and
  STARTTLS is ever said in plain text, a server that does not offer
  STARTTLS is refused, and bytes pushed after its "ready" reply end the
  session (STARTTLS command injection). With `"user"` and
  `"password_reference"` (a protected file holding only the password)
  freightctl signs in with AUTH PLAIN after TLS. A refused sign-in, or a
  relay that offers no STARTTLS or no AUTH PLAIN, is `451 4.7.0` with the
  links withdrawn and nothing handed over; an unreadable password file is
  `451 4.7.5`. Without a user, the relay must accept this host by address
  or certificate.
- The folder must exist in each sender's namespace (`451 4.3.5` until it
  does). Each message's files land in `FOLDER/mail-<id>/` with a `ready.json`
  manifest, as in the mail drop.

Point a mail client at it the same way as the mail drop: SMTP over implicit
TLS (port 465), user name `<tenant UUID>/<partner UUID>`, password the
64-character token. In Outlook this is an SMTP account with SSL/TLS on 465;
the sender's address must be the bound one.

## What PostgreSQL enforces

Migration 111 adds `secure_mail_attempts` (one row per try, forced row
security, owner-only rows). A try:

- starts only as the next try for its message, while no earlier try is in
  flight or sent;
- names only fresh links (issued by this sender to this recipient, active,
  never downloaded, not named by any other try);
- is written with an exact `SecureMailAttemptStarted` event in the same
  transaction;
- settles once: `sent` with the relay's `250` reply, or `recalled` with a
  reason (`relay_refused`, `relay_unavailable`, `relay_ambiguous`,
  `link_unavailable`, `superseded`), and only after every one of its links is
  recalled, with an exact `SecureMailAttemptSettled` event;
- cannot be deleted, re-settled or rewritten.

Link secrets and passcodes are never stored, only their digests (as for all
share links). They exist in memory only while the try runs, and the composed
emails are cleared after sending.

## Limits

- A try that stopped mid-send (the server was killed) stays `sending` until
  the same message is sent again, which recalls its links as `superseded`.
  Its links keep working until then or until they expire. A resend within
  five minutes of that try starting gets `451 4.3.0` instead: the first try
  may still be talking to the relay in another session (each try is cut off
  after four minutes), and withdrawing its links then could turn its 250
  into dead links.
- If the relay accepted both emails but recording the success failed, the
  sender still gets 250 (the emails left) and the try stays `sending`.
- AUTH PLAIN only (no LOGIN, CRAM or OAuth); HTML bodies are carried as
  their text only (never as HTML),
  and no Outlook add-in.
- Proven with stock Python smtplib and stock curl as mail clients and a stock
  nginx + Python smtpd relay; Microsoft Outlook itself has not been run
  against it.
