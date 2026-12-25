# Share links

A share link lets someone without a freightctl account download one exact
version of one file. Think of a locker at a station. The sender puts in one
sealed parcel and gives out two things by different routes: the locker
address with a key (the link) and a short combination (the passcode). The
locker opens only a set number of times and only until a set date. The sender
can change the lock at any time. Five wrong combinations jam it.

A share link only hands files out. To collect files from someone without an
account, send a [file request](forms.md#file-requests-a-form-with-no-questions)
instead: a secure form with no questions.

freightctl keeps only fingerprints (SHA-256 digests) of the key and the
combination, never the values. PostgreSQL checks every step. That includes
a download already in progress: if the sender recalls the link or their own
access changes, the transfer stops at its next 256 KiB read.

## What a link is bound to

- **One file revision:** the file ID, its SHA-256 and its size at the time
  the link is made. If the file is replaced later, the link still serves the
  bytes it was made for, or nothing. It never serves the newer version.
- **The creator's authority:** the creator needs `read` and `deliver` on the
  file. The link records the creator's credential and authority revision. If
  that credential is rotated or revoked, or the account's policy changes, the
  link stops working (`share_unavailable`). A link never gives the recipient
  more than the creator has at that moment. A creator who signs in through an
  identity provider gets a new credential at each sign-in; the partner's
  [link rule](link-grace.md) says how long their links outlast it.
- **Limits:** expiry from 5 minutes to 30 days; 1 to 20 downloads; 200 open
  links per account; 5 wrong passcodes lock the link (a successful download
  resets the count, and so does a recall). The `file_name` the recipient saves as is a single name,
  at most 255 characters, with no slashes or control characters, and not
  `.` or `..`.

Receiving a file through a link grants nothing else: no account, no
forwarding, no listing and no authority to run it.

## The mechanism

- **Link:** `https://HOST/#share=TENANT/PARTNER/SHARE/SECRET`. `SECRET` is
  256 random bits written as 64 hex digits. It sits after `#`, so browsers do
  not send it to the server, and it does not appear in proxy logs or
  `Referer` headers. The recipient page reads it and immediately removes it
  from the address bar and history.
- **Passcode:** 10 Crockford base32 characters (50 random bits), shown as
  `XXXXX-XXXXX`. Case, spaces and the look-alikes `O/0` and `I/L/1` are
  forgiven. Its digest is domain-separated from the link digest, so one can
  never stand in for the other.
- **Two steps per download:**
  1. `POST /v1/shared/{tenant}/{partner}/{share}/retrievals` with
     `{"secret":"...","passcode":"..."}`. A correct passcode uses one
     download and returns a single-use ticket that lasts 60 seconds. A wrong
     one counts towards the lock. The response also sets an `HttpOnly`,
     `Secure`, `SameSite=Strict` cookie scoped to this retrieval's path, so a
     browser can follow the ticket without the secret in a URL.
  2. `GET /v1/shared/{tenant}/{partner}/{share}/retrievals/{retrieval}` with
     the `X-Freightctl-Share-Secret` header or that cookie streams the whole
     revision once, as an attachment named `file_name`, with
     `Accept-Ranges: bytes` and a strong `ETag` (the quoted SHA-256).
- **Use GET to download.** A headers-only probe (`HEAD`) gets `405` with
  `Allow: GET`. The ticket stays usable. A probe sends no file bytes and
  cannot count as a completed download.
- **Resume a cut download:** like picking a book up at the page you stopped
  on rather than borrowing it again. If the connection breaks, the same
  retrieval URL with the link secret and `Range: bytes=N-` (what
  `curl -C -` sends) continues from byte N with `206 Partial Content` and
  `Content-Range`. It is the same download: no passcode, and the download
  count does not change. N must be no later than the bytes already sent;
  a retrieval resumes at most 8 times, only while the link is active and
  unexpired, and all its attempts together stream at most the file's size
  plus half of it (at most 256 MiB), which covers what was still in flight
  when the connection broke but is always less than a second copy, so one
  retrieval never becomes a stream of copies. If you send `If-Range`, give exactly
  one strong ETag from the original response. A different or repeated tag
  returns `416 share_range_not_satisfiable` without spending the ticket or a
  resume. Check the saved file's identity before continuing.
  A browser download manager can issue this range request itself after a
  connection cut. The first GET replaces its one-minute secret cookie with
  an encrypted, five-minute continuation cookie bound to this exact
  retrieval URL. The continuation works only with a byte range. A server
  restart ends it; a client holding the original link secret may still
  resume with the header while the share and retrieval remain eligible.
  The creator's view
  shows each retrieval's `resumes` and `bytes_total` once it was resumed.
- **Every attempt is recorded:** admitted (passcode accepted), started (bytes
  requested), then `completed` (every byte written to the connection) or
  `interrupted` (the client went away, or the link was recalled or lost its
  authority mid-stream), with the byte count.
- **Issued is not received.** `completed` means freightctl wrote every byte.
  It does not prove the recipient kept or opened the file. The recipient page
  shows the expected SHA-256 so they can check it.
- **Enforced in the database:** migration 89 adds `file_shares`,
  `file_share_retrievals` and `file_share_commands` (95 tables, 94 with
  forced row security). Guards accept only exact `FileShareChanged`,
  `FileShareRetrievalStarted`, `FileShareRetrievalResumed` (migration 181)
  and `FileShareRetrievalFinished` events,
  written in the same transaction as the row change. They refuse a link
  whose file row, digest or creator authority does not match, a download
  count above the limit, a lock that does not equal five failures, a ticket
  older than 60 seconds, and a `completed` retrieval whose byte count is not
  the file size. A recipient can read a share row only by presenting its
  secret digest; creators see only their own links.
- **Bounded:** people without an account get at most 6 of the server's 8
  [turns](api.md#how-many-requests-at-once), so they never keep signed-in
  accounts waiting (`503 share_capacity_busy` after 5 seconds without one).
  A recipient on a slow line holds no turn while the file is being sent, so
  slow downloads do not stop other recipients. Request bodies and every
  field are size-limited.

## In the browser

Sender: in **Files**, choose **Share link** on the file's row. **Share
links** opens with that exact file chosen: **File ID** and **Save as** are
filled in. Then set **Recipient**, **Expires after** and **Downloads
allowed**, and choose **Create link**. You can also open **Share links**
directly and type a file ID. The row action appears only for an account
with `read` and `deliver`. Copy the link and the passcode at once; they are shown only
once. Send them by different routes, for example email and a phone call.
**Details** lists each download attempt; **Recall** ends the link, and any
download in progress stops.

Recipient: open the link, type the passcode and choose **Download**. The
file arrives as an ordinary browser download; scripts on the page never touch
its bytes. The page shows how many downloads are left and the SHA-256 to
check against.

## freightctl emails the link

When `serve` has `--link-mail-config`, the creator can have freightctl email
the link to the recipient. Think of the front desk posting the locker card
for you: it writes down that a card is on its way, the locker stays shut
until the post office has taken the card, and if the post office refuses it
or the desk cannot tell whether it went, the desk changes the lock.

- In the browser, **Email the link to (optional)** appears on the **Share
  links** form, with the domains this server may write to. Over HTTPS, add
  `"mail_to": "ana@partner.example"` to the create request.
- Only addresses in the configured `recipient_domains` (exactly, not their
  subdomains) are accepted; anything else is refused before a link exists
  (`403 share_mail_recipient_not_allowed`). A server without the
  configuration refuses `mail_to` (`409 share_mail_unavailable`).
- The link and its "sending" email attempt are written together with a
  `FileShareMailStarted` event. Until the relay answers `250`, the link
  cannot be opened at all, not even to try a passcode (`409
  share_not_ready`), and PostgreSQL refuses a retrieval of it as well.
- On `250` the attempt becomes `sent` (`FileShareMailSettled`) and the link
  opens. On a refusal, or no answer (including a reply lost after the end of
  the message, when the email may well have gone out), freightctl recalls
  the link first and then records the attempt as `recalled` with
  `relay_refused` or `relay_unavailable`; the creator gets `502
  share_mail_failed` and creates a new link. No working link is ever left
  where freightctl cannot account for it.
- The email is plain text from the configured address, with the file's name,
  size and SHA-256, the link and when it stops working. It never contains
  the passcode: the creator still sees it once and passes it on another way.
  **Share links** shows each link's email: emailed, not confirmed yet, or
  failed with the link recalled.
- A replayed create request answers what happened and never emails twice.

The configuration (strict JSON; the relay's password, if any, is a
reference to a mode-600 file pinned by its SHA-256):

```json
{
  "schema_version": 1,
  "link_base_url": "https://files.example.com",
  "relay": {
    "address": "192.0.2.25:465",
    "server_name": "smtp.example.com",
    "ca_reference": "/etc/freightctl/relay-ca.pem",
    "ca_sha256": "<sha-256 of that file>",
    "user": "freightctl",
    "password_reference": "/etc/freightctl/.private/relay-password",
    "password_sha256": "<sha-256 of that file>",
    "from": "links@files.example.com"
  },
  "recipient_domains": ["partner.example"]
}
```

`link_base_url` is this server's public origin, never taken from a request,
so nobody can make freightctl mail out links to another site. Add
`"starttls": true` for a submission port (587). The same configuration
emails [guest invitations](guests.md#freightctl-emails-the-invitation),
[guest package links](packages.md#freightctl-emails-the-link) and
[secure form links](forms.md#freightctl-emails-the-link), each held shut the
same way until the relay takes the email.

## With curl (no browser)

The recipient needs only a stock HTTPS client. Keep the secret and passcode
in a protected file, not on the command line:

```bash
umask 077 && printf '{"secret":"%s","passcode":"%s"}' "$SECRET" "$PASSCODE" > .private/admit.json
```

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @.private/admit.json https://HOST/v1/shared/TENANT/PARTNER/SHARE/retrievals
```

Then fetch the `download` path from the response within 60 seconds:

```bash
curl --fail-with-body -sS -OJ -H @.private/share-secret.header https://HOST/v1/shared/TENANT/PARTNER/SHARE/retrievals/RETRIEVAL
```

where `.private/share-secret.header` contains
`X-Freightctl-Share-Secret: SECRET`. Check the result with
`shasum -a 256 FILE`.

## Sender CLI and API

| Command | What it does |
| --- | --- |
| `share-create -request-file R.json -idempotency-key KEY -output NEW.json` | Creates a link; the secret and passcode go only to the new private output file. A replay writes nothing secret. |
| `share-list` | Your links, newest first, without secrets |
| `share-status -share-id ID` | One link with every download attempt |
| `share-recall -share-id ID -idempotency-key KEY` | Ends the link now |

`R.json` is `{"file_id":"...","file_name":"report.csv","recipient":"Acme
receiving desk","expires_in_seconds":86400,"max_downloads":2}`. The HTTPS
routes are `POST/GET .../shares`, `GET .../shares/{share}` and
`POST .../shares/{share}/recall`, under
`/v1/tenants/{tenant}/partners/{partner}`. The contract is
[shares.openapi.json](api/shares.openapi.json). Create and recall need an
`Idempotency-Key`. A replayed create returns the share but not its secrets,
because they are never stored.

Refusals tell the recipient what to do next:

| Code | HTTP | Meaning |
| --- | --- | --- |
| `invalid_share_command` | 400 | a field is missing, too long or out of range |
| `share_not_found` | 404 | wrong link, or not your link |
| `share_passcode_rejected` | 401 | wrong passcode; five lock the link |
| `share_limit` | 429 | the sender already has 200 open links |
| `share_expired`, `share_used_up`, `share_locked`, `share_recalled` | 410 | ask the sender for a new link |
| `share_ticket_expired` | 410 | the 60-second ticket was used or expired; enter the passcode again |
| `share_range_not_satisfiable` | 416 | this download cannot resume from that byte (beyond what was sent, past its 8 resumes or byte allowance, a non-zero byte on a fresh ticket, or another file's `If-Range`); enter the passcode again |
| `share_unavailable` | 410 | the sender's credential or access changed |
| `share_capacity_busy` | 503 | try again in a few seconds |

## Evidence and limits

- `TestShareLinksIssueRetrieveLimitLockRecallAndDatabaseRefusals` runs on
  real PostgreSQL. It covers every refusal, the lock, expiry, a stale ticket,
  credential rotation and cross-account isolation. Raw SQL forgeries
  that carry an exact event but break one rule each are refused, and a valid
  control beside each one succeeds.
- `TestShareLinksOverHTTPSWithStockCurl` downloads 8 MiB with stock `curl`.
  It also records a client hang-up as `interrupted`, and a recall that stops
  a download mid-stream.
- `TestShareCLIIssuesListsRecallsAndKeepsSecretsOffStdout` covers the sender
  CLI.
- `TestMailedShareLinksStayShutUntilTheRelayTakesTheEmail` (real
  PostgreSQL) shows a mailed link shut while its email is unconfirmed, even
  to PostgreSQL directly, settling once, recalled before a failed email is
  settled, and raw SQL changes to an attempt refused.
- `TestShareLinksMailedThroughAStockRelay` (build tags `integration
  securemailpeer`) mails through stock nginx (TLS 1.3) and a Python
  standard-library SMTP server: the link opens after the `250`, the email
  holds the link but not the passcode, a replay mails nothing, and a `550`
  and a lost reply both recall the link. `TestShareMailNativeBrowserEmailsTheLink`
  (`sharebrowser securemailpeer`) does the same from the browser form: the
  form refuses an address outside the domains, and a fresh browser opens the
  link from the spooled email and downloads the exact bytes.
- `TestShareDownloadResumesWithStockCurl` cuts a 24 MiB download by stock
  curl (about 1.5 MB was still in flight) and `curl -C -` finishes it with
  `206` to the exact bytes, one download used: a link allowing one download
  then refuses a new passcode entry, and the finished retrieval cannot be
  resumed again. On a second link, resumes from beyond the bytes sent, from
  the start after most of the file was sent, and with another file's
  `If-Range` are refused (`416`) before a resume from where curl stopped
  completes. `TestShareRetrievalResumesWithinItsAllowanceAndDatabaseRefusals`
  checks the rules on real PostgreSQL, and raw SQL resume and finish rows
  that break one rule each (beyond the bytes sent, past the allowance, an
  event naming another offset, a skipped resume count, a recalled link, a
  prefix that does not follow, a completion short of the end) are refused
  beside valid controls.
- The `sharebrowser` build tag runs
  `TestShareNativeBrowserCreatesDownloadsAndRecalls`. A real sandboxed
  Chromium-family browser drives the served UI as the sender and, in a
  separate profile with no account, as the recipient. Node's own SHA-256
  checks the native download, and axe checks accessibility four times.
- `TestShareNativeBrowserResumesAfterCut` closes the HTTPS response after
  1 MiB. The native browser asks for the remaining bytes with `Range` and
  `If-Range`, saves the exact SHA-256, and PostgreSQL records one completed
  retrieval with one resume and no second download used.

Not yet done:

- recipient identity checks beyond the passcode (guest accounts, SSO);
- runs on native Linux and Windows browsers, owed by CI;
- a side-by-side comparison with a licensed GoAnywhere installation.
