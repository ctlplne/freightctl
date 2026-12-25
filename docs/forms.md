# Secure forms

A secure form collects a few answers and one file from someone without a
freightctl account. Think of a locked drop box with a printed form on it. You
decide the questions, which room the box empties into (the *inbox* folder),
what kind of file fits through the slot and how big it may be, and which
approved checklist (the *workflow*) runs on every file that drops in. You
hand out the key (the *link*). Anyone with the key can fill in the form until
you close it, it expires, it fills up or your own access changes.

[Share links](shares.md) and [guest packages](packages.md) send files *out*.
A [guest account](guests.md) gives someone an ongoing sign-in. A secure form
is for collecting something *in*, once per submission, from people who never
sign in.

## What a form is bound to

- **Questions:** 0 to 24. Each has a label, an answer type and whether it is
  required. Answer types:

  | Type | What is accepted |
  | --- | --- |
  | `text` | one line, at most `max_length` characters (default 200, up to 500), no leading or trailing spaces |
  | `paragraph` | several lines, at most `max_length` characters (default 2000, up to 5000) |
  | `email` | one plain address such as `name@example.com`, no display name |
  | `number` | digits with an optional minus sign and up to 6 decimals, such as `-1200.50`; kept as text so nothing is rounded |
  | `date` | a real calendar date as `YYYY-MM-DD` |
  | `choice` | exactly one of 2 to 32 options |
  | `checkbox` | ticked or not; a *required* checkbox must be ticked (a consent) |

  Text that could read differently from what it is is refused everywhere:
  control characters (a newline only in paragraphs and instructions),
  bidirectional overrides and isolates, the byte-order mark, and text not in
  Unicode NFC form.
- **An inbox folder:** an existing folder, not `/`. The owner must be able to
  write there. Submission *n* is stored as
  `<inbox>/<n>-<first 8 characters of its ID>-<file name>`, so two people
  sending `invoice.pdf` never collide.
- **File limits:** 1 to 16 allowed extensions such as `.pdf` and a largest
  size no larger than this server stores (`serve --max-file-bytes`: 64 MiB
  unless the operator sets it, at most 1 GiB). Like a post office that will
  not print "parcels up to 10 kg" on a counter whose scale stops at 1 kg,
  publishing a larger limit is refused (`form_max_bytes_over_server_limit`),
  and the page offers only sizes the server stores. A form published before
  the operator lowered the server's limit shows the server's limit on its
  page, and a declared file over it is refused (`413 form_file_too_large`)
  before a submission is recorded, so it neither uses up the form nor waits
  for bytes that would be refused. The CLI's `form-publish` does not know
  the server's flag, so that check happens at submission.
- **An approved workflow version** the owner holds, named by ID, version and
  definition hash. Every accepted file starts exactly one run of that version
  on that exact file revision.
- **A lifetime and a limit:** 1 hour to 90 days, and 1 to 10,000
  submissions.
- **The owner's authority, every time:** the link secret resolves to the
  owner's credential and authority revision as they were at publishing. If the
  owner's credential is rotated or revoked, or their account policy changes,
  the link answers `form_unavailable`. For an owner who signs in through an
  identity provider the partner's [link rule](link-grace.md) says how long the
  form outlasts a sign-in. Publishing needs `read`, `write` and
  `workflow_execute` at the root `/`.

## The link

Publishing returns a link whose fragment
(`#form=<tenant>/<partner>/<form>/<secret>`) holds a 256-bit secret. Browsers
never send the fragment to a server, and the form page removes it from the
address bar and history at once. freightctl stores only its SHA-256
fingerprint, so it is shown once. Without a passcode, anyone holding the
link can submit, so send it only to the people who should.

**A passcode on top of the link (optional).** Like a combination lock
under the drop box's key: tick **Ask submitters for a passcode too** (or
set `"passcode_required": true`) and freightctl shows a passcode once,
beside the link, as 10 Crockford base32 characters (`XXXXX-XXXXX`, 50
random bits). Send it by another channel, never with the link. Only its
digest is kept, in a domain of its own, so a share link's passcode can never
stand in for it. Every submission must carry it (`"passcode"` in the JSON
body; case, spaces and look-alike letters are forgiven). A missing or wrong
passcode is counted (`form_passcode_rejected`), a counted submission clears
the count, and the fifth wrong passcode in a row locks the form for 15
minutes (`form_locked`), even for the right passcode. The lock bounds
guessing without letting a stranger who has the link close the form for
good. The owner sees the count and the lock in the forms table. The file
upload that follows a received submission needs only the link secret.

## freightctl emails the link

With the same `--link-mail-config` as for
[emailed share links](shares.md#freightctl-emails-the-link), the owner can
have freightctl email the form link: **Email the link to (optional)** on the
**Publish a form** panel, or `"mail_to"` over HTTPS.

**ELI5:** the questionnaire gets a posted invitation card. It stays locked
until the post office has taken the card. If the post office refuses the
card, or the desk cannot tell whether it went, the desk closes the
questionnaire for good, so a card that might be lying somewhere can never
open it later.

- Only addresses in the configured domains are accepted. Anything else
  publishes nothing (`403 form_mail_recipient_not_allowed`), and a server
  without the configuration refuses it (`409 form_mail_unavailable`).
- The email names the form and how many questions it asks, says which
  file types and size it takes, carries the link and says when it stops
  working. A passcode form's email says the passcode comes another way; it
  never contains the passcode.
- The form and its "sending" email attempt are written together
  (`SecureFormMailStarted`). Until the relay answers `250`, nobody can read
  the questions, submit, or have a passcode judged or counted
  (`409 form_not_ready`). PostgreSQL also refuses a submission or a counted
  passcode for such a form.
- On a refusal or no answer the form is closed first, and the attempt is
  recorded as `recalled` (`relay_refused` or `relay_unavailable`). The owner
  gets `502 form_mail_failed` and publishes again. This includes the case
  where the relay took the email but its reply was lost: that email's link
  answers `410 form_closed`.
- The link and any passcode are still shown once to the owner. Only the
  owner sees the email state, in the forms table.

## One submission, step by step

1. **Received.** The submitter's browser fingerprints the chosen file
   (SHA-256, in a background worker) and sends the answers with the file's
   name, exact size and fingerprint. The server checks every answer and the
   declaration against the form and records them under the form's next
   number. The submitter's own key makes this step idempotent: the same key
   with the same answers and file returns the same receipt, and with anything
   else it is refused (`form_submission_conflict`).
2. **Accepted.** The submitter sends the raw bytes with `Content-Length`
   equal to the declared size, or [in pieces](#large-files-and-unsteady-lines),
   within 24 hours. They are stored durably and
   placed in the inbox only if their SHA-256 matches the declaration;
   otherwise nothing is stored (`integrity_mismatch`). The file, its place in
   the inbox and the acceptance are written in one database transaction, so
   there is never a file without its submission or a submission without its
   file. A form that closed or expired meanwhile stores nothing.
3. **Started.** One run of the approved workflow starts on that exact file.
   If the server stops between steps 2 and 3, the owner's **Start workflow**
   button (or `form-start`) finishes it; a retry by the submitter does too.

A retry at any step converges on one file and one run. The receipt shows the
file's fingerprint, so the submitter can prove exactly what they sent. Once
the bytes are stored the submitter is done: if the workflow cannot start,
for example because it was revoked, they still get their receipt, and the
owner sees "File stored, workflow not yet started" and, on **Start
workflow**, the reason.

## Large files and unsteady lines

A file of 300 MB over hotel Wi-Fi rarely arrives in one go. So the page sends
any file larger than 4 MiB in pieces. Think of moving house with a small van
instead of one huge truck: if the van breaks down, only its load has to go
again, and everything already carried in stays there.

- **It goes on by itself.** When the connection breaks, the page says so,
  keeps asking, and goes on from the last piece that arrived. After ten
  minutes without a single piece it stops and says what to do. Pieces grow on
  a quick line and shrink on a slow one.
- **Closing the page loses nothing.** Within a day, open the link again,
  choose the same file, give the same answers and press **Send**. The file
  goes on where it stopped, as the same submission. For this the browser keeps
  a digest and a random key for a day: no answer, no file name and no link.
- **Nothing is taken on trust.** Each piece carries its own SHA-256, and the
  whole file still has to match what the submitter declared. If it does not,
  the pieces are dropped and the file can be sent again, up to five times.

Without a browser, over HTTPS:

1. `PATCH …/submissions/{submission}/file` with the piece as the body, its
   place in `Upload-Offset` and its SHA-256 in `X-Content-SHA256`. A piece
   holds 64 KiB to 8 MiB; the last one may be smaller. The answer's
   `committed_offset` is where the next piece begins.
2. After a broken line, `GET …/file` says how far it came. Sending a piece
   again that did arrive changes nothing.
3. `POST …/file/complete` puts the pieces together and gives the receipt.

The pieces count toward the server's storage quota from the moment they
arrive, and are removed once the file is complete, was sent whole instead, or
its day is over. They do not count toward the form owner's 128 open uploads
and do not appear among them.

## Where new files are held for checks

A workspace with an [intake policy](intake.md) holds every new file, however
it arrives, until its contents were checked and somebody released it. Forms
work there too.

**ELI5:** a parcel goes through the scanner before it reaches your desk. The
sender gets their stamped receipt as soon as the parcel is in the locked
room with your desk written on it. Work on it begins when it is let out.

- The submitter gets the ordinary receipt. It says that the review has not
  started yet and that there is nothing more for them to do.
- The file is not in the inbox yet; only its place there is reserved. The
  owner's list says why, in words, and `file_check` says it in the API and
  the CLI: `held`, `running`, `passed`, `rejected` or `failed`.
- The form's owner runs the checks and releases the file, in **Intake
  checks**, with `check-run` and `check-release`, or over HTTPS. Their account
  needs `check_run` and `check_release` for that. An account that manages
  intake can do it for them, and so can a
  [worker that does it by itself](intake.md#files-of-other-accounts-and-checks-that-run-by-themselves).
  The release puts the file in the inbox and starts the form's workflow by
  itself, once, whoever released it.
- **Start workflow** and `form-start` refuse a file that is still held
  (`form_submission_held`). A file its checks refused never starts.
- Files that wait for their check or release count toward the owner's 10,000
  (`--max-waiting-checks`), as any others do. Refused ones do not.

## File requests: a form with no questions

To collect files from someone without an account, publish a form and leave
every question empty. That is a file request: the person opens the link
and drops one or more files on the page, or chooses them. The page lists
what was chosen before **Send**; a dropped folder is refused (open it and
drop the files inside).

**ELI5:** a drop box with a slot. Each file goes through the slot on its
own and gets its own stamped ticket. If the box fills up halfway, the
tickets already stamped stay valid, and pushing the same files again only
shows the same tickets.

- **One file, one submission.** The page sends the chosen files one after
  another. Each becomes its own submission, with the same checks as any
  form: allowed types, the size limit, the exact SHA-256 and its own run of
  the approved workflow. Each counts against **Most submissions**, so for a
  file request that is the most files.
- **Checked before anything is sent.** If any chosen file has a type or
  size the form does not take, the page names it and sends nothing. A
  passcode form asks for its passcode once for the whole batch.
- **Stopping halfway is safe.** If a later file is refused (for example
  `form_full`), the page says which files already arrived. Sending the same
  files again is safe: each file keeps its own operation key, so files
  already sent return their original receipts and nothing is stored twice.
- **Receipts.** When every file has arrived, the page lists each file's
  name, size, SHA-256, submission number and review state. Keep the page
  as proof of exactly what was sent.

A form with questions still takes exactly one file per submission, with
its answers.

## Where to do it

**Browser.** The **Forms** tab has a form builder, your forms with their
status and counts, and each form's submissions with **Start workflow** for a
stored submission whose run has not started, **Download all as CSV** and
**Close**. In the builder, **Choose the inbox from Files** browses folders
and fills **Inbox folder**, and **Choose the workflow** lists the approved
workflows your account may start (not those that read from a source of
their own, which cannot take a submitted file) and checks the one chosen at
once; typing a folder or workflow ID still works. The link opens a page with no sign-in that shows the questions,
marks each answer that needs attention, and shows a receipt.

**HTTPS API** (see [api.md](api.md) and `docs/api/forms.openapi.json`):

| Route | Who |
| --- | --- |
| `GET /v1/tenants/{tenant}/partners/{partner}/forms` | the owner |
| `POST …/forms` | the owner; `Idempotency-Key` required |
| `GET …/forms/{form}` | the owner (with the 50 most recent submissions) |
| `POST …/forms/{form}/close` | the owner; `Idempotency-Key` required |
| `GET …/forms/{form}/submissions?after=&limit=` | the owner; pages of 1 to 500 in order |
| `GET …/forms/{form}/submissions/export` | the owner; CSV |
| `POST …/forms/{form}/submissions/{submission}/start` | the owner |
| `POST /v1/shared/{tenant}/{partner}/forms/{form}/view` | the submitter, with `{"secret"}` |
| `POST /v1/shared/{tenant}/{partner}/forms/{form}/submissions` | the submitter, with `{"secret","key","answers","file_name","file_size","file_sha256"}` |
| `PUT /v1/shared/{tenant}/{partner}/forms/{form}/submissions/{submission}/file` | the submitter, with the secret in `X-Freightctl-Form-Secret` and the raw bytes |
| `GET …/file`, `PATCH …/file`, `POST …/file/complete` | the submitter, with the same header: [the file in pieces](#large-files-and-unsteady-lines) |

The submitter routes ignore any session cookie. A submission request is at
most 32 KiB. Submitters get at most 6 of the server's 8
[turns](api.md#how-many-requests-at-once), and at most 4 of their files are
being stored at once (`form_capacity_busy` after 5 seconds without a turn,
retry after 5 more). A file that is still arriving holds no turn, so slow
submitters, however many, hold up neither each other nor anyone else.

**CLI**, with the same store and workflow calls and database checks:

```bash
freightctl form-publish -request-file form.json -idempotency-key f1 -output .private/supplier-form.json
```

```bash
freightctl form-export -form-id <form> -output .private/supplier-submissions.csv
```

`form-publish` writes the form and its link secret to a new protected file
and prints only the form. `form-list`, `form-status`, `form-close`
(`-idempotency-key`), `form-start` (`-submission-id`) and `form-export`
complete the set. Submitters use the link over HTTPS; they have no database
access.

## The CSV export

One row per submission, in order, with the submission's number, ID, state,
times, file name, size, SHA-256, stored file ID and run ID, then one column
per question (named by its ID). A spreadsheet runs a cell that starts with
`=`, `+`, `-`, `@`, tab or carriage return as a formula, so such values get a
leading apostrophe and show as text. Plain numbers such as `-12.50` are left
as they are. The export is read 200 submissions at a time. A complete export
ends with a row `# end,<count>` padded to full width; if that row is missing,
the download was cut short.

## Refusals

| Code | HTTP | What to do |
| --- | --- | --- |
| `invalid_form_command` | 400 | fix the title, questions, inbox, file types, lifetime or limit |
| `form_answers_invalid` | 400 | fix the answers: a required one is missing, or one has the wrong type or shape |
| `form_file_invalid` | 400 | choose a file with an allowed extension and size; send exactly the declared length |
| `form_not_found` | 404 | check the whole link was copied |
| `form_passcode_rejected` | 401 | type the passcode you were sent separately; each wrong one counts |
| `form_locked` | 429 | five wrong passcodes in a row: wait up to 15 minutes, then type it again |
| `form_submission_not_found` | 404 | check the submission ID |
| `form_workflow_not_approved` | 409 | approve that workflow version first; it must be yours |
| `form_submission_conflict` | 409 | that key was used for other answers or another file; start a new submission |
| `form_submission_state` | 409 | the step does not fit: bytes after the 24-hour window, or a start before the bytes arrived |
| `form_submission_held` | 409 | intake checks still hold the file: run them and release it, and the workflow starts by itself |
| `form_not_ready` | 409 | freightctl has not yet confirmed the form's email was sent; try again in a minute |
| `form_mail_unavailable` | 409 | this server does not email links; leave the address empty and send the link yourself |
| `form_mail_recipient_not_allowed` | 403 | email only the listed domains, or send the link yourself |
| `form_mail_failed` | 502 | the relay refused the email or did not answer, so the form was closed; publish a new one |
| `form_closed` | 410 | closed or expired; ask the owner for a new link |
| `form_full` | 410 | every submission is used; ask the owner |
| `form_unavailable` | 410 | the owner's credential or access changed; ask the owner |
| `revision_conflict` | 409 | a piece does not begin where the file ends so far; ask with `GET …/file` and go on from there |
| `upload_lanes_busy` | 503 | eight pieces of this file are on their way already; wait a second |
| `integrity_mismatch` | 422 | the bytes do not match the declared fingerprint; choose the file again |
| `form_capacity_busy` | 503 | wait 5 seconds and retry |

## How the database enforces it

Migration 92 adds `secure_forms`, `secure_form_submissions` and
`secure_form_commands`, each with `tenant_id`, forced row-level security and
non-owner runtime grants. Only the owner's columns that may change are
granted for update; answers, the file declaration, the inbox, the workflow
and the link fingerprint cannot be rewritten. Each step needs its exact event
in the same transaction:

- `SecureFormChanged` with `publish`, `submit`, `close` or `fail` (a wrong
  passcode, migration 182: counted once, the fifth in a row sets a lock of
  at most 15 minutes, nothing is counted while it holds, a submission is
  refused while it holds and clears the count; the passcode's digest is fixed
  at publishing and the runtime role cannot write it). Publishing checks
  the owner's credential is current, unrevoked and unexpired at `/` with
  `read`, `write` and `workflow_execute`, that the inbox exists, and that the
  workflow version is approved and the owner's. A submission is inserted only
  with the form's `submit` change that counts it.
- `SecureFormSubmissionAccepted` only for a stored file with exactly the
  declared SHA-256 and size, within 24 hours of receipt, while the form is
  open. The file is at a path inside the inbox, or (migration 193) an
  unreleased intake check of the owner holds it with exactly that path
  reserved.
- `SecureFormSubmissionStarted` only for a workflow run of the form's owner,
  workflow version and hash on that exact file, and never while a check
  still holds it.

A file in pieces uses an ordinary [resumable upload](protocols/resumable-uploads.md)
of the form's owner. Migration 196 ties it to its submission: PostgreSQL takes
such a ticket only for a submission of that owner that still waits, for
exactly the declared size and SHA-256, and never two open ones for the same
submission.

Deletes are refused. A submitter can read a form only through the link
fingerprint, and only as the owner whose live credential it names.

Migration 187 adds `secure_form_mails`: one attempt per form, visible only
under the owner's own credential.

- **Starting:** an attempt starts only with the form's own `publish`
  (revision 1, no submissions, within a minute) and its exact
  `SecureFormMailStarted` event.
- **Settling:** it settles once, with a `SecureFormMailSettled` event:
  - `sent` needs a `250` reply.
  - `recalled` needs the form already closed.
- **Refusals:** while an attempt is not `sent`, PostgreSQL refuses the
  form's `submit` and `fail` changes, even when they carry their exact
  events. Deletes are refused, and neither event can exist without its row.

## Evidence and limits

- File requests: `TestFormFileRequestNativeBrowser` (`sharebrowser`) runs
  in real browsers:
  - The owner publishes a form with no questions and room for three.
  - A submitter's choice that includes a `.txt` file is refused before
    anything is sent.
  - Four CSV files are dropped onto the page (built from the same bytes
    as the files on disk), and the page lists them. Three arrive and the
    page names them; the fourth meets `form_full`.
  - Sending the same three again, chosen this time, shows the same three
    receipts and submission numbers.
  - PostgreSQL holds exactly three submissions, each the exact bytes
    chosen.

- `TestSecureFormsValidateAcceptStartAndDatabaseRefusals` runs on real
  PostgreSQL. It covers invalid publishing, a stale workflow hash, a missing
  inbox, a reader without permissions, replay and conflict, every answer type
  and invalid file, wrong length and wrong bytes, the limit, close, and raw
  SQL forgeries beside valid controls, and an owner whose permissions change.
- Held files, all on real PostgreSQL and storage:
  - `TestFormSubmissionsWaitForTheirChecks` takes a good and a broken file
    through hold, check and release: receipts for both, one run for the good
    one at its release, none ever for the broken one.
  - `TestFormSubmissionsSurviveCrashesAroundARelease` stops between the steps
    and lets a retry, the owner or a simultaneous release finish; there is
    always exactly one run.
  - `TestAFormFileIsStoredWithItsSubmissionOrNotAtAll` makes the last step
    fail: no file, path, check or receipt stays behind, and the same request
    then succeeds. Two simultaneous requests make one file, and a closed form
    does not even ask for the bytes.
  - `TestAStrandedFormSubmissionIsFinishedByARetry`: servers before migration
    193 stored the file first and recorded the submission after it. One that
    stopped in between left a submission that refused every retry; a retry
    now finishes it without sending the bytes again.
  - `TestPostgreSQLRefusesForgedHeldSubmissions` writes acceptances and a
    start by hand, with their exact events: another place than the reserved
    one, a place outside the inbox, no place at all, and a start while the
    file is held are refused beside valid controls.
  - `TestFormFilesPassIntakeChecksOverHTTPS` has stock `curl` send the files,
    and `TestFormChecksNativeBrowser` (`sharebrowser`) shows both people's
    screens in a real browser, from the receipt to the start.
- Files in pieces, all on real PostgreSQL and storage:
  - `TestAFormFileContinuesWhereItStopped`: two first pieces at once, a lost
    answer, a piece too far ahead, too large or too small, and an end that
    comes too early; then the exact file and one run, with no piece left over.
  - `TestAFormFileInPiecesMustBeTheDeclaredOne`: wrong bytes four times, then
    the whole file at once; five beginnings are the end.
  - `TestAFormWaitsADayForItsFile`: 23 hours are fine and 24 are over,
    whichever way the file comes, also where new files are held for checks.
  - `TestPostgreSQLRefusesForgedFormTickets` writes tickets by hand.
  - `TestFormFileInPiecesWithStockCurl` uses stock `curl` over HTTPS.
  - `TestFormUploadNativeBrowser` (`sharebrowser`) sends 24 MiB in a real
    browser, cuts the line, closes the page in the middle, opens the link
    again and finishes. Nothing that had arrived is sent twice.
- `TestFormLimitsFollowTheServersLargestFile` (server limit 8 MiB): publishing
  16 MiB is refused, a 16 MiB form written through the store shows 8 MiB on its
  page, and a declared 8 MiB + 1 byte file is refused with 413 before it is
  recorded, while a small one is received.
- `TestSecureFormsOverHTTPSWithStockCurl` has stock `curl` read the form,
  submit, have tampered and short bytes refused, upload, retry and be refused
  after close; the owner pages, exports and restarts.
- `TestFormCLIPublishesExportsStartsAndClosesWithSecretsOffStdout` runs the
  owner CLI; a passcode form's passcode goes only to the protected output
  file.
- `TestSecureFormPasscodeCountsLocksAndDatabaseRefusals` (real PostgreSQL)
  shows the passcode once, counts missing and wrong passcodes, accepts the
  right one in lower case and clears the count, locks on the fifth wrong one
  in a row (even the right passcode is refused, and wrong ones are not
  counted, while it holds), and accepts the right one after the lock. Raw SQL
  rows are refused beside valid controls: a submission while locked, a lock
  lifted early, a lock before the fifth failure, a count that skips, a lock
  longer than 15 minutes, a changed passcode (the runtime role cannot write
  it) and a failure counted on a form without a passcode.
  `TestSecureFormPasscodeOverHTTPSWithStockCurl` does the same with stock
  curl over HTTPS, and the owner's view shows the count and the lock.
- The `sharebrowser` build tag runs
  `TestFormNativeBrowserPublishesSubmitsStartsExportsAndCloses`. A real
  sandboxed Chromium-family browser drives two profiles: the owner builds and
  publishes a form that asks for a passcode, the submitter has a wrong
  answer and then a wrong passcode refused, then sends
  answers and a file whose fingerprint the receipt shows; the owner sees the
  run start, downloads the CSV natively and closes the form, and the link
  stops working. The owner chooses the inbox from Files and the workflow
  from the approved list, typing neither. Four axe checks pass, and the database event history must
  match the screens.

- Emailed links: `TestMailedFormsStayShutUntilTheRelayTakesTheEmail` (real
  PostgreSQL) keeps a passcode form shut while its email is unconfirmed:
  - No questions are shown, and no submission or passcode is judged or
    counted.
  - Raw SQL submission and failure rows carrying their exact events are
    refused, and the same rows pass once the email is sent.
  - A recall before the form is closed is refused, as are a second
    settlement and an attempt added after publishing.
  - A refused email closes the form, and the owner's list shows each
    state.

  `TestSecureFormsMailedThroughAStockRelay` (`integration securemailpeer`)
  mails through stock nginx and a Python standard-library SMTP server:
  - The link from the email opens the form, and the email holds no
    passcode.
  - A replay sends no second email.
  - A `550` closes the form.
  - When the relay keeps the email but loses its reply, the form is
    closed too, and that delivered link answers `form_closed`.

  `TestFormMailNativeBrowser` (`sharebrowser securemailpeer`) runs in real
  browsers:
  - The owner emails the link from the panel; an outside address keeps
    **Publish form** off.
  - A fresh browser opens the emailed link, types the passcode and sends a
    file that starts the workflow.

Not yet done:

- a sign-in on top of the link (a guest account or SSO);
- files larger than the server stores (at most 1 GiB), and chunked uploads
  that survive a lost connection (each file is one request, which the server
  bounds at 90 seconds);
- more than one file in a single submission (a file request sends each file
  as its own submission), or resumable uploads;
- runs on native Linux and Windows browsers, owed by CI;
- a side-by-side comparison with a licensed MOVEit Transfer installation.
