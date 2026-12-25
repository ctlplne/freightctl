# Guest packages

A guest package gives someone without a freightctl account a fixed set of
exact file versions, and only after a colleague approves that exact set.
Think of a sealed box with a list taped to the lid. The sender packs 1 to 32
files and writes who the box is for. Then they name a colleague, the
approver, who must read the list and sign it. Until the approver signs, the
box stays shut, even for someone holding the key. Once it is signed, the
recipient can open this box and nothing else: no folders, no other boxes, no
other links.

[Share links](shares.md) are the one-file version without an approver. A
package uses the same locker mechanics: a link secret in the URL fragment, a
separate passcode, an expiry, a download limit, a five-failure lock and
recall. It adds the approval step and a list of up to 32 files.

## What a package is bound to

- **An exact list:** each member is a file ID with its SHA-256, size and the
  name the recipient saves it as. Names are unique within the package, so two
  downloads cannot overwrite each other. The list's fingerprint (the
  *manifest SHA-256*) covers the package ID, the sender, the approver, the
  recipient, the per-file download limit, the expiry, the member count and
  every member line. PostgreSQL recomputes it from the member rows when the
  approver approves. A package whose recorded fingerprint, member count or
  byte total does not match its rows cannot be approved.
- **The sender's authority:** the sender needs `read` and `deliver` and must
  be able to read every file now. As with share links, rotating or revoking
  the sender's credential, or changing its authority, closes the package
  (`share_unavailable`). The [link rule](link-grace.md) counts for packages
  too.
- **The approver's authority:** the approver must be a different account with
  `read`, `inspect` and `workflow_approve` at the partner root, and must be
  able to read every file. The package records the approver's authority
  revision when it is proposed. If the approver's credential or policy
  changes, the package can no longer be approved. If it was already approved,
  it stops opening, and a download in progress stops at its next 256 KiB
  read. An approval never outlives the approver's own authority.
- **Limits:** expiry from 5 minutes to 30 days, counted from the proposal.
  Each file can be downloaded 1 to 20 times. At most 200 open packages per
  sender. Five wrong passcodes lock the package.

Approving a package is a disclosure decision, not a delivery. It lets anyone
holding the link and passcode download those files until the package closes.
It grants no account, no folder listing, no forwarding and no authority to
run anything.

## Two approvers

A partner can require two different approvers for every package, like a
vault that opens only with two keys held by two people. An account manager
(`admin` and `accounts_manage` at the partner root) sets the partner's
**approval rule**: one approver (the default) or two. Each change is a new
revision, names the revision it replaces, and is an immutable
`PackageApprovalPolicyChanged` event.

Under the two-approver rule a sender names two different colleagues, neither
of them the sender, each meeting the approver rules above. The first to
approve the exact list signs it; the package stays `awaiting_approval` and
the link stays shut. Only the other approver's approval of the same list
opens it. Either may reject it while it waits, including the one who signed
first. Both approvers' authority is checked at every retrieval, so a change
to either closes the package. A sender may also name a second approver under
the one-approver rule; then both must approve too.

The rule is read again at every approval and every download, not only at
proposal: once a partner needs two approvers, a package that names one can
no longer be approved or opened (`package_approval_rule_changed`), because an
approval never counts for less than the rule in force demands. A package
with two approvers stays valid if the rule later drops back to one, and a
one-approver package opens again then.

## The lifecycle

| State | How it gets there | Recipient sees |
| --- | --- | --- |
| `pending` (`awaiting_approval`) | the sender proposes | `409 package_awaiting_approval` |
| `active` (`available`, `expired`, `used_up`) | the named approver approves the exact manifest (with two approvers, the second of them) | the list, then each file |
| `rejected` | the named approver rejects | `410 package_rejected` |
| `locked` | five wrong passcodes | `410 share_locked` |
| `recalled` | the sender recalls (pending, active or locked) | `410 share_recalled` |

Only the named approvers can approve or reject, each once. Only the sender
can recall. The database enforces both: each change needs an exact
`FilePackageChanged` event written in the same transaction by the account
allowed to make it.

## The mechanism

- **Link:** `https://HOST/#package=TENANT/PARTNER/PACKAGE/SECRET`, with the
  same 256-bit secret and 10-character passcode as share links. The recipient
  page removes the fragment from the address bar and history at once.
- **Three recipient routes** under `/v1/shared/{tenant}/{partner}/packages/{package}`:
  1. `POST .../contents` with `{"secret":"...","passcode":"..."}` returns
     this package's list: names, sizes, SHA-256 and downloads left for each
     file. It uses no download. A wrong passcode counts towards the lock.
  2. `POST .../retrievals` with `{"secret":"...","passcode":"...","member":N}`
     uses one download of file `N` and returns a 60-second single-use ticket
     and a path-scoped `HttpOnly`, `Secure`, `SameSite=Strict` cookie.
  3. `GET .../retrievals/{retrieval}` with the `X-Freightctl-Share-Secret`
     header or that cookie streams the verified file as an attachment, with
     `Accept-Ranges: bytes` and a strong `ETag` (the quoted SHA-256).
- **Use GET to download.** A headers-only probe (`HEAD`) gets `405` with
  `Allow: GET`. The ticket stays usable. A probe sends no file bytes and
  cannot count as a completed download.
- **Resume a cut download:** like picking a book up at the page you stopped
  on rather than borrowing it again. If the connection breaks, send the same
  retrieval URL with the link secret and `Range: bytes=N-` (what
  `curl -C -` sends), where `N` is no later than the bytes already sent; the
  answer is `206 Partial Content` with `Content-Range`. It is the same
  download: no passcode, and the file's download count does not change, so a
  large file over a slow link no longer uses up the recipient's downloads
  one cut at a time. A retrieval resumes at most 8 times, only while the
  package is active, unexpired and still approved by current approvers under
  the rule in force, and streams at most the file's size plus half of it (at
  most 256 MiB) across all its attempts, so one retrieval never becomes a
  stream of copies. If you send `If-Range`, give exactly
  one strong ETag from the original response. A different or repeated tag
  returns `416 share_range_not_satisfiable` without spending the ticket or a
  resume. Check the saved file's identity before continuing.
  A browser download manager can make the same range request itself after a
  connection cut. The first GET replaces its one-minute secret cookie with
  an encrypted, five-minute continuation cookie bound to this exact
  retrieval URL. The continuation works only with a byte range. A server
  restart ends it; a client holding the original link secret may still
  resume with the header while the package and retrieval remain eligible.
  These are the same rules as
  [share links](shares.md) (migration 190 for packages).
- **Every attempt is recorded** per file: admitted, started, then `completed`
  (every byte written) or `interrupted`, with the byte count; a resumed one
  also shows `resumes` and `bytes_total` (every byte streamed, resent bytes
  counted again). Completed is not received.
- **Enforced in the database:** migration 90 adds `file_packages`,
  `file_package_members`, `file_package_retrievals` and
  `file_package_commands` (99 tables, 98 with forced row security). Members
  are written once, at proposal, and never change. A retrieval must name the
  member its package change counted. It is numbered after that member's
  earlier attempts and never past the per-file limit. It may start only
  within 60 seconds, while the package is active, unexpired and its approver
  is still current. A recipient can read a package row only by presenting
  its secret digest; the sender and the approver see only their own packages.
- **Bounded:** package and share recipients share the
  [6 turns for people without an account](api.md#how-many-requests-at-once)
  (`503 share_capacity_busy`); a slow download holds none while it is being
  sent. Proposals are at most 16 KiB.

## In the browser

Sender: start from a file's row in **Files** with **Guest package**, which
opens **Guest packages** with that file already chosen, or open **Guest
packages** directly. Fill in **Recipient** and pick the approver under
**Choose an approver**: it lists, by their account labels, the colleagues
who could approve (another current account at the partner root with `read`,
`inspect` and `workflow_approve`, never you), like choosing a name from the
office directory instead of reading out a staff number. Picking one fills in
**Approver account ID**; typing an ID still works, and the list says when it
shows only the first 200. The server checks the approver again, including
that they can read every file, when the package is proposed. Each
file is chosen with **Choose file N from Files**: browse the folders and
pick the file, like pointing at a box on the shelf instead of reading out
its serial number. That fills in its ID, and its own name as the **saves
as** name, which you may change. (Typing a **File ID** still works.) **Add a
file** adds another. Choose **Expires after** and **Downloads allowed per
file**, then **Propose package**. Choosing only fills in the form; the
server checks each file again when the package is proposed. Copy the link
and passcode at once; they are shown only once. They work only after
approval. Under the two-approver rule the panel says so, and the form also
has **Choose a second approver** (which never offers the first) and
**Second approver account ID**.

Account manager: **Guest packages** has **Package approval rule**. Choose
**One approver** or **Two different approvers** and **Save approval rule**;
the form shows the rule's revision.

Approver: open **Guest packages** and choose **Review** on a package waiting
for you. Check each file's name, size and SHA-256, the recipient and the
limits. Then choose **Approve this exact list** or **Reject**. If the package
changed since you opened it, approval is refused with
`package_manifest_changed`. Open it again. For a two-approver package the
details say so; after you approve, the list shows *you approved; waiting for
the other approver*, **Approve** is gone, and **Reject** stays until the
other approver decides.

Recipient: open the link, type the passcode and choose **Open package**. The
page lists this package's files. **Download** saves each one as an ordinary
browser download and shows how many downloads are left.

## With curl (no browser)

Keep the secret and passcode in protected files, never on the command line:

```bash
umask 077 && printf '{"secret":"%s","passcode":"%s"}' "$SECRET" "$PASSCODE" > .private/package.json
```

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @.private/package.json https://HOST/v1/shared/TENANT/PARTNER/packages/PACKAGE/contents
```

```bash
umask 077 && printf '{"secret":"%s","passcode":"%s","member":1}' "$SECRET" "$PASSCODE" > .private/member1.json
```

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @.private/member1.json https://HOST/v1/shared/TENANT/PARTNER/packages/PACKAGE/retrievals
```

Then fetch the `download` path from that response within 60 seconds:

```bash
curl --fail-with-body -sS -OJ -H @.private/share-secret.header https://HOST/v1/shared/TENANT/PARTNER/packages/PACKAGE/retrievals/RETRIEVAL
```

## Sender and approver CLI and API

| Command | Who | What it does |
| --- | --- | --- |
| `package-create -request-file R.json -idempotency-key KEY -output NEW.json` | sender | Proposes a package; the secret and passcode go only to the new private output file |
| `package-list` | either | Packages you sent or must approve, with `role` |
| `package-status -package-id ID` | either | One package with its exact list and every download attempt |
| `package-approve -package-id ID -request-file D.json -idempotency-key KEY` | approver | Approves the manifest named in `D.json` |
| `package-reject -package-id ID -request-file D.json -idempotency-key KEY` | approver | Rejects it |
| `package-recall -package-id ID -idempotency-key KEY` | sender | Closes the package for good |
| `package-approval-rule` | anyone in the partner | The approval rule in force: `{"revision":N,"approvers":1}` or `2` |
| `package-approval-rule-set -request-file A.json -idempotency-key KEY` | account manager | Sets the rule from `{"expected_revision":N,"approvers":2}` |

`R.json` is `{"recipient":"Acme receiving desk","reviewer_id":"APPROVER",
"expires_in_seconds":86400,"max_downloads":2,"files":[{"file_id":"...",
"file_name":"invoices.csv"}]}`; add `"second_reviewer_id":"APPROVER2"` under
the two-approver rule. `D.json` is
`{"manifest_sha256":"..."}`, copied from `package-status`. The HTTPS routes
are `POST/GET .../packages`, `GET .../packages/approvers` (the possible
approvers for a sender, at most 200 by label, with `truncated`),
`GET`/`POST .../packages/approval-rule`, `GET .../packages/{package}` and
`POST .../packages/{package}/approve|reject|recall`, under
`/v1/tenants/{tenant}/partners/{partner}`. The contract is
[packages.openapi.json](api/packages.openapi.json). Every command needs an
`Idempotency-Key`. A replayed proposal returns the package but not its
secrets, because they are never stored.

Package-only refusals:

| Code | HTTP | Meaning |
| --- | --- | --- |
| `invalid_package_command` | 400 | a field is missing, a name repeats, or a limit is out of range |
| `package_not_found` | 404 | wrong link, or not a package you sent or must approve |
| `package_awaiting_approval` | 409 | the approver has not approved yet |
| `package_already_decided` | 409 | it was already approved, rejected or recalled |
| `package_manifest_changed` | 409 | the approval names a different list; review it again |
| `package_reviewer_not_eligible` | 422 | the named approver lacks the permissions, is you, or cannot read every file |
| `package_rejected` | 410 | the approver rejected it; ask for a new package |
| `package_second_approver_required` | 409 | the partner's rule needs two different approvers; name a second |
| `package_awaiting_other_approver` | 409 | you already approved; it opens when the other approver approves |
| `package_approval_rule_changed` | 409 | the rule now needs more approvers than this package names; it can no longer be approved or opened |
| `invalid_package_approval_rule` | 400 | the rule takes 1 or 2 approvers |
| `share_range_not_satisfiable` | 416 | this download cannot resume from that byte (beyond what was sent, past its 8 resumes or byte allowance, a non-zero byte on a fresh ticket, or another file's `If-Range`); enter the passcode again |

Setting the rule also answers `403 permission_denied` (not an account
manager) and `409 revision_conflict` (it changed since you read it).

The share-link codes (`share_expired`, `share_used_up`, `share_locked`,
`share_recalled`, `share_passcode_rejected`, `share_ticket_expired`,
`share_unavailable`, `share_capacity_busy`) mean the same here.

## freightctl emails the link

With the same `--link-mail-config` as for
[emailed share links](shares.md#freightctl-emails-the-link), the sender can
have freightctl email the package link: **Email the link to (optional)** on
the **Propose a guest package** form, or `"mail_to"` over HTTPS.

- Only addresses in the configured domains are accepted; anything else
  proposes nothing (`403 package_mail_recipient_not_allowed`), and a server
  without the configuration refuses it (`409 package_mail_unavailable`).
- The email lists every file's name, size and SHA-256 and carries the link.
  It says the files open once a colleague of the sender approves them, so a
  recipient who opens the link early sees that the package is waiting. It
  never contains the passcode.
- The package and its "sending" email attempt are written together
  (`FilePackageMailStarted`). Even after approval, the package cannot be
  opened, not even to try a passcode, until the relay answers `250` (`409
  package_not_ready`), and PostgreSQL refuses a retrieval too.
- On a refusal or no answer the package is recalled first and the attempt
  recorded as `recalled` (`relay_refused` or `relay_unavailable`); the
  sender gets `502 package_mail_failed` and proposes again. Only the sender
  sees the email state; the approver reviews the list as before.

## Evidence and limits

- Emailed packages: `TestMailedPackagesStayShutUntilTheRelayTakesTheEmail`
  (real PostgreSQL) keeps an approved package shut while its email is
  unconfirmed. PostgreSQL itself refuses an otherwise valid retrieval row,
  with its exact event, until the email is sent, and accepts the same row
  afterwards. An attempt settles once, and recalls before a failed email
  settles; `TestGuestPackagesMailedThroughAStockRelay`
  (`integration securemailpeer`) mails through stock nginx and a Python
  standard-library SMTP server: awaiting approval before, contents after,
  no second email on replay, and a `550` recalls the package;
  `TestPackageMailNativeBrowser` (`sharebrowser securemailpeer`) has the
  sender email the link from the form, the approver approve in their own
  browser, and a fresh browser download the exact bytes from the emailed
  link.

- `TestGuestPackagesApproveRetrieveConfineAndDatabaseRefusals` runs on real
  PostgreSQL. It covers 12 invalid inputs with one defect each and three
  ineligible approvers. It shows a package does not open before approval, and
  that the sender and an unnamed approver cannot approve. It checks stale
  manifests, per-file limits, and that one package's secret cannot open
  another (nor a share link a package). It also covers rejection, and an
  approver whose authority changes mid-download or before a ticket starts.
  Raw SQL forgeries that carry an exact event but break one rule each sit
  beside valid controls.
- `TestGuestPackagesOverHTTPSWithStockCurl` has stock `curl` list the package
  and save each file with `-OJ`, getting the exact bytes and names.
- Resume: `TestPackageDownloadResumesWithStockCurl` cuts a 24 MiB member's
  download by stock curl's time limit and resumes it with `curl -C -`:
  `206`, the exact file, one download used on a package that allowed one.
  On a second package, resumes from beyond the bytes sent, from the start
  (past the allowance) and naming another file in `If-Range` are refused
  (`416`) before a resume from where curl stopped completes.
  `TestPackageRetrievalResumesWithinItsAllowanceAndDatabaseRefusals` checks
  the rules on real PostgreSQL, and raw SQL resume and finish rows that break
  them (beyond the bytes sent, past the allowance, an event naming another
  offset, a skipped resume count, a prefix that does not follow, completed
  short of the end, a shorter prefix, more bytes than remain, and a resume
  after an approver's authority changed) are refused beside valid controls.
- `TestPackageCLIProposesApprovesRecallsAndKeepsSecretsOffStdout` runs the
  sender and approver CLI as two accounts.
- The `sharebrowser` build tag runs
  `TestPackageNativeBrowserProposesApprovesDownloadsAndRecalls`. A real
  sandboxed Chromium-family browser drives three separate profiles: sender,
  approver and recipient. The sender starts the package from the first
  file's row in Files and chooses the second with the picker, typing no file
  ID; an axe check covers the open picker. The approver is picked by name
  from **Choose an approver**, which never offers the sender, and the ID box
  fills itself. `TestGuestPackagesApproveRetrieveConfineAndDatabaseRefusals`
  checks the list follows the proposal's rule (eligible colleagues by label;
  never the sender or an account without `workflow_approve`) and refuses an
  account that cannot send. The same browser walk then has an account
  manager set the two-approver rule, the sender pick two approvers by name
  (the second list never offers the first), the first approver approve and
  see that it waits for the other, the recipient be turned away, the second
  approver approve, and the recipient download the exact bytes.
- `TestPackageNativeBrowserResumesAfterCut` closes the first 3 MiB member's
  HTTPS response after 1 MiB. The native browser requests the rest with
  `Range` and `If-Range`, saves the original SHA-256, and PostgreSQL records
  one completed retrieval with one resume and no second download used.
- Two approvers: `TestGuestPackagesWithTwoApprovers` (real PostgreSQL) covers
  the rule (account managers only, the revision reviewed, replays, a reused
  key with another meaning), proposals that must name two different
  approvers, the first approval leaving the package shut, a repeated
  approval refused, either approver rejecting, a one-approver package that
  can neither be approved nor opened under the two-approver rule and opens
  again when the rule drops to one, a second approver named voluntarily, and
  a change to the second approver's authority closing the package. Raw SQL
  forgeries refused by PostgreSQL: one approval opening a two-approver
  package, a first approval signed in the other approver's name, the first
  approver opening it alone, the second approver rewriting who signed first,
  a second approver changed after proposal, a one-approver package written
  under the two-approver rule, and a rule written by a sender, rewritten in
  place or skipping a revision. `TestPackageTwoApproverRuleOverHTTPS` walks
  the same rule over HTTPS against the contract, with stock `curl` as the
  recipient, and the CLI test sets it from a request file.

Not yet done:

- recipient identity beyond the passcode (guest accounts, SSO);
- a partner policy that makes approval optional, or requires more than two
  approvers;
- runs on native Linux and Windows browsers, owed by CI;
- a side-by-side comparison with a licensed MOVEit Transfer Ad Hoc
  installation.
