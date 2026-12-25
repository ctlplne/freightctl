# Guest accounts

A guest account is a temporary freightctl account for someone outside your
company. Think of a visitor badge. An account manager decides which rooms a
colleague may hand out badges for (the *delegation*). The colleague, the
*inviter*, writes a badge for one room, with what the visitor may do there
and when the badge stops working. The visitor collects the badge once, with
a link and a separate passcode, and from then on signs in like anyone else.
The badge never opens any other room, and the inviter or an account manager
can take it back at any time.

People can also ask you for a guest account themselves through a
[sign-up form](guest-sign-up.md): you approve or decline each request, and an
approved person collects their credential the same way an invited guest does.

[Share links](shares.md) and [guest packages](packages.md) hand someone a
fixed set of files with no account. A guest account is for an ongoing
exchange: the guest can come back, list a folder, download and upload, with
their own credential and their own audit trail.

## The three roles

| Role | Who | What they can do |
| --- | --- | --- |
| Account manager | an account with `admin` and `accounts_manage` at the partner root | delegate folders to an inviter, change or withdraw a delegation, see and revoke every guest |
| Inviter | a regular account (not a guest) holding an active delegation | invite guests into delegated folders, re-invite pending guests, send a recovery invitation to active guests, revoke their own guests |
| Guest | the person outside | sign in with their own credential; reach one folder with the permissions they were given, until it expires |

## What a guest is bound to

- **One folder:** the guest's root is a delegated folder or a folder inside
  one. It must exist when the guest is invited. The guest sees it as `/`, so
  paths outside it do not exist for them. Like any account, folder modes
  still apply inside it: to let a guest upload, the folder must allow its
  group to write (for example mode `0770`).
- **At most `list`, `read` and `write`:** never `delete`, `deliver`, `admin`,
  `accounts_manage` or any workflow permission. They are also capped by the
  delegation and by the inviter's own permissions.
- **An expiry:** 1 hour to 30 days, and no longer than the delegation's
  `max_days`. The expiry is fixed when the guest is invited.
- **The inviter's authority, every time:** PostgreSQL checks the guest at
  each sign-in, each API call, each SFTP or FTPS session and each browser
  session. Every one of these must hold:
  - the guest is active and unexpired and has a credential;
  - the delegation is active and still covers the folder and permissions;
  - the inviter is unrevoked and unexpired, still reaches the folder, and
    still holds those permissions.

  If any of these stops being true, the guest is *suspended* at once. If it
  becomes true again (for example, the manager grants the delegation again),
  the guest resumes. Nothing is deleted.
- **Limits:** at most 8 folders per delegation and 50 open guests per
  inviter (the manager sets a lower `max_guests` if they want). Invitations
  last 5 minutes to 7 days and never outlive the account.

A guest cannot invite guests, hold a delegation or forward anything they
received. Being a guest grants no authority to run anything.

## The invitation

Inviting a guest creates the account in state `invited` and issues an
invitation. The invitation is a single-use locker key in two halves:

- a **link** whose fragment (`#invite=<tenant>/<partner>/<invitation>/<secret>`)
  holds a 256-bit secret. Browsers never send the fragment to a server, and
  the invitation page removes it from the address bar and history at once;
- a **passcode** of ten Crockford base32 characters, like `K7M2Q-9XRTB`.

Send them by different routes, for example the link by email and the
passcode by phone. freightctl stores only SHA-256 fingerprints of both, so
neither can be shown again. Five wrong passcodes lock the invitation.

When the guest opens the link and enters the passcode, freightctl creates
their credential: 64 hex digits from 256 random bits, made in a protected
buffer behind `internal/crypto`. It is shown once, as a file to save.
PostgreSQL stores only its fingerprint, in an insert-only credential journal
(`issue`, `rotate`, `revoke`). The guest then signs in with the tenant ID,
the partner ID and that file, exactly like any account.

The invitation is also bound to the inviter's credential and authority at
the moment it was issued. If the inviter's credential is rotated or their
authority changes, unused invitations stop working (`invitation_unavailable`),
but guests who already signed up keep working while the delegation still
covers them. An inviter who signs in through an identity provider is
unexpired for minutes at a time only. The partner's [link
rule](link-grace.md) keeps their invitations and guests working for some days
after each sign-in.

## freightctl emails the invitation

When `serve` has the same `--link-mail-config` as for
[emailed share links](shares.md#freightctl-emails-the-link), the inviter can
have freightctl email the invitation link. The **Invite a guest** form shows
**Email the invitation to (optional)** with the allowed domains. **Re-invite**
for a pending guest and **Recover** for an active one open a panel with
**Email the new invitation to (optional)**; the submit button issues a
replacement. Over HTTPS, add `"mail_to"` to the invite, re-invite or recover request.

- Only addresses in the configured domains are accepted; anything else is
  refused before anyone is invited (`403
  invitation_mail_recipient_not_allowed`), and a server without the
  configuration refuses it (`409 invitation_mail_unavailable`).
- The invitation and its "sending" email attempt are written together
  (`GuestInvitationMailStarted`). Until the relay answers `250`, the
  invitation cannot be accepted, not even to try a passcode (`409
  invitation_not_ready`), and PostgreSQL refuses a redemption too.
- On `250` the attempt becomes `sent` and the guest can accept it. On a
  refusal or no answer the invitation is withdrawn in the same transaction
  (`relay_refused` or `relay_unavailable`) and the inviter gets `502
  invitation_mail_failed`. A new guest whose first invitation failed is
  revoked too, so the inviter simply invites them again. After a failed
  mailed re-invitation the existing guest stays pending; after a failed
  mailed recovery the active guest keeps its current credential. The inviter
  can send another new link.
- The email carries the link, when it stops working and how to sign in
  afterwards. It never contains the passcode: the inviter still sees it
  once and passes it on another way. **Guests** shows each invitation's
  email: emailed, not confirmed yet, or failed with the invitation
  withdrawn. Only the inviter sees the email state.

## Recovery and revocation

- **Re-invite** issues a fresh link and passcode for a guest who has not
  accepted yet. The guest account and its folder, permissions and expiry stay
  the same. Any old pending link is withdrawn, so only the fresh one can be
  accepted. A failed email withdraws the new link but keeps the guest pending.
- **Recover** issues a fresh invitation for the same guest, with a new link
  and passcode. Any older unused invitation is withdrawn. When the guest uses
  the recovery invitation, their old credential stops working and a new one
  replaces it (`rotate`). Use this when a guest loses their credential file.
  Recover replaces a credential the guest already holds, so the Guests table
  offers it only for an active guest. Use Re-invite for a guest who never
  accepted.
- **Revoke** ends the guest for good. Their credential, browser sessions
  and unused invitations stop working at once, and SFTP and FTPS refuse new
  sign-ins. The
  inviter or an account manager can revoke. To give access again, invite a
  new guest.
- **Withdraw a delegation** suspends every guest of that inviter until it is
  granted again. Narrowing a delegation suspends only the guests outside it.

## Where to do it

**Browser.** The **Guests** tab shows your delegation, an invite form, your
guests with **Re-invite**, **Recover** and **Revoke** as their state allows, and, for account managers, **Who may
invite guests**. There the manager picks the inviter by name from **Choose
the inviter** (the partner's other active accounts, first 50; the account's
label with the start of its ID, so two accounts with one label can be told
apart), which fills **Inviter account ID**; typing an ID still works, and
the server checks the account either way. **Add a folder from Files** opens
the same folder browser as the Files tab and adds the chosen folder to the
list, once (up to 8); the list can still be edited by hand. The delegations
table names each inviter too. The invitation link opens a page with no sign-in that asks
for the passcode and offers **Download credential file**.

**HTTPS API** (see [api.md](api.md) and `docs/api/guests.openapi.json`):

| Route | Who |
| --- | --- |
| `GET /v1/tenants/{tenant}/partners/{partner}/guests` | inviter (own guests) or manager (all) |
| `POST …/guests` | inviter; `Idempotency-Key` required |
| `GET …/guests/{guest}` | inviter or manager |
| `POST …/guests/{guest}/reinvite` | the pending guest's inviter |
| `POST …/guests/{guest}/recover` | the guest's inviter |
| `POST …/guests/{guest}/revoke` | the guest's inviter or a manager |
| `GET …/guest-delegations` | manager |
| `POST …/guest-delegations` | manager |
| `POST …/guest-delegations/{inviter}/withdraw` | manager |
| `POST /v1/shared/{tenant}/{partner}/invitations/{invitation}/redeem` | the guest, with `{"secret","passcode"}` and no session |

**CLI**, with the same store calls and database checks:

```bash
freightctl guest-delegate -request-file delegation.json -idempotency-key d1
```

```bash
freightctl guest-invite -request-file invite.json -idempotency-key i1 -output .private/acme-invitation.json
```

`guest-invite`, `guest-reinvite` and `guest-recover` write the link secret and passcode to a
new protected file and print only the guest. `guest-list`, `guest-status`,
`guest-reinvite`, `guest-recover`, `guest-revoke`, `guest-delegation-list` and
`guest-delegation-withdraw` (`-guest-id <inviter>`) complete the set. Guests
redeem over HTTPS with the browser or any stock client such as `curl`; they
have no database access.

## Refusals

| Code | HTTP | What to do |
| --- | --- | --- |
| `invalid_guest_command` | 400 | fix the name, folder, permissions or lifetimes |
| `guest_not_found` | 404 | the guest does not exist or is not yours |
| `guest_not_delegated` | 403 | stay inside your delegation, or ask a manager to change it |
| `guest_limit` | 429 | revoke guests you no longer need, or ask for a higher limit |
| `guest_closed` | 409 | Re-invite requires a pending guest, Recover requires an active one; after revocation or expiry invite a new guest |
| `invitation_not_found` | 404 | check the whole link was copied |
| `invitation_passcode_rejected` | 401 | check the passcode; five wrong tries lock it |
| `invitation_expired` | 410 | ask the inviter for a new link |
| `invitation_used` | 410 | the link was used or replaced; ask the inviter for a new one |
| `invitation_locked` | 410 | ask the inviter for a new link |
| `invitation_unavailable` | 410 | the guest was revoked or the inviter's access changed |

## How the database enforces it

Migration 91 adds `guest_delegations`, `guest_accounts`, `guest_invitations`,
`guest_credentials` and `guest_commands`, each with `tenant_id`, forced
row-level security and non-owner runtime grants. Each change needs an exact
`GuestDelegationChanged`, `GuestAccountChanged` or `GuestInvitationChanged`
event written in the same transaction by the account allowed to make it.
Guards refuse a guest outside the delegation, a forged redemption, a
credential issued without one, and any change to a guest's folder,
permissions or expiry. Only a `SECURITY DEFINER` function owned by the
accounts writer turns a journal row into the credential row that sign-in
reads. `freightctl_guest_live` is part of the token, SSH key and browser
session lookups, so a suspended, expired or revoked guest stops at the next
request.

## Evidence and limits

- Emailed invitations: `TestMailedInvitationsStayShutUntilTheRelayTakesTheEmail`
  (real PostgreSQL) keeps a mailed invitation shut while unconfirmed, even to
  PostgreSQL directly, settles it once, withdraws it on failure and refuses
  raw changes to an attempt; `TestGuestInvitationsMailedThroughAStockRelay`
  (`integration securemailpeer`) mails through stock nginx and a Python
  standard-library SMTP server, redeems the emailed link, and shows a `550`
  revoking the new guest, a lost reply on a mailed recovery leaving the
  guest active, and a lost reply on a mailed re-invitation leaving the same
  guest pending; `TestGuestInvitationMailNativeBrowser` (`sharebrowser
  securemailpeer`) invites from the browser form, then re-invites the same
  pending guest while the relay keeps its email but drops the success reply.
  The browser shows the failure, keeps the same guest pending and retries with
  a fresh link. The first and unconfirmed links both refuse redemption. The
  guest accepts the third email in a fresh browser and signs in. The inviter
  next recovers the active guest from the Recover panel with a fourth emailed
  invitation. The new credential signs in and the old one is refused.

- `TestGuestAccountsInviteRedeemRecoverRevokeAndDatabaseRefusals` runs on
  real PostgreSQL. It covers invalid input, replay, redemption, used, locked
  and expired invitations, inviter rotation, suspension by each delegation
  change, the guest limit, revocation, expiry, and raw SQL forgeries beside
  valid controls.
- `TestGuestReinviteKeepsPendingAccountAndWithdrawsOldLink` uses real
  PostgreSQL to keep one guest ID, withdraw the first link, deny another
  inviter, replay without showing secrets, and activate the pending guest
  only through the replacement link.
- `TestGuestAccountsOverHTTPSWithStockCurl` has stock `curl` redeem an
  invitation, download, list, upload, get refused outside its folder, recover
  and be revoked.
- `TestGuestCLIDelegatesInvitesRecoversRevokesAndKeepsSecretsOffStdout`
  runs the manager and inviter CLI, including a protected re-invitation file.
- An open session stops like a visitor badge switched off while its holder
  is still inside: the next door stays shut. Every bounded read (at most
  256 KiB) and every upload write checks the guest again in PostgreSQL, so
  a session that is already moving bytes stops within one read.
  `TestGuestFTPSSessionStopsWhenTheGuestIsSuspendedOrRevoked` (stock curl
  over FTPS) and `TestGuestSFTPSessionStopsWhenTheGuestIsSuspendedOrRevoked`
  (stock OpenSSH `sftp`, with an SSH key enrolled for the guest) each start
  a 24 MiB download at 2 MB/s. When the manager withdraws the delegation
  part way, the download stops about a megabyte later, short of the end,
  and a new sign-in is refused. Granting the delegation again lets the same
  guest back in. Revoking the guest in the middle of a 24 MiB upload ends
  the upload, nothing is published, and the guest cannot sign in again.
  The FTPS test needs stock curl built on OpenSSL first on `PATH` (Linux, or
  Homebrew's on macOS): freightctl requires each FTPS data connection to
  reuse the control session's TLS 1.3 session, and macOS's own curl does
  not.
- The `sharebrowser` build tag runs
  `TestGuestNativeBrowserDelegatesInvitesRedeemsAndRevokes`. A real
  sandboxed Chromium-family browser drives three profiles: the manager
  delegates (choosing the inviter by name and the folder from Files, where
  choosing it again does not add it twice), the inviter invites, and the guest redeems after a wrong
  passcode, saves its credential file, signs in, sees only its folder,
  downloads a file natively and loses access when revoked. Six axe checks
  pass, and the database event history must match the screens.
- The same tag runs `TestJ04InvitedGuestUploadsResumesSharesAndIsRevoked`,
  journey J04 in one walk with four browser profiles:
  1. An oversized file is refused in the browser with both sizes named.
  2. The guest uploads a 24 MiB file. The connection is cut during the second
     chunk.
  3. After a reload, the guest picks the saved upload and resumes from the
     server's confirmed position. The upload journal shows no chunk sent twice
     or skipped.
  4. A staff member (a guest can never hold `deliver`) shares that exact
     revision with an expiry, a two-download limit and a passcode.
  5. A recipient with no account starts downloading, loses the HTTPS response
     after 1 MiB and finishes the same retrieval through Chromium's ranged
     request. The saved file has the exact bytes and PostgreSQL records one
     completed download with one resume.
  6. The staff member sees the retrieval recorded and recalls the link, and
     the recipient's next attempt is refused.
  7. The staff member revokes the guest.

  Six axe checks pass. The staff member's own database scope must agree with
  the share and its retrieval.

  `TestJ04GuestUploadRecoversAfterBrowserCrash` walks the same journey with
  a process failure. When the second chunk is about to leave Chromium, the
  test kills that browser process. A new process has no old page or cookie:
  the guest signs in from the credential it saved earlier, opens the one
  server-held upload ticket and selects the original complete file. The
  server reports the first committed MiB, so the browser sends only the
  missing chunks. The ordinary event journal shows one upload, contiguous
  checkpoints and the exact final SHA-256. The staff member also signs back
  in before sharing and revoking.

  `TestJ04GuestUploadRecoversAfterServerCrash` starts a separate
  `freightctl serve` process on loopback. It holds the browser's second
  upload request and sends the first 256 KiB of that 1 MiB chunk through
  a separate pinned HTTPS request. The server has no full body to accept;
  the test kills it before the request completes and starts a different PID on the same
  PostgreSQL database, custody directory, address and TLS identity. The
  guest and staff sign in again because browser session keys belong to the
  old process. The guest finds the same ticket at the first committed MiB
  and sends only the missing chunks. The complete share, retrieval, recall
  and revocation journey still passes. The incomplete second chunk never
  advances the durable offset or appears as a published file.

Not yet done:

- guest sign-in through an external identity provider (SSO);
- runs on native Linux and Windows browsers, owed by CI;
- a side-by-side comparison with a licensed MOVEit Transfer installation.
