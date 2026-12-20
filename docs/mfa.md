# Two-step sign-in (local MFA)

freightctl can require a second factor when a person signs in to the browser
workspace, with no identity provider and no outside service. Picture the
account credential file as a house key and the authenticator app as a second
lock whose six-digit combination changes every 30 seconds. Once the second
lock is on, PostgreSQL itself refuses to open a browser session unless the
same sign-in has just used a fresh, never-used combination or one single-use
recovery code.

## What it protects and what it does not

- **Protected:** browser sign-in (`POST .../browser-session`). It is how a
  person opens the workspace.
- **Not changed:** API, CLI, SFTP and agent calls that present the account
  credential directly still work with the credential alone. Two-step sign-in
  guards interactive sign-in only. Keep the credential file as private as a
  password, and use separate accounts for agents and people.
- **The first factor** is the enrolled 64-hex-digit account credential, which
  freightctl generates. It is stronger than a typed password, and nobody
  chooses or remembers it. freightctl has no separate human password.

## The mechanism

- **Codes:** standard RFC 6238 TOTP (HMAC-SHA1, six digits, 30-second step).
  Any authenticator app that supports standard time-based codes works. A code
  is accepted for the current step or one step on either side, about a minute
  of clock drift. Each step works at most once: after a code signs someone in,
  that code and every older one are refused.
- **The seed** (the shared secret behind the codes) is 160 random bits. It is
  sealed with AES-256-GCM under a deployment MFA key that never enters
  PostgreSQL. The seal is bound to the tenant, partner, account and
  enrollment. A database copy alone cannot produce codes, and a sealed seed
  moved to another row does not open.
- **Recovery codes:** each enrollment gets ten, in the form
  `XXXX-XXXX-XXXX-XXXX` (80 random bits each). Each works once. Only their
  SHA-256 digests are stored. They are shown once, when you set up.
- **Lockout:** five wrong codes in a row lock sign-in for 15 minutes. While
  locked, even a correct code is refused and is not spent. A successful
  sign-in clears the count.
- **Enforced in the database:** migration 88 (`account_mfa`) accepts only
  exact `AccountMFAChanged` events and known transitions. A browser session
  for an account with MFA on must name the verify or recover event written
  in the same sign-in, less than a minute old. Each such event admits exactly
  one session.

## Turn it on in the browser

1. Sign in, then open **Sign-in security** and choose **Turn on two-step
   sign-in**.
2. Type the key that appears into your authenticator app, or open the
   `otpauth://` link on the device that has the app. freightctl draws no QR
   code: that would need another dependency.
3. Save the ten recovery codes with **Save recovery codes** and keep them
   somewhere other than your phone. Tick the box that says you saved them.
4. Type the six-digit code from the app and choose **Confirm and turn on**.

Turning it on closes every browser session the account had, including the
one you used, because those sessions were opened without a code. Sign in
again: after you choose the credential file, the page asks for an
**Authentication code**. Type the newest code from the app, or one unused
recovery code.

To turn it off, enter a current code or an unused recovery code under **Turn
off two-step sign-in**. A wrong code there keeps you signed in and shows why
it was refused.

## Lost the phone and every recovery code

An administrator with root `admin` and `accounts_manage` opens **Sign-in
security → Another account**, looks up the account ID and chooses **Reset
two-step sign-in** after confirming the person's identity another way.
Nobody can reset their own. A reset turns MFA off so the person can set it up
again. Their existing browser sessions run until they expire, at most ten
minutes. To end them now, also rotate or revoke the account credential. If
the locked-out person was the only administrator, whoever holds the
database administrator reference can open time-limited, audited
[emergency access](emergency-access.md) to do the reset.

## Server and CLI

```bash
freightctl token -token-file .private/mfa.key
```

```bash
freightctl serve ... -mfa-key-file .private/mfa.key
```

Keep the MFA key out of backups of the database: anyone holding both can mint
codes. Losing the key turns every enrolled account's sign-in into
`mfa_unavailable` (503) until an administrator resets each account. A server
started without the key, or with a different one, fails closed the same way;
it never falls back to the credential alone.

### Rotate the MFA key

Rotate when the key may have been copied, or on a schedule. It works like a
locksmith re-cutting each lock while holding both the old and the new key:
nobody's authenticator app or recovery codes change, because the seed inside
each seal stays the same and only the key around it changes.

1. Make the new key: `freightctl token -token-file .private/mfa-2.key`.
2. Restart the server with both keys, the new one current:
   `freightctl serve ... -mfa-key-file .private/mfa-2.key -mfa-previous-key-file .private/mfa.key`.
   New enrollments are sealed with the new key; every existing enrollment
   still opens with the old one, so sign-in keeps working.
3. For each partner, a root account manager moves the enrollments:
   `freightctl mfa-rekey -token-file ADMIN -tenant T -partner P -mfa-key-file .private/mfa-2.key -mfa-previous-key-file .private/mfa.key -idempotency-key rotate-2027-01`.
   It opens each seed with the old key and seals it with the new one, in
   passes of at most 500 accounts, and prints `rekeyed`, `remaining` (still
   under the old key), `other_keys` (sealed with neither key; those accounts
   need `mfa-reset`) and `unopened`. An enrollment that is signing in at that
   moment is left for the next pass; run the same command again, which
   replays the passes already done and continues, until `remaining` is 0.
   `mfa-status -account-id ID` shows each account's `key_id`.
4. Restart the server with only the new key, then destroy the old key file
   and any copy of it.

PostgreSQL accepts a move only as the operation `rekey`, made by a root
account manager with its exact `AccountMFAChanged` event, and only if the
enrollment, state, step, failure count, lock and recovery codes are exactly
the same (migration 180); a lock in force stays in force. A server holding
only the old key after the move fails closed with `mfa_unavailable`.

| Command | What it does |
| --- | --- |
| `mfa-status [-account-id ID]` | Your own state, or another account's for a root account manager |
| `mfa-enroll -mfa-key-file K -idempotency-key KEY -output NEW.json` | Writes the key, `otpauth://` link and recovery codes to a new private file; stdout shows only the state |
| `mfa-confirm -mfa-key-file K -idempotency-key KEY -mfa-code-file F` | Turns MFA on after a code from the app; closes the account's browser sessions |
| `mfa-disable -mfa-key-file K -idempotency-key KEY -mfa-code-file F` | Turns it off with a current code or an unused recovery code |
| `mfa-reset -account-id ID -idempotency-key KEY` | Administrator reset of another account |
| `mfa-rekey -mfa-key-file NEW -mfa-previous-key-file OLD -idempotency-key KEY` | Root account manager: moves this partner's enrollments from the old key to the new one ([rotate the MFA key](#rotate-the-mfa-key)) |

`mfa-enroll`, `mfa-confirm` and `mfa-disable` also accept
`-mfa-previous-key-file` during a rotation.

`-mfa-code-file` is a protected file, or `-` for standard input, so codes
never appear on a command line where other local users could see them.

The HTTPS routes are `GET .../mfa`, `POST .../mfa/enrollment` (empty body),
`POST .../mfa/confirmation` and `POST .../mfa/disable` (`{"code":"..."}`),
`GET .../accounts/{account}/mfa` and `POST .../accounts/{account}/mfa/reset`.
Sign-in carries the code in the `X-Freightctl-MFA-Code` header. Refusals name
the next step:

| Code | HTTP | Meaning |
| --- | --- | --- |
| `mfa_required` | 401 at sign-in, 422 in a session | type a code |
| `mfa_code_rejected` | 401 at sign-in, 422 in a session | use a newer code, or an unused recovery code |
| `mfa_locked` | 429 | wait up to 15 minutes, or ask for a reset |
| `mfa_unavailable` | 503 | the operator must start the server with the right key |
| `mfa_state_conflict` | 409 | refresh: it is already on, off or pending |

Two-step sign-in is not an MCP tool. It protects a person's sign-in, and
agents authenticate with their own credentials.

## Evidence and limits

`TestAccountMFAEnrollSignInRecoverLockResetAndDatabaseRefusals` (real
PostgreSQL), `TestMFAOverHTTPSWithAnIndependentAuthenticator` and
`TestMFACLIEnrollConfirmResetKeepsSecretsOffStdout` exercise every step.
`TestMFARekeyMovesEnrollmentsToTheNewKeyAndNothingElse` (real PostgreSQL)
moves an active, a pending and a locked enrollment to a new key; the same
codes and recovery codes then work with the new key alone, the old key
fails closed, the lock holds, a replay answers the same, an ordinary
account cannot rekey, and PostgreSQL refuses rekey rows that spend a
recovery code, reset failures, move the step, keep the key, change the
state or enrollment, or lift a lock.
`TestMFAKeyRotationKeepsSignInWorkingAcrossServerRestarts` runs the
operator's rotation with the real binary and stock curl: enroll with the
old key, sign in through a server holding both keys, `mfa-rekey` (a rerun
replays), then sign in with the new key alone by app code and recovery
code, while a server holding only the old key answers `mfa_unavailable`.
`TestMFAOverHTTPSWithAnIndependentAuthenticator` uses CPython's standard
library as the phone app: it parses the `otpauth://` link and computes the
codes. The `mfabrowser` build tag runs
`TestMFANativeBrowserEnrollsSignsInRecoversAndTurnsOff`: a real sandboxed
Chromium-family browser drives the served UI, and Node's own HMAC computes the
codes from the key shown on the page.

**MFA at an identity provider.** People who sign in through an identity
provider pass its own extra step, and freightctl can require it. OIDC
sign-in uses
[`require_acr` and `require_amr`](oidc-sign-in.md#requiring-the-idps-extra-step-mfa),
and SAML sign-in uses
[`require_authn_context`](saml-sign-in.md#requiring-the-idps-extra-step-mfa).
Both check the signed answer, not just the request. RADIUS sign-in relays
the RADIUS server's own code step ([RADIUS sign-in](radius-sign-in.md)).

Not yet done:

- WebAuthn and passkeys. The verification core is in place
  (`internal/crypto/webauthn.go`): attestation `none` registration;
  assertions checked for challenge, origin, relying party, user presence and
  verification, a rising signature counter and an ES256, RS256 or Ed25519
  signature. Enrollment, sign-in with it, its PostgreSQL record and the
  browser steps are not built yet;
- MFA for SFTP, FTPS and API credentials;
- rotating the MFA key across every partner of a deployment in one command
  (`mfa-rekey` runs per partner, as a root account manager of each);
- a side-by-side comparison with a licensed GoAnywhere installation.
