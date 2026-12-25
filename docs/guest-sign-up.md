# Guest sign-up

A sign-up form lets people outside your company ask you for a
[guest account](guests.md), instead of you typing in their details. Think of
a sign-up sheet at the front desk. You pin a sheet for one of your folders:
what a visitor badge from it allows, how long the badge lasts, how long the
sheet hangs and how many lines it has. Anyone holding the sheet's link
writes their name, email address, organization and why they need access,
and keeps a claim ticket. **Signing grants nothing.** You read each line and
approve or decline it. When you approve, freightctl prints an ordinary guest
invitation whose link half is that person's claim ticket, and gives you a
passcode. You tell them the passcode by another route, such as a call to
them or a message to the address they gave. They use the claim plus the
passcode to collect their own credential, exactly like an invited guest.
Reaching them where they said they are is the identity check.

## Who does what

| Role | Who | What they can do |
| --- | --- | --- |
| Inviter | a regular account holding an active [guest delegation](guests.md) | publish sign-up forms for delegated folders, approve or decline the requests their forms receive, close their forms |
| Account manager | `admin` and `accounts_manage` at the partner root | see every form and request, decline requests, close forms. They cannot approve: the guest belongs to the form's inviter. |
| Person asking | anyone holding a form's link | see the form's name, what a guest may do and for how long (never its folder or inviter), ask once per request, and later see what happened with their claim |

## What a form is bound to

- **One folder** inside the inviter's delegation, with `list`, `read` and/or
  `write` within the delegation. Every approved guest gets exactly that
  folder and those permissions. The folder must exist.
- **A guest lifetime** of 1 hour to the delegation's longest (at most 30
  days), counted from approval.
- **A lifetime and a limit:** the form takes requests for 1 hour to 30 days,
  and 1 to 200 requests in total. An inviter may have at most 20 open forms.
- **The inviter's authority stamp, every time.** A form records the
  inviter's authority revision when it is published. Each request runs as
  the inviter's current credential, which must still carry that revision,
  and the delegation must still cover the folder and permissions. People
  whose provider sign-in [renews](sign-in-renewal.md) their credential keep
  their forms, and the partner's [link rule](link-grace.md) keeps the forms
  open for some days after each sign-in. A change to what the inviter may do, a withdrawn or narrowed
  delegation, or a revoked inviter stops the form (`registration_form_unavailable`).
  It resumes if the same authority and delegation come back.

## A request

The person types:

- a **name** (1 to 128 characters; it becomes the guest's account label);
- one plain **email address** such as `name@example.com`;
- an **organization** (optional, up to 128 characters);
- a **message** (optional, up to 2,000 characters, several lines allowed).

Text that could read differently from what it is is refused: control
characters (a newline only in the message), bidirectional overrides and
isolates, the byte-order mark, and text not in Unicode NFC form.

freightctl answers with a **claim**: 256 random bits as 64 hex digits, made
in a protected buffer behind `internal/crypto` and shown once. Only its
SHA-256 fingerprint is stored. The browser shows it as a request link,
`#request=<tenant>/<partner>/<request>/<claim>`, whose fragment browsers never
send to a server. A request stays undecided for at most 7 days; then it
expires and can only be declined.

A retry after a lost reply is safe: the same client key with the same
details returns the same request (without the claim, which is not stored);
the same key with different details is refused as a conflict.

**A small proof of work.** Anyone holding the link can reach the form, so
each request carries a proof that its sender spent a little computing on
exactly that request: a nonce that makes SHA-256 over the form, a
ten-minute window, the request's own key and contents, and the nonce start
with 16 zero bits. The browser finds one in about a second before sending
(each field is a netstring, so no field can pass for another). The server
checks it with one hash before any database work and refuses a missing,
stale or borrowed proof (`registration_proof_invalid`). It needs no secret:
a proof made for one request is useless for any other, so a script pays
the same cost for every request it sends. A retry of the same request in
the same window sends the same proof.

**The price rises with use**, like a turnstile that stiffens as a crowd
pushes through. The form's view tells the browser how many zero bits it
asks for now (`proof_bits`): 16 while it is quiet, one more each time the
requests it accepted in the last ten minutes double past eight (17 after
8, 18 after 16, …), at most 22. Each extra bit doubles the work, so
someone flooding a form pays twice as much for each next batch, while a
person asking alone waits about a second. Only accepted requests count,
so nobody can raise the price for others without doing the work through
a valid link. When the request is saved, a proof weaker than the form asks
for at that moment is refused (`registration_proof_too_weak`); the
browser then reads the form again and solves once more by itself. A
replay of a request already accepted is never refused for its proof.

## Approving

The form's inviter approves. In one transaction freightctl:

1. creates a guest named as the person signed, in the form's folder, with its
   permissions and the form's guest lifetime;
2. issues that guest's invitation, whose **link secret is the person's
   claim**, bound to the inviter's exact current credential, lasting 5
   minutes to 7 days and no longer than the guest; and
3. records the request as approved, naming that guest and invitation.

It returns a **passcode** (ten Crockford base32 characters, like
`K7M2Q-9XRTB`) once. Send it by a different route than the sign-up link.
The person opens their request link, which now shows the invitation page,
enters the passcode and saves their own credential file. Five wrong
passcodes lock the invitation, as for any guest. From then on they are an
ordinary guest: [recover, revoke and delegation rules](guests.md) apply.

### freightctl emails the passcode

When `serve` has the same `--link-mail-config` as for
[emailed share links](shares.md#freightctl-emails-the-link), the inviter can
have freightctl email the passcode to the address the person gave:
**Approve and email the passcode**, offered beside **Approve** only for a
request at one of the allowed domains, or `"mail_passcode": true` over
HTTPS.

**ELI5:** the person keeps the claim ticket in their own hands. freightctl
posts the second half, the passcode, to the address they wrote on the
sheet. Only someone holding both halves gets in, so reaching them at that
address is the identity check. This email is the one link email that
carries a passcode, because it never carries a link.

- **Which addresses.** The email goes only to the address in the request,
  never one the inviter types. If that address is outside the allowed
  domains, nothing is approved (`403 registration_mail_recipient_not_allowed`).
  A server without the configuration refuses too
  (`409 registration_mail_unavailable`).
- **What the email holds.** It names the form and holds the passcode,
  when it stops working, and a reminder to open the request link the person
  kept. It never holds the link or the claim: freightctl stores only the
  claim's fingerprint and could not send it.
- **Until the relay answers.** The approval and its "sending" email attempt
  are written together (`GuestInvitationMailStarted`). Until the relay
  answers `250`, the invitation cannot be redeemed (`409
  invitation_not_ready`), and PostgreSQL refuses it too.
- **If the email fails.** On a refusal or no answer the new guest is
  revoked and its invitation withdrawn, which frees the delegation's slot.
  The inviter gets `502 registration_mail_failed`. The person can ask again
  with the sign-up link, or the inviter can invite them directly.
- **The inviter still sees the passcode once.** A replay emails nothing.

As with any [guest invitation](guests.md), the passcode works only while the
inviter's credential is unchanged or the partner's [link
rule](link-grace.md) covers it. If it is replaced first (without that rule,
for people who sign in through a provider, at their next sign-in), the person sees that the
approval's passcode no longer works, and the inviter uses **Recover** on the
guest row to send an ordinary invitation.

## Where to do it

**Browser.** The **Guests** tab has a **Sign-up forms** section: publish a
form (its link is shown once), see each form's status and requests, and
close it. **Sign-up requests** lists the people who asked, undecided first,
with **Approve** (the form's inviter) and **Decline**; the **Attention** tab
lists the same waiting requests as `guest_registration_requests`, soonest to
expire first. After approving, the
passcode is shown once with the address to reach the person. The sign-up
link opens a page with no sign-in that asks for the details and shows the
request link once. The request link opens a page with no sign-in that says
whether the request is waiting, declined or expired, and once approved asks
for the passcode. Both pages remove the secret from the address bar and
history at once. Pasting either link into a tab that already shows
freightctl opens its page too.

**HTTPS API** (see [api.md](api.md) and `docs/api/guest-registrations.openapi.json`):

| Route | Who |
| --- | --- |
| `GET /v1/tenants/{tenant}/partners/{partner}/guest-registrations` | inviter (own forms and requests) or account manager (all) |
| `POST …/guest-registration-forms` | inviter; `Idempotency-Key` required |
| `POST …/guest-registration-forms/{form}/close` | inviter or account manager |
| `POST …/guest-registration-requests/{request}/approve` | the form's inviter; body `{"invitation_expires_in_seconds"}` |
| `POST …/guest-registration-requests/{request}/decline` | inviter or account manager |
| `POST /v1/shared/{tenant}/{partner}/registration-forms/{form}/view` | anyone with `{"secret"}` |
| `POST /v1/shared/{tenant}/{partner}/registration-forms/{form}/requests` | anyone with `{"secret","key","name","email","organization","message"}` |
| `POST /v1/shared/{tenant}/{partner}/registration-requests/{request}/status` | the claim's holder, `{"claim"}` |

An approved claim redeems at
`POST /v1/shared/{tenant}/{partner}/invitations/{invitation}/redeem` with
`{"secret": <claim>, "passcode"}`. The public routes share the
[turns for people without an account](api.md#how-many-requests-at-once)
(`503 share_capacity_busy` with `Retry-After`).

**CLI**, with the same store calls and database checks:

```bash
freightctl guest-registration-publish -request-file signup.json -idempotency-key s1 -output .private/signup-link.json
```

```bash
freightctl guest-registration-approve -registration-id <request> -request-file approve.json -idempotency-key a1 -output .private/passcode.json
```

`guest-registration-publish` writes the form, its link secret and the
`#register=…` fragment to a new protected file and prints only the form.
`guest-registration-approve` writes the passcode to a new protected file and
prints only the decision. `guest-registration-list`,
`guest-registration-close -registration-id <form>` and
`guest-registration-decline -registration-id <request>` complete the set.
People asking use the link over HTTPS with a browser or any stock client
such as `curl`.

## Refusals

| Code | HTTP | What to do |
| --- | --- | --- |
| `invalid_registration` | 400 | fix the form's or the request's fields |
| `guest_not_delegated` | 403 | stay inside your delegation, or ask an account manager to change it |
| `registration_not_inviter` | 403 | only the form's inviter approves; you may decline |
| `registration_mail_recipient_not_allowed` | 403 | the request's address is outside the domains this server may email; approve without email and pass the passcode on yourself (nothing was approved) |
| `registration_form_not_found` | 404 | check the whole link was copied |
| `registration_request_not_found` | 404 | check the whole request link was copied |
| `registration_request_decided` | 409 | it was already approved or declined |
| `registration_mail_unavailable` | 409 | this server does not email passcodes; approve without email (nothing was approved) |
| `registration_form_closed` | 410 | the form is closed or expired; ask for a new link |
| `registration_proof_invalid` | 400 | the request's proof of work is missing, stale or was made for other contents; the browser makes a new one when it sends again |
| `registration_proof_too_weak` | 400 | the form is busy and asks for more proof of work now; read the form again (its `proof_bits`) and solve once more, as the browser does by itself |
| `registration_form_full` | 410 | the form took every request it allows; ask for a new link |
| `registration_form_unavailable` | 410 | the inviter's authority or delegation changed; ask for a new link |
| `registration_request_expired` | 410 | nobody decided within 7 days; ask again |
| `guest_limit` | 429 | the delegation's open-guest limit, at approval |
| `registration_form_limit` | 429 | close a form first; at most 20 are open |
| `registration_mail_failed` | 502 | the relay refused the email or did not answer: the new guest was revoked; the person asks again, or invite them directly |

## How the database enforces it

Migration 150 adds `guest_registration_forms` and
`guest_registration_requests`, with `tenant_id`, forced row-level security
and non-owner runtime grants. The runtime role can update only a form's
count, state and revision and a request's decision columns: it cannot
rewrite a form's terms or what a person typed. Each change needs an exact
`GuestRegistrationFormChanged` or `GuestRegistrationRequestChanged` event
written in the same transaction by the account allowed to make it. A
request shares one event with the count it adds to its form. Events carry a
SHA-256 digest of the typed details (`details_sha256`), never the details
themselves, so the journal proves what was asked without holding personal
data twice. Guards refuse a form outside the delegation or under a stale
authority, a request that skips its open form, a decision recorded under
someone else's name, a second decision, and an approval that does not invite
exactly the person who asked (their name, the form's folder, permissions and
lifetime, and an invitation whose link secret is their claim). Rows cannot
be deleted.

## Evidence and limits

- Emailed passcodes. `TestMailedSignUpApprovalsStayShutUntilTheRelayTakesTheEmail`
  runs on real PostgreSQL:
  - An ordinary approval cannot carry the request to email.
  - An outside address approves nothing.
  - The approval and its attempt commit together, and a replay mails
    nothing new.
  - The person's own claim cannot redeem the invitation until the attempt
    is sent.

  `TestGuestSignUpApprovalsMailedThroughAStockRelay`
  (`integration securemailpeer`) mails through stock nginx and a Python
  standard-library SMTP server:
  - The email holds the passcode, never the claim or a link.
  - The person redeems with the kept claim and the emailed passcode.
  - A server without link mail, or an outside address, approves nothing.
  - A `550` revokes the new guest and withdraws its invitation.

  `TestSignUpMailNativeBrowser` (`sharebrowser securemailpeer`) runs in
  real browsers:
  - The inviter is offered **Approve and email the passcode** only for an
    allowed domain, and uses it.
  - Dana opens the request link she kept, types the passcode from the
    email, and signs in.
- `TestGuestRegistrationSignUpApproveRedeemDeclineAndDatabaseRefusals` runs
  on real PostgreSQL. It covers invalid forms and requests, replay and
  conflict, a full form, approval by the inviter only, redemption with claim
  plus passcode and sign-in to exactly the form's folder, decline,
  expiry, closing, an authority change, a withdrawn and restored delegation,
  the 20-form limit and raw SQL forgeries beside valid controls.
- `TestGuestRegistrationOverHTTPSWithStockCurl` has stock `curl` view a
  form, ask, check status, redeem claim plus passcode and upload with the new
  credential, and see a declined request and a closed form refused.
- `TestSignupProofBindsTheFormWindowKeyAndContents` and the browser's
  `guest-registration.test.mjs` hash one shared vector identically and check
  that a proof stops working for other contents, another key or form, or a
  window more than one step away; the HTTPS test refuses an unproven request
  and a borrowed proof.
- `TestGuestRegistrationCLIPublishesApprovesDeclinesAndKeepsSecretsOffStdout`
  runs the CLI against PostgreSQL.
- The `sharebrowser` build tag runs
  `TestGuestRegistrationNativeBrowserPublishesAsksApprovesAndDeclines`. A
  real sandboxed Chromium-family browser drives five profiles: the inviter
  publishes, Dana asks with only the link and keeps her request link, the
  inviter approves, Dana enters a wrong passcode and then the right one,
  saves her credential, signs in, sees only the form's folder and downloads
  a file natively; an account manager declines Eve, who sees it; and the
  closed form refuses a latecomer. Ten axe checks pass, six secret links
  leave the address bar, and the database history must match the screens.

Not yet done:

- telling the inviter about a new request by email in words: the inviter
  learns about new requests from the Guests tab, Attention, or an
  [attention digest](attention-digests.md) mailed as counts only; the
  request's own words are never mailed;
- anti-automation beyond the link secret, the request cap, the shared
  turns and places and the proof of work that rises under load (16 to 22
  bits): for example a CAPTCHA, or a difficulty per sender rather than per
  form;
- runs on native Linux and Windows browsers, owed by CI;
- a side-by-side comparison with a licensed product's self-registration.
