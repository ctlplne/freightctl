# Links that outlast a sign-in

Somebody who signs in through your identity provider (OIDC, SAML, LDAP or
RADIUS) gets a credential that is good for a short while: 15 minutes unless
you configure more. What they hand out acts with their authority each time it
is used. So without a rule it stops with that credential.

ELI5: think of a cloakroom that closes whenever its attendant goes to lunch.
With this rule the cloakroom stays open for a number of days after the
attendant was last there. If the attendant is dismissed, it closes at once.

## The rule

A partner's account managers may set **grace days**, 1 to 90. What a person
hands out then works until that many days after their **latest** sign-in. Each
sign-in starts the days again. The rule is off until somebody sets it, and it
counts at once, also for links that exist already.

| Handed out | Without the rule it stops | With the rule it stops |
|---|---|---|
| [Share links](shares.md), [packages](packages.md), [secure forms](forms.md), [guest invitations](guests.md) | at the person's next sign-in, or when the present one runs out | the grace days after their latest sign-in |
| [Guests](guests.md), [sign-up forms](guest-sign-up.md) | when the present sign-in runs out, and works again after the next | the grace days after their latest sign-in |
| Active [schedules](scheduled-workflows.md), [collections](collection-workflows.md), approved [deliveries](delivery-worker.md) and workflow runs, carried out by a [worker](worker.md) for the whole workspace; a second person's [consent](outbound-dispatch-approvals.md) | when the present sign-in runs out, and works again after the next | the grace days after their latest sign-in |

Each keeps its own limits: a link's expiry, its number of downloads, a
guest's end date. The rule never extends those, and it never keeps the person
themself signed in.

A form does all its work under the rule. The file is taken, an
[intake operator's worker](scanners.md) may check and release it, and the
form's workflow run starts.

## What ends everything at once

The rule bridges the time in which freightctl knows nothing new. It does not
outlast something freightctl does know:

- An account manager **revokes** the account.
- The credential is **rotated** by an account manager.
- What the account **may do**, or its folder, changes. Links made before stay
  ended. Guests are asked again at each use, and work again after the
  person's next sign-in if the person may still do what the guest does.
- The person tries to sign in and their provider names **no group with
  access** any more. This also ends links whose sign-in had run out before.
- An [unused-accounts rule](account-inactivity.md) stops the account. Using a
  person's link counts as use of their account.

## Choosing the days

Somebody who left your company and somebody on holiday look the same to
freightctl: neither signs in. It hears from the provider only when they do.
So the grace days are the longest time that links of a person who left keep
working if nobody revokes the account. A week covers a weekend and an
illness. Choose more only if you revoke accounts when people leave.

Accounts with a credential file of their own are not affected. Their links
work while that credential does, and an expiry set on such an account stays
an exact end.

## Set it

In the browser: **Accounts**, then **Links after sign-in**. On the command
line, naming the revision you replace (0 if the rule was never set):

```sh
freightctl link-grace --tenant "$tenant" --partner "$partner" --token-file manager.token
```

```sh
freightctl link-grace-set --tenant "$tenant" --partner "$partner" --token-file manager.token --grace-days 7 --expected-revision 0
```

`--grace-days 0` turns it off. Over HTTPS the same is `GET` and `PUT
/v1/tenants/{tenant}/partners/{partner}/link-grace`
([contract](api/link-grace.openapi.json)). Any account of the partner may read
the rule; only account managers change it. Days outside 1 to 90 or a missing
field are refused as `invalid_link_grace` (400), a change from an old revision
as `revision_conflict` (409). A [partner configuration
file](partner-config.md) carries it as `link_grace`.

Each change writes a `LinkGraceChanged` event with the days and the revision.

## How it works

Migration 206 gives each account the time of its latest sign-in,
`signed_in_at`. A trigger sets it, and nothing else can:

- Making a renewable account and [renewing](sign-in-renewal.md) it set it to
  now. Only a sign-in through a provider does either.
- Whatever moves the account's authority stamp, and a revocation, clears it.

A link stores its creator, the credential it was made with and the authority
stamp of that moment. PostgreSQL opens it if the account still has that stamp,
is not revoked, and either that very credential is still good or
`signed_in_at` plus the grace days lies ahead. A download in progress asks
again every 256 KiB, so it stops too when the answer changes.

A workflow's owner normally has to be signed in. That question accepts the
rule only in a transaction opened by a link, or by an operator in the owner's
place. A worker for [one schedule only](scheduled-workflows.md#one-schedule-only) has its
owner's own credential and gets nothing from the rule.

## Limits

- After an upgrade the rule covers a person from their first sign-in on.
- Links an [agent](agent-token-exchange.md) makes that exchanges its
  provider's token follow the rule like a person's.
- Turning the rule off, or shortening it, ends the links it alone kept alive.
  Lengthening it brings them back if their own expiry has not passed.

## Proof

- **Stock Dex and OpenLDAP** (`TestOIDCSignInThroughStockDexAndOpenLDAP`):
  a person shares a file and signs in again. Without a rule the link answers
  `share_unavailable`; with one day it delivers the exact bytes, also after
  the 20-second sign-in ran out. She is taken out of her group. The link
  works until she tries to sign in and is refused, then stops, and stays
  stopped when she is back.
- **Database** (`TestLinksOutlastTheirCreatorsSignInByTheRule`,
  `TestLinkGraceRuleIsSetByManagersAndGuardedByTheDatabase`): a share, a
  package, an invitation, a guest and a sign-up form through every state
  above, and forged rules and sign-ins refused.
- **Forms** (`TestSecureFormOutlastsItsOwnersSignInByTheRule`,
  `TestAHeldSubmissionIsCheckedWhileItsOwnerIsAway`): a submission starts its
  workflow, directly and after an operator released its file.
