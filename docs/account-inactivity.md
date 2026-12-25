# Stop accounts nobody uses

A partner's account managers may set one rule: **an account unused for N
days stops working** until a manager reactivates it. This is the dormant
account rule that security reviews ask for: a forgotten account whose
credential still works is a door nobody is watching.

ELI5: every account carries a "last used" stamp, like the date on a
library card. Signing in renews it. With the rule on, sign-in looks at the
stamp: too old, and the card no longer opens the door. Nothing is deleted.
The account, its files and its history stay. A manager can hand the card
back (reactivate), and that hand-back is written down.

## What counts as use

- Signing in with the account's credential, a browser session made from it,
  or its SSH key. The stamp is renewed at most **once an hour**, in its own
  short transaction, so a busy account does not write on every request.
  Renewal is skipped, never waited for, when the database pool has no free
  connection. A skipped stamp can only make the rule stricter, never looser,
  and the next sign-in renews it.
- Being made: a new account is stamped when it is created, so an account
  made long after the rule was turned on still gets its full N days.
- Someone using what the account handed out. Share links, file packages,
  guest invitations and sign-up forms act as their creator's exact
  credential each time they are used, so a download through a share link
  counts as the creator's use. An account whose links are still in use is
  therefore not stopped.

The same works the other way. When the rule stops an account, everything
that acts as its credential stops with it: its share links, packages,
invitations and sign-up forms answer as if the account had expired, until
a manager reactivates it. Dormant authority should not keep acting on its
own.

Use before this release was not recorded. An account that has no stamp yet
counts from when the rule was turned on.

A person who signs in through a directory (OIDC, SAML, LDAP, RADIUS) is
stamped when their renewed credential signs in. Directory approval does not
restart an account the rule has stopped: the renewed credential is refused
like any other until a manager reactivates the account. The directory
decides who the person is, and the partner's rule decides whether a dormant
account still opens the door.

## How the rule decides

Sign-in refuses an account when both of these are N days old:

1. its newest stamp, and
2. the moment the rule was last turned on.

So **turning the rule on stops no account at once**: everyone gets N days
from that moment. **Shortening a rule that stays on can stop accounts at
once**, because the rule keeps the moment it was turned on. The preview
says how many before you save.

**Account managers are never stopped.** An account that holds `admin` and
`accounts_manage` at the partner root is exempt, so the people who can
reactivate everyone else cannot all be locked out at once.

A stopped account is refused like an expired one (401 over HTTPS, refused
over SFTP). Its state reads `inactive`, and `last_used_at` gives its stamp.
While the rule is on, each account other than a manager also reads
`stops_at`: the later of its stamp and the rule's start, plus the rule's
days. That is when it stops unless it is used first, or when it stopped.
The rule itself reads `stopping_within_7_days`, the live accounts that will
stop within the coming week unless used, beside `stopped_accounts`.
Revoked and expired accounts keep those states. Account command results
(create, update, rotate, revoke) report the account's definition and leave
both out.

## Set the rule

The rule is N between 7 and 3650 days, or off. Each change names the
revision it replaces (0 for a partner that never set one) and writes an
`AccountInactivityChanged` event in the same transaction. Repeating the
request that made the current revision gets the same answer again as a
replay.

```sh
freightctl account-inactivity --tenant "$tenant" --partner "$partner" --token-file manager.token \
  --inactive-days 30           # read the rule; with --inactive-days, preview it
freightctl account-inactivity-set --tenant "$tenant" --partner "$partner" --token-file manager.token \
  --inactive-days 30 --expected-revision 0
freightctl account-inactivity-set ... --inactive-days 0 --expected-revision 1   # turn it off
```

Over HTTPS (see [api/account-inactivity.openapi.json](api/account-inactivity.openapi.json)):

- `GET …/account-inactivity` returns the rule and `stopped_accounts`, how
  many accounts it stops right now. `?preview_days=N` adds `would_stop`,
  how many a rule of N days would stop at once if saved now.
- `PUT …/account-inactivity` takes `{"inactive_days": 30,
  "expected_revision": 0}`. Both fields are required: `null` turns the rule
  off, so a client that forgets the field cannot turn it off by accident.

In the browser, **Accounts → Unused accounts** shows the rule in words
and previews a number of days before you save it.
[Declarative partner configuration](partner-config.md) sets it from a
reviewed file too: `"account_inactivity": {"inactive_days": 90}`, or
`null` to keep it off. The plan shows the change with the revision it
found, and applying it is refused if the rule changed in between.

## A stricter rule for one group

Some accounts deserve a shorter leash than the rest, such as contractors
whose access should lapse after 30 days while staff keep 90. An account
manager may give an active [account group](account-groups.md) its own
rule. An account then stops at the **earliest** date any of its rules
gives: the partner's, or that of any active group it belongs to. So a group
rule only ever makes things stricter, never looser. Account managers are
still never stopped. Taking the account out of the group, turning the
group's rule off or retiring the group lifts that rule at once; nothing is
deleted.

A group rule works like the partner's: 7 to 3650 days or off, each change
naming the revision it replaces with an `AccountGroupInactivityChanged`
event, a repeat answered as a replay, and a rule turned on counting from
now, so no member stops the moment it is saved. Only an active group is
given a rule; a retired group's rule can still be turned off.

```sh
freightctl account-group-inactivity --tenant "$tenant" --partner "$partner" --token-file manager.token \
  --group-id "$group" --inactive-days 30        # read it; with --inactive-days, preview it
freightctl account-group-inactivity-set ... --group-id "$group" --inactive-days 30 --expected-revision 0
freightctl account-group-inactivity-set ... --group-id "$group" --inactive-days 0 --expected-revision 1   # off
```

Over HTTPS, `GET` and `PUT …/account-groups/{group}/inactivity` take and
answer the same fields as the partner's rule, with the group's ID. In the
browser, **Accounts → Account groups → Edit** shows the group's rule in
words under the group, previews a number of days and saves it.

Every place that names a stop date reads the same answer: sign-in, the
account list's `stops_at`, Attention's stopping accounts and stop notices,
which are mailed for the earliest date.

## Reactivate

`POST …/accounts/{account}/reactivate` with an empty JSON object, or
`freightctl account-reactivate --account-id …`, stamps the account as used
now and names the manager and an `AccountReactivated` event. The account's
definition and revision do not change. An account the rule has not stopped
is answered as it is, with `reactivated: false`, so a retry or a second
manager changes nothing. A revoked account cannot be reactivated
(`operation_state_conflict`).

In the browser, **Accounts** reactivates one account from its row, or
several at once: select them and choose **Reactivate…**, as after a
holiday. Only the stopped ones among the selection are reactivated, each by
the same command; the others are left as they are, and the notice counts
both. The native walk reactivates one stopped account from a selection that
also holds an account no longer stopped, and checks the database recorded
one `AccountReactivated` event, by the signed-in manager, for the stopped
account only.

## Where the stop notice goes

An account may carry one mail address for the notice that the rule will
stop it, like a forwarding address written on its folder. An account
manager sets any account's address and an account its own; another
account is refused. Each change names the revision it replaces (0 for an
account that never had one), and repeating the change that made the
current revision answers it again (`replayed: true`). An empty address
clears it and keeps the revision.

```sh
freightctl account-notice-set --tenant "$tenant" --partner "$partner" --token-file manager.token \
  --account-id "$id" --notice-address ops@partner.example --expected-revision 0
freightctl account-notice-status --tenant "$tenant" --partner "$partner" --token-file manager.token --account-id "$id"
```

In the browser, an account sets its own under **Sign-in security**
("Where your stop notice goes"), and an account manager sets any
account's under **Accounts** after **Review**. Over HTTPS: `GET` and
`POST …/accounts/{account}/notice-address`, the second with
`{"address": "…", "expected_revision": 0}`
([api/account-notices.openapi.json](api/account-notices.openapi.json)).
Migration 167 keeps the address in its own table under forced row
security. Its event, `AccountNoticeAddressChanged`, carries only the
address's SHA-256, so the journal never holds the address, and the
database refuses a change without that exact event.

## Mail the notice

An account manager turns notices on with how many days ahead to warn (1
to 30) and the operator's mail relay, the same `mail` block as
[attention digests](attention-digests.md) with `to` left empty: each
notice goes to its own account's address. The relay files are named by
reference and SHA-256 pin, and only the worker opens them, when it sends.

```sh
cat > notices.json <<'JSON'
{"lead_days": 7, "expected_revision": 0,
 "mail": {"address": "relay.corp.example:465", "server_name": "relay.corp.example",
  "ca_reference": "/etc/freightctl/relay-ca.pem", "ca_sha256": "<sha256>",
  "starttls": false, "user": "", "password_reference": "", "password_sha256": "",
  "from": "freightctl@corp.example", "to": ""}}
JSON
freightctl account-notice-settings-set --tenant "$tenant" --partner "$partner" --token-file manager.token --request-file notices.json
freightctl account-notice-worker --tenant "$tenant" --partner "$partner" --token-file manager.token --poll 1h   # or --once from a timer
```

`{"lead_days": null, "mail": null, "expected_revision": N}` turns them
off. In the browser the same switch is **Accounts** → **Unused accounts**
→ **Mail stop notices**: pick the days, fill in the relay your operator
gives you and choose **Turn stop notices on** (the CA and password are
named as files on the server with their SHA-256, never pasted in). Over
HTTPS it is `GET` and `POST …/account-notice-settings` with the same
JSON. The worker runs with an account manager's credential. Each pass
queues one notice for every account that has a notice address and that
the rule stops inside the window, never two for the same stop date, then
mails each due notice once. Think of a library writing "your card lapses
on Friday unless you visit": the message names the account's label and the
stop date, says how to keep it, never asks for a password and carries no
link. Its Message-ID is the notice's ID on every attempt. A relay's 250 is
`sent`, a 5xx is `failed` at once, and no answer or a 4xx retries after 5
s, 20 s, 80 s and so on (at most an hour, eight attempts). A notice whose
account was used since it was queued, whose address changed, or that can
no longer sign in is `superseded` and not mailed. Account managers are
never stopped, so they get no notice.

### See what became of each notice

Like a post office's receipts for registered letters, account managers can
read every notice, newest first: whose it was, the stop date, and what
happened. **Sent** means the relay accepted it (250). **Not delivered**
means the relay refused it, so check that account's address, or never
answered in eight tries, so check the relay with your operator. A relay
that the operator's [network rules](networks.md) do not allow, or whose name has
no address, is not asked at all, and the list says so. **Trying
again at …** names the next attempt. **Not sent** means it was no longer
needed: the account was used, its address changed, or it can no longer
sign in. **Waiting to be mailed** is the worker's next pass. The errors are
closed codes (`relay_refused`, `relay_unanswered`, `network_not_allowed`,
`relay_name_unknown`), never the relay's own words, and the list never shows the address.

```sh
freightctl account-stop-notices --tenant "$tenant" --partner "$partner" --token-file manager.token --limit 25
freightctl account-stop-notices --tenant "$tenant" --partner "$partner" --token-file manager.token --after "$next"
```

In the browser it is the **Recent stop notices** table under **Mail stop
notices**, ten at a time, with **Show older notices**. A notice that was
not delivered also puts its account in **Attention**, section **Stop
notices that did not arrive**, and in mailed attention digests, until the
account is used (which moves its stop date) or it stops. A notice is never
mailed twice for the same stop date, so fixing the address only helps the
next one: tell the person another way. The Prometheus alert
`FreightctlStopNoticesUndelivered` fires after an hour of that. Over HTTPS it is
`GET …/account-stop-notices?limit=25&after=…`, whose `next` names the last
notice on the page when older ones follow.

Migration 168 keeps the settings and the notices under forced row
security, visible only to account managers. The database itself
recomputes the account's stop date and current address before it queues
a notice, and refuses one outside the window. Each claim takes a
five-minute lease and raises a fence, and each outcome needs that fence
and its exact event. Events carry the address's SHA-256, never the address.

## Refusals

| Code | Status | Meaning |
| --- | --- | --- |
| `invalid_account_inactivity` | 400 | days outside 7 to 3650, a missing field, or a malformed preview |
| `invalid_account_command` | 400 | a malformed account ID or a non-empty reactivation body |
| `permission_denied` | 403 | only account managers read or change the rule, reactivate, or reach another account's notice address |
| `not_found` | 404 | no such account or group in this partner |
| `invalid_account_notice` | 400 | a malformed notice address or account ID, clearing an address never set, notice settings with days outside 1 to 30 or a relay with a fixed recipient, or a notice page whose `after` is not this partner's notice or whose `limit` is outside 1 to 100 |
| `revision_conflict` | 409 | the rule, the notice address or the notice settings changed since you read them; read them again |
| `operation_state_conflict` | 409 | the account is revoked, or the group is retired |

## How the database enforces it

Migration 155 adds two tables under forced row security:

- `account_inactivity_policies`: one row per partner. Only account managers
  write it, each change carrying its exact `AccountInactivityChanged` event
  and the next revision. A rule that stays on keeps its start, a rule turned
  on starts at the current time, and the row is never deleted.
- `account_activity`: one stamp per account. Its guard accepts only three
  writes:
  - an account stamping its own use at the current time, moving forward,
    while the rule still lets it be used, so a stopped account cannot
    restart itself;
  - an account manager's reactivation, with its exact `AccountReactivated`
    event;
  - the first stamp of a new account, written by a trigger on `credentials`
    as the isolated `freightctl_activity_writer` role from the new row
    itself.

Sign-in calls `freightctl_account_in_use` beside the existing revoked,
expired and guest checks, by token and by SSH key alike.

Migration 174 adds `account_group_inactivity_policies`, one row per group
under the same rules (account managers only, an exact
`AccountGroupInactivityChanged` event, one revision at a time, never
deleted), and refuses a rule for a retired group. One function,
`freightctl_account_stops_at`, gives the earliest stop date of the
partner's rule and the account's active groups' rules;
`freightctl_account_in_use`, the stop-notice guard, Attention and the
account list all read it. Sign-in asks before it knows who is signing in,
and group members are private to managers and the members themselves, so
the group part runs as the isolated `freightctl_group_reader`, which sees
only the caller's tenant and partner.

## Evidence and limits

- `TestGroupInactivityRuleStopsItsMembersSooner` (real PostgreSQL): with
  the partner at 90 days and a group at 30, a member unused for 40 days is
  refused at sign-in, shown inactive with the group's date and listed in
  Attention, while an account outside the group and a manager inside it
  are not; a member close to the group's date is sent its notice for that
  date; leaving the group, turning its rule off and retiring the group each
  lift it; bad, stale, unauthorized and retired-group changes are refused;
  and a rule row without its event is refused by the database.
  `TestAccountGroupInactivityOverHTTPS`,
  `TestAccountGroupInactivityCLISetsReadsAndLifts` and the native browser
  walk (`TestAccountInactivityNativeBrowserShowsReactivatesAndChangesTheRule`,
  which turns on a group's 14-day rule) cover the other surfaces.
  [Declarative partner configuration](partner-config.md) sets a group's
  rule as `account_inactivity` on the group.

- `TestAccountInactivityStopsUnusedAccountsUntilReactivated` (real
  PostgreSQL) covers:
  - token and SSH-key sign-in refused after forty days, and the manager
    exemption;
  - the stopped count and previews;
  - reactivation with its event, and the hourly renewal;
  - turning the rule off and on, changing its days, and a late account's
    full window;
  - refusing a revoked account;
  - six forged writes refused with privilege, check or reference errors,
    beside a valid self-stamp.
- `TestAccountInactivityOverHTTPS` drives the routes with CSRF and bearer
  tokens. `TestAccountInactivityCLISetsReadsAndReactivates` drives the CLI.
- `TestAccountNoticeAddressBelongsToTheAccountAndItsManagers`,
  `TestAccountNoticeAddressOverHTTPS` and `TestAccountNoticeCLISetsAndReads`
  cover the notice address, and the last two the notice settings. `TestAccountStopNoticesQueueOncePerStopAndSupersedeWhenUsed`
  covers queueing, claiming, superseding, the listing's pages and the
  database's refusals.
  `TestAccountStopNoticesByMailThroughAStockRelay` (build tag
  `securemailpeer`) mails a notice through stock nginx and a Python
  standard-library SMTP sink, and records a refused one as failed.
  `TestStopNoticesNativeBrowserShowWhatBecameOfEach` (sandboxed
  Chromium-family browser) reads twelve notices ten at a time, newest
  first, with each outcome in words, and must change nothing.
- `TestAccountInactivityNativeBrowserShowsReactivatesAndChangesTheRule`
  (sandboxed Chromium-family browser) shows a rule that stopped two
  accounts, reactivates one, previews 7 days (one stop) and refuses 6,
  saves 60 days, sets Worker's notice address from its review, turns stop
  notices on for 14 days, off, and on for 7 days, turns the rule off and
  sets the manager's own address from Sign-in security (2 axe checks).
  The database must then hold the reactivation, both rule revisions, both
  addresses with their events and the three settings revisions with the
  relay's pin in lower case and no recipient, all made by the signed-in
  manager.

Not yet done:

- separate rules for templates (groups have their own, [stricter rule](#a-stricter-rule-for-one-group)), and exemptions beyond managers;
- runs on native Linux and Windows, owed by CI.
