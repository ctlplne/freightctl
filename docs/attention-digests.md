# Mail me my Attention list

The **Attention** tab is a to-do list computed for you: sign-up requests
waiting, accounts the unused-accounts rule is about to stop, credentials
and partner certificates expiring, deliveries needing a decision, and more
([Attention](development.md)). You have to open it to see it. An
**attention digest** mails you the list on a cadence, so that someone who
does not live in freightctl still hears when something needs them.

ELI5: a digest is a note through your letterbox. Every few hours, if
anything on your list needs you, it says how many things are in each part
and when the soonest is due. It never says what they are: no names,
labels, paths or file contents. Some of those words come from strangers
(a sign-up request's name could say "urgent: approve at evil.example"), and
a mailbox is not where you act anyway. You open freightctl to see and act.

## What a digest says

```text
Subject: freightctl: 3 things need attention

Your freightctl Attention list, as your account sees it at 2026-12-18T22:00:00Z,
looking 24h0m0s ahead:

  Sign-up requests waiting for you: 2 (soonest 2026-12-19T22:00:00Z)
  Accounts stopping unless used: 1 (soonest 2026-12-18T21:00:00Z)

Open Attention in freightctl to see and act on them. This message carries
counts only: never names, labels, paths or file contents.
```

- Only sections your own account may read are counted, as on the Attention
  tab, and empty sections are left out.
- A digest may name the only sections it counts, for example just expiring
  partner certificates and held files. The message then begins "This digest
  counts only: ..." and leaves every other section out, and a window in which
  only other sections hold anything has nothing to report. A digest that
  names none counts every section its account can read.
- A section holding more than the 20 items Attention lists says "or more".
- The Message-ID is the run, the same on every attempt, so a mailbox can
  spot a repeat after a lost reply.

## How it runs

Each digest has a cadence (`every_seconds`, one hour to one week) and a
look-ahead (`horizon_seconds`, one hour to ninety days). Its first window
is due when it is made.

`attention-digest-worker` runs with your account's own credential, so the
list it reads is exactly what you may see. On each pass it does three
things:

1. **Queues** each due window as one run and moves the digest to its next
   window after now. A digest nobody ran for a week queues one run, not a
   week of them.
2. **Claims** a due run under a lease of at most five minutes and a fence,
   as file notifications do. A second worker cannot send the same run, and
   a late one cannot overwrite a newer outcome.
3. **Reads** your Attention list and acts on it:
   - an empty list is recorded as `nothing_to_report`, and nothing is
     mailed;
   - otherwise one message goes through the relay. The relay's 250 is
     `sent`. A 5xx is `failed` at once. A 4xx or no answer is retried after
     5 s, 20 s, 80 s and so on (at most an hour apart), up to 8 attempts.

A run whose digest was revoked, or that a newer window overtook, is
`superseded` instead of sent, so you never get yesterday's list after
today's. Every outcome commits with its event in one transaction.

## Set one up

Making a digest configures an outbound relay. As for
[file notifications by mail](notifications.md#notify-by-mail), only an
administrator or a connections manager may. The relay channel is the same
shape as there: an address the operator's [network rules](networks.md)
allow, the certificate name and pinned CA,
implicit TLS or STARTTLS, optional AUTH PLAIN with the password by
reference and pinned by SHA-256, and one recipient. Each account may have
up to four active digests.

```sh
cat > digest.json <<'JSON'
{"horizon_seconds": 86400, "every_seconds": 14400,
 "mail": {"address": "relay.corp.example:465", "server_name": "relay.corp.example",
  "ca_reference": "/etc/freightctl/relay-ca.pem", "ca_sha256": "<sha256>",
  "starttls": false, "user": "", "password_reference": "", "password_sha256": "",
  "from": "freightctl@corp.example", "to": "partner-admin@corp.example"}}
JSON
freightctl attention-digest-create --tenant "$tenant" --partner "$partner" \
  --token-file manager.token --request-file digest.json
freightctl attention-digest-worker --tenant "$tenant" --partner "$partner" \
  --token-file manager.token --poll 5m            # or --once from a timer
freightctl attention-digest-list   --tenant "$tenant" --partner "$partner" --token-file manager.token
freightctl attention-digest-revoke --tenant "$tenant" --partner "$partner" --token-file manager.token --digest-id "$id"
```

Add `"sections": ["partner_certificate_expiry", "held_files"]` to mail
only those sections. Names are the Attention section kinds
(`credential_expiry`, `report_schedule_overdue`, `report_windows_missed`,
`delivery_attention`, `held_files`, `collection_missing`, `arrival_missing`,
`partner_certificate_expiry`, `guest_registration_requests`,
`accounts_stopping`, `stop_notices_failed`, `storage_near_limit`), each once. They are kept in the list's order, and the
database refuses any other choice. A digest's sections are part of its
definition and never change; stop it and make another to choose again.

`storage_near_limit` counts who has used 80 percent of what it may store
([full storage](storage-full.md#a-warning-before-a-limit-is-reached)). That is
written down beside the files, so the worker must run where it can read them:
add the servers' `--storage` directory and `--max-stored-bytes` to
`attention-digest-worker`. A worker without them says so when it starts. If a
digest names that section and the worker cannot check it, a mail about other
sections says "Not checked: Storage nearly full". With nothing else to mail,
the run is tried again and ends as failed with `attention_unavailable`. It is
never recorded as "nothing to report".

Repeating a create with the same `digest_id` and definition answers the
same digest (the same sections in another order count as the same). The
same ID with another definition is refused.

Over HTTPS, `POST …/attention-digests` takes the same JSON, with
`digest_id` required: choose one (any UUID) before you send, so a retry
after a lost answer gets the same digest back instead of a second one.
The same rule applies: only an administrator or a connections manager may
make one, because it names relay files on the operator's host. freightctl
stores those names and their SHA-256 pins; it does not open the files
until the worker sends, and a file that no longer matches its pin stops
the send. A browser session also needs its CSRF token. The answer is the
digest as `GET …/attention-digests` lists it; 403 means the account may
not name a relay, 400 (`invalid_attention_digest`) a request the CLI
would refuse too, and 409 the same `digest_id` with another definition.

In the browser, an administrator or connections manager uses **Mail this
list** under **Mailed to you** on the Attention tab: the recipient, how
often, how far ahead, the sections (none ticked means every section), and
the operator's relay settings, the same fields as `mail` above. The form
picks its `digest_id` when it opens, so sending it again after a lost
answer gets the same digest back. Other accounts do not see the form.

## See and stop yours

Anyone can see and stop their own digests:

- **Browser:** the **Attention** tab's **Mailed to you** section lists
  each digest (recipient, how often, how far ahead it looks, the next
  window, which sections it mails and what the latest run came to). **Stop**, after a confirmation,
  revokes it.
- **HTTPS:** `GET …/attention-digests` lists the caller's own digests with
  their five latest runs. `POST …/attention-digests/{digest}/revoke`, with
  an empty JSON object, stops one; repeating it changes nothing.
  [api/attention-digests.openapi.json](api/attention-digests.openapi.json)
  has the contract.

Another account's digest answers 404.

## How the database enforces it

Migration 158 adds `attention_digests` and `attention_digest_runs` under
forced row security.

- **A digest** is made only by its owner, who must be an outbound
  connection manager, with its first window now and its exact
  `AttentionDigestCreated` event. It keeps its definition. It moves only
  past a window it has just queued, to its next window after now (never
  back, never one window at a time behind the clock). It is revoked once,
  with `AttentionDigestRevoked`, and never deleted.
- **A run** is queued only by the owner's worker, for the digest's current
  window, with `AttentionDigestDue`. Claims take only a free, due run for
  at most five minutes. Each outcome needs the claim's lease and fence and
  its exact event. A `sent` run must name the relay's 2xx and at least one
  item; `nothing_to_report` names zero items and no status.

## Evidence and limits

- `TestAttentionDigestsQueueOneRunPerWindowAndRecordOutcomesUnderTheFence`
  (real PostgreSQL) covers:
  - malformed digests refused, and a reader refused;
  - replay and conflict for a repeated create;
  - one run per window, and one run after ten idle hours;
  - claims under the fence, with a finished run never finished again;
  - a retry not claimed early, and a revoked digest's run superseded;
  - six forged writes refused beside a valid read.
- `TestDigestMessageCarriesCountsOnly` shows counts, soonest times and "or
  more", hidden and empty sections left out, and no labels or IDs, even
  hostile ones.
- `TestAttentionDigestsByMailThroughAStockRelay` uses stock nginx and a
  Python SMTP sink:
  - two digests delivered, over implicit TLS and over STARTTLS with AUTH
    PLAIN, and one recipient refused with 550 and recorded failed;
  - the same window sends nothing again, and a revoked digest queues
    nothing;
  - an empty list mails nothing.
- `TestAttentionDigestCLICreatesListsWorksAndRevokes` drives the four
  commands.
- `TestAttentionDigestsOverHTTPS` lists, revokes and makes digests over
  HTTPS. It covers CSRF, a non-empty body, an unknown or another account's
  digest and repeated revocation; for making one, a reader (403), a
  missing `digest_id`, an unknown field or section (400), a repeat that
  answers the same digest, and the same ID with another cadence (409).
- `TestAttentionDigestNativeBrowserListsAndStops` runs in a sandboxed
  browser. Mailed to you lists the digest, a cancelled confirmation keeps
  it, and Stop mailing revokes exactly it, by the signed-in manager. Then
  the manager makes a third digest through **Mail this list** with two
  sections; the database holds exactly what the form showed, owned and
  created by that manager.

Not yet done:

- runs on native Linux, owed by CI.
