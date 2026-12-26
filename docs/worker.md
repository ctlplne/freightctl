# One worker for everything that is due

`freightctl worker` carries out whatever the people of a workspace have approved:
it follows their schedules, fetches what partners put out, and sends files.

ELI5: an office has one mail room. It keeps everybody's diary, knows which parcel is
due where, fetches and brings. It decides nothing. Whoever wants something sent or
fetched regularly writes it into the diary, and somebody with the right to do so
signs it.

## Start it

It needs an account of its own whose only permission is `operate`. In the browser
choose **Accounts**, then **New account**, the root `/` and `operate`, or on the
command line:

```sh
freightctl token --token-file .private/worker.token
echo '{"operation":"create","account_id":"'$(uuidgen | tr A-Z a-z)'","expected_revision":0,"policy":{"label":"Worker","namespace_root":"/","permissions":["operate"]}}' > .private/worker.json
freightctl account-create --tenant "$tenant" --partner "$partner" --token-file .private/manager.token \
  --new-token-file .private/worker.token --request-file .private/worker.json --idempotency-key worker
```

Then start it on a machine that reaches the custody storage:

```sh
freightctl worker --dsn-file .private/pg-runtime.dsn --storage .private/custody \
  --token-file .private/worker.token --tenant "$tenant" --partner "$partner"
```

It runs until it is stopped. You need no second process for a new schedule or a new
person. Several workers may run side by side, on one machine or on several: leases and
fences in PostgreSQL decide who does what, and nothing is done twice.

The [evaluation deployment](containers.md) starts one by itself.

## What it does

| What is due | What the worker does |
| --- | --- |
| a [schedule](scheduled-workflows.md)'s time has come | starts its runs, or notes that a partner's file is expected now |
| a [partner's file is expected](scheduled-collections.md) | looks for its ready manifest as often as the schedule says |
| the manifest is there | starts the collection of exactly the files that it names |
| a [collection](collection-workflows.md), also one that somebody started by hand | fetches the files, checks length and SHA-256, and starts the runs that send them on |
| a run with [processing steps](workflows.md) | does the next one |
| an approved [delivery](delivery-worker.md) or the next step of a run | sends it, and keeps trying for about a day |
| an outcome that is uncertain | looks at the partner's server whether the file is there |

Each thing that happens is one line of JSON on standard output, with the account that
approved it:

```json
{"account_id":"…","schedule_id":"…","occurrence_id":"…","state":"started","code":"awaiting_source_arrival"}
{"account_id":"…","collection_id":"…","run_ids":["…"],"state":"captured","code":"batch_captured"}
{"account_id":"…","delivery_id":"…","run_id":"…","state":"succeeded","code":"remote_file_integrity_observed","attempts":1}
```

What cannot be done now is said once, with its reason, and asked again after five
seconds, ten, and then up to every five minutes. Meanwhile everything else goes on.

## In the owner's place

The worker's account sees no schedule, no file and no run of its own. For each thing
it takes the place of the person who approved it, and freightctl asks everything that
it would ask this person: whether the account is alive, has the rights and the
authority of the moment of approval, and whether the approvals and the connection
still stand. Each step in the book has the person as `actor_id` and the worker's
account as `operated_by`.

| It does | with these rights of the owner, if the owner has them |
| --- | --- |
| sending | `read`, `deliver`, `workflow_execute` |
| schedules, fetching, processing | the same and `write`, `list`, `check_run` |

It can approve nothing, activate no schedule, and make no connection, no workflow and
no account in anybody's name. A stolen credential of the worker can therefore start,
fetch and send only what somebody approved, from and to the servers for which it was
approved. More about this is said in [Send what is
approved](delivery-worker.md#in-the-owners-place).

People who sign in through an identity provider are signed in for minutes. With a
[rule for what people leave behind](link-grace.md) their schedules go on for so many
days after their latest sign-in. Without the rule they pause, and go on after the
next one.

## How much at once

| Flag | Meaning |
| --- | --- |
| `--at-once` | files sent at the same time, 1 to 10; 4 without the flag. One server gets at most one less |
| `--fetches` | collections that run at the same time, 1 to 4; 2 without the flag |
| `--poll` | pause after which it asks again when nothing was due, one second to one minute; 5 seconds without the flag |
| `--once` | does what is due now and what follows from it, and ends; for a job scheduler |

Two more hands only look at partners' folders, so a large file that is being fetched
holds up no schedule.

The worker never opens more PostgreSQL connections than three times (`--at-once` +
`--fetches` + 2) and two more: 26 without the flags.

## Stopping, crashes and outages

- **You stop it** (`SIGTERM` or Ctrl-C): it hands back at once what it was doing, and
  the next worker goes on there.
- **Its machine dies:** another worker, or the same one after a restart, takes over
  when the lease has run out, after 30 seconds to two minutes.
- **PostgreSQL is away:** it says `database_unavailable` once and goes on when it is
  back.
- **A partner is away:** see [how long a delivery keeps
  trying](delivery-worker.md#how-long-a-delivery-keeps-trying); a collection does the
  same.
- **Its own account is revoked:** it ends with an error, and everything waits for the
  next worker.

## The other workers

`freightctl worker` includes `delivery-worker --all-accounts`. The
[`workflow-schedule-worker`](scheduled-workflows.md#one-schedule-only) follows one
schedule with the credential of its owner.

These have a different job and an account of their own, because each may do something
that this worker must not:

| Command | Job |
| --- | --- |
| [`check-worker`](intake.md#files-of-other-accounts-and-checks-that-run-by-themselves) | checks received files that are held |
| [`notify-worker`](notifications.md) | tells people that a file was published |
| [`retention-worker`](retention.md) | deletes what has expired |
| [`attention-digest-worker`](attention-digests.md) | mails people their open matters |
| [`account-notice-worker`](account-inactivity.md) | warns before an unused account is closed |

## What was tried

`internal/workflow` (tags `integration sshpeer`), with a stock OpenSSH as the partner:

- `TestOneWorkerFollowsEverybodysCalendars`: two people have calendars, one of them
  signed in through a provider twenty hours ago. The partner puts one file out three
  seconds late. One worker fetches and sends it, sends the other person's file on
  time, and does a collection that was started by hand. Each file arrives once, and
  each step in the first person's name says who did it.
- `TestTheCalendarWorkerEndsWhenNothingIsDue`: with `--once`; also that nobody else may
  ask PostgreSQL for everybody's calendars.
- `TestManyCalendarsCostNoMoreThanWhatIsDue`: with five thousand schedules, arrivals and
  collections of earlier nights, PostgreSQL reads fewer than a hundred rows for the two
  that are due.
- `TestTenThousandOpenRunsCostOnePage`: ten thousand runs wait for a partner. The worker
  looks at two hundred of them at each question, and still finds the one that goes on
  without a transfer.
- `TestASilentPartnerHoldsUpNobodysCalendar`: a partner's server takes the connection
  and says nothing; a schedule starts meanwhile.
- `TestAPauseHoldsEverybodysCalendar`: what comes due while the partner's automation is
  [paused](partner-automation.md) waits, is said once, and starts after the pause.

`TestTheWorkerCommandDoesEverythingThatIsDue` (`cmd/freightctl`) runs the documented
commands as a process, and stops it by a signal. Not shown: workers on several
machines.
