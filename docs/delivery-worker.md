# Send what is approved

An approved delivery is a decision, not yet a transfer. A **delivery worker**
carries it out: it sends whatever has been approved as soon as it is due, and
keeps trying while a partner's server is away.

ELI5: the postmen of one office. They take what lies ready, one parcel for each
partner in turn. One rings at a new door and comes back later where nobody
opened. However long one of them waits at a slow partner's door, another stays
free for everybody else. The parts of one job are carried in their order. Where
nobody is sure that a parcel was taken they look, and never leave a second one.

[`freightctl worker`](worker.md) does the same and also follows schedules and fetches
files. Use it unless you want these jobs in processes of their own.

## Start one

One worker serves a whole workspace. It gets an account of its own whose only
permission is `operate`. In the browser choose **Accounts**, then **New account**,
the root `/` and `operate`, or on the command line:

```sh
freightctl token --token-file .private/worker.token
echo '{"operation":"create","account_id":"'$(uuidgen | tr A-Z a-z)'","expected_revision":0,"policy":{"label":"Delivery worker","namespace_root":"/","permissions":["operate"]}}' > .private/worker.json
freightctl account-create --tenant "$tenant" --partner "$partner" --token-file .private/manager.token \
  --new-token-file .private/worker.token --request-file .private/worker.json --idempotency-key delivery-worker
```

Then start it on a machine that reaches the custody storage:

```sh
freightctl delivery-worker --all-accounts --dsn-file .private/pg-runtime.dsn --storage .private/custody \
  --token-file .private/worker.token --tenant "$tenant" --partner "$partner"
```

It runs until it is stopped, with a pause of five seconds (`--poll`, one
second to one minute) between rounds in which nothing was due. With `--once`
each delivery that is due gets one turn, and then it ends; that suits a job
scheduler.

Each attempt is one line of JSON on standard output:

```json
{"delivery_id":"…","state":"succeeded","code":"remote_file_integrity_observed","attempts":1}
{"delivery_id":"…","run_id":"…","account_id":"…","state":"retry","code":"receiver_connection_failed","attempts":3,"next_at":"2026-12-25T07:50:41Z"}
```

`account_id` is the account that approved it. Several workers may work side by
side.

### In the owner's place

ELI5: an office has one postman, not one for each desk. He carries what lies in
the trays for outgoing mail. He writes no letter, opens none and decides nothing,
and the book says of every letter who sent it and who carried it.

An account with `operate` and the whole workspace (`/`) as its folder carries out
what other accounts approved. For each delivery freightctl takes the place of its
owner, and asks everything that it would ask the owner: whether the account is
alive, has the rights and the authority of the moment of approval, whether the
approvals hold and the connection is active. Each step in the book has the owner
as `actor_id` and the worker's account as `operated_by`.

- In that place the worker has three rights of the owner: `read`, `deliver` and
  `workflow_execute`. It can approve nothing, make no delivery and no connection
  in the owner's name. If the owner has `admin`, the worker may read the approved
  file also where it belongs to somebody else in the workspace, and does nothing
  else with that right.
- For itself the account sees no delivery, no run and no file. PostgreSQL tells
  it which delivery is next, whose it is and to which server it goes.
- A stolen credential of such an account can therefore only do what the worker
  does: send what was approved, to the servers for which it was approved.
- An owner who may not manage connections has uncertain outcomes looked up as
  well.
- An operator that sends for somebody counts as [use of that
  account](account-inactivity.md).

People who sign in through an identity provider are signed in for minutes. What
they approved in the evening is sent at night if the workspace has a
[rule for what people leave behind](link-grace.md): so many days after their latest
sign-in, and the consent of a second person holds as long. Without the rule the
worker says that something waits (`owner_access_changed`), and sends it after their
next sign-in. It says the same when the owner's rights were changed since; then the
delivery has to be approved anew.

### For one account only

Without `--all-accounts` a worker acts for the account whose credential it has. That
account needs `read` and `deliver` at the root `/`, `workflow_execute` for workflow
runs, and `connections_manage` with `admin` to look up uncertain outcomes.

## What it takes up

| A delivery that | What the worker does |
| --- | --- |
| is approved (`queued`), or waits (`retry`) and its time has come | sends it, like `delivery-work` or `workflow-work` |
| is a step of a workflow run | sends it when every step before it has succeeded |
| was left by a worker that disappeared | takes it over once the old lease has run out |
| has an uncertain outcome (`ambiguous`) of the last 24 hours | looks at the receiver whether the exact file is there, soon at first and then at least every half hour, and never sends it again. AS2 has no such question; its receipt decides |
| still needs a second person's approval | says how many there are (`independent_dispatch_approval_required`) and goes on with the others |
| belongs to an account that may not send now, or has other rights than when it was approved | says how many there are (`owner_access_changed`, with `--all-accounts`) and goes on with the others |
| cannot be tried at all, for example because its connection was revoked | says so once (`attempt_not_possible`, with the reason) and asks again after five seconds, a minute, and then up to every five minutes |

Every attempt passes the same checks as one started by hand: current rights,
approvals, the source file, the network rules, lease and fence. The worker
adds none and skips none.

## Several files at once, and who comes first

A worker sends up to four files at the same time (`--at-once`, 1 to 10). As soon
as one of them has arrived it asks what comes next: the server that has waited
longest for its turn, and there the file that has waited longest. So a partner
with a thousand files does not hold up the others.

- One server never gets all four, but at most three. However slow its line is,
  one hand stays free for everybody else.
- Where nobody opened the last time, or where this worker has not been yet, one
  hand rings alone. If nobody opens, the worker does not ring there again for
  ten seconds, however many files wait for it.
- Looking up uncertain outcomes takes turns with sending in the same way.

The whole installation has thirty-two sending places, for all workers and
commands together, and one partner workspace may use eight of them. While no
place is free a worker waits for one; no delivery loses an attempt by it.
Every other freightctl process, `serve` included, sends two files at a time.

A worker needs up to three PostgreSQL connections for each file that it sends at
once, and never opens more than `3 × --at-once + 2`. The other processes open
at most eight each. Count them together when you set PostgreSQL's
`max_connections`.

An account can have ten thousand deliveries open, from a draft to an uncertain
outcome. That leaves room for the files that wait while one partner is away.
More are refused until some have arrived: `evidence_bound_exceeded`, and in a
schedule `delivery_capacity`, where the files are taken up later.

## How long a delivery keeps trying

| After attempt | It waits |
| --- | --- |
| 1, 2, 3 … | 2, 4, 8 … seconds, twice as long each time |
| 11 and later | half an hour |
| 60 | it gives up: `blocked` with `attempt_budget_exhausted` |

That is about a day, so a partner's maintenance night costs nobody anything,
and a file arrives at the latest half an hour after the server is back. A
schedule's execution cutoff ends it earlier. The account that approved a
delivery sees in the browser, under **Approvals**, why it waits and until when;
Attention and the run's timeline show the same.

These sixty attempts are for failures before the receiver could take the file.
Once a file may have been published, a lost answer ends in `ambiguous`, and
nothing is sent again by itself.

## Large files, and partners far away

A partner's server may be a tenth of a second away and back. If freightctl
waited for the answer to each piece of 32 KiB, no line could carry more than
320 KiB a second to it. So up to 64 pieces are under way at once over SFTP, in
the order of the file, as with the stock `sftp` program.

One attempt may last 90 seconds, plus the time that the file needs to cross a
slow line of a quarter of a megabit three times. It is sent once, and read back
under its temporary and its final name.

| File | One attempt may last |
| --- | --- |
| up to 1 MB | about 90 seconds to 3 minutes |
| 64 MiB | about 1 hour and 45 minutes |
| 1 GiB | about 27 hours |

- A server that says nothing for a minute is given up sooner.
- When the time is up the attempt says so (`attempt_time_exceeded`), and the
  delivery is tried again. If the partner may have the file already, the
  outcome is `ambiguous` and is looked up.
- An attempt inside an HTTPS request (`POST …/work`) has 80 seconds, because the
  server answers a request within 90. Use a worker for files that need longer.
- When you stop a worker in the middle of a file, it hands the delivery back at
  once (`attempt_interrupted`). If its machine dies, another worker takes over
  after half a minute, or after two minutes if the attempt had lasted longer
  than a minute.

While a file is on its way the worker asks PostgreSQL four times a second
whether it may go on, and always right before a step that the partner can see.
So a withdrawn approval or a revoked connection stops a transfer within a
quarter of a second, and never lets a file be published.

### When the line breaks in the middle of a file

ELI5: when a van breaks down half way, nobody carries the boxes back. The next
van brings the rest. At the end somebody counts all the boxes, and only then the
door is opened.

A file goes to the partner under a temporary name first. If an attempt breaks
off, freightctl records how many bytes the partner has confirmed, and the next
attempt goes on there:

| Protocol | The next attempt |
| --- | --- |
| SFTP | gives the temporary file its own number and sends the rest |
| FTPS | asks how long the temporary file is (`SIZE`) and sends the rest (`REST` and `STOR`) |
| WebDAV | takes the temporary file if all of it is there and only the answer was lost. Otherwise it removes exactly that file and sends it again, because WebDAV has no standard way to go on |
| S3 | keeps every part that the service already has |
| OFTP2, PeSIT | restarts where the partner agrees |
| Azure, Google Cloud Storage, SharePoint, SMB | starts again with the first byte |

So a large file also arrives on a line that breaks every few minutes, and no heap
of half files is left with the partner.

The file gets its final name only after all of it was read back and had the right
SHA-256. Somebody may have changed the half file in the meantime; it shows here.
Then the temporary file is thrown away, and the next attempt starts with the first
byte (`receiver_stage_integrity_failed`).

The next attempt also starts with the first byte if the worker of the last one
disappeared. That worker may only be frozen and still have the file open. What it
writes later must not reach a file that has its final name by then, so the old
temporary file is removed and a new one begun.

One temporary file can stay behind: when a delivery is cancelled in the middle
of a file, when it gives up while the partner cannot be reached and nobody starts
a new round, or when the partner's last answer was lost and the file was found by
looking. Its name begins with `.freightctl-` and the delivery's ID.

## Try again now

You need not wait for the next attempt, for example when the partner calls to
say that the server is back. In the browser choose **Review trying again now**
on the delivery, or **Try again now** in the list of **Runs**. The commands are:

```sh
freightctl delivery-retry --delivery-id "$delivery" --definition-hash "$hash" \
  --expected-revision "$revision" --idempotency-key "$key" …
freightctl workflow-retry --run-id "$run" --definition-hash "$workflow_hash" \
  --expected-revision "$revision" --idempotency-key "$key" …
```

and over HTTPS `POST …/outbound-deliveries/{delivery}/retry` and
`POST …/workflow-runs/{run}/retry`. The delivery is then due at once. One that
has given up starts a new round of sixty attempts. Neither can deliver a file
twice, because a delivery waits or gives up only while nothing was published.
An uncertain one is refused: look it up first with `delivery-reconcile`.

`delivery-retry` needs the management of deliveries (`admin` and
`connections_manage`); `workflow-retry` needs `workflow_execute`, `read` and
`deliver`.

## Where a second person has to agree

With [dispatch approvals](outbound-dispatch-approvals.md) the reviewer agrees to
a number of attempts, which the review shows: sixty. It is counted over the
delivery's whole life, so a new round cannot stretch the consent. When it is
used up, `delivery-retry` answers `dispatch_approval_required`; create the
delivery again and ask for a new approval. Consents given before schema 208
name eight attempts, and cover eight.

## When PostgreSQL is away

The worker says `database_unavailable` once and goes on when it is back. A
delivery that was under way is taken up again after its lease has run out.

## What was tried

`internal/workflow` (tags `integration sshpeer`), with a door in front of a
stock OpenSSH that the test shuts and opens:

- `TestDeliveryWorkersOutlastAPartnersOutage`: two workers side by side; the
  open partner is served, the steps of a run keep their order, and the waiting
  files arrive by themselves after the door opens, each exactly once.
- `TestEveryPartnerHasItsTurn` and `TestALongLineCostsNoMoreThanItsHead`: more
  files than one round takes wait behind a closed door, and every other partner
  still has its turn at once. Of six thousand waiting files PostgreSQL reads
  fewer than two hundred to say what comes next.
- `TestASlowPartnerLeavesAHandForTheOthers` and `TestOneHandRingsAtANewDoor`: a
  partner on a slow line gets two of three hands, and a small file for somebody
  else, queued much later, arrives meanwhile.
- `TestOneWorkerCarriesWhatEverybodyApproved`, `TestAnOperatorDecidesNothing`,
  `TestWhatPeopleApprovedOutlastsTheirSignIn` and
  `TestAnOperatorSettlesALostAnswerForItsOwner`: one worker sends for two people,
  and has none of their other rights; what they approved arrives twenty hours after
  their sign-in with the rule, and waits without it.
- `TestADeliveryGivesUpAfterSixtyAttemptsAndStartsAnewWhenAsked`,
  `TestARunIsTriedAgainWhereItStood` and
  `TestAConsentCoversItsNumberOfAttempts`: the limits above, also against
  forged rows in PostgreSQL.
- `TestADeliveryWorkerSettlesALostAnswerByLooking`: the partner's last answer is
  cut off after it took the file; the worker finds the file and settles it.
- `TestALargeFileReachesAPartnerFarAway`, `TestASlowLineHasTheTimeItNeeds` and
  `TestAnAttemptWhoseTimeIsUpSaysSo`, over a line in front of the same OpenSSH
  that the test makes long, slow or silent: 32 MiB cross a line of 100 ms three
  times in about 15 seconds, where one piece at a time needed six minutes; an
  attempt of two minutes on 64 KiB a second arrives.
- `TestAnInterruptedFileGoesOnWhereItStopped`: the line breaks after every three
  megabytes. A file of 10 MiB arrives in five to eight attempts, and nothing is
  left behind.
- `TestANewRoundGoesOnWhereTheLastStopped`,
  `TestALineThatBreaksWhileReadingLosesNothing`,
  `TestAChangedHalfFinishedFileIsThrownAway` and
  `TestAFrozenWorkerCannotReachThePublishedFile`: the rules above for the half
  file. `TestNoTemporaryFileIsForgotten` (`internal/delivery`) loses each single
  answer of the server while an attempt takes up the files of earlier ones.

The same against an independent pure-ftpd is in
[FTPS sending](protocols/ftps-sending.md).
`TestTheDeliveryWorkerCommandSendsWhatIsApproved` (`cmd/freightctl`) runs the
command as a process and stops it by a signal, and two browser walks press the
buttons. Not shown: a real outage of hours, and workers on several machines.
