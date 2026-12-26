# Scheduled workflows

A schedule selects complete, published file revisions and queues the same typed workflow used by manual runs. A separate [worker](worker.md) executes those intents. It uses the ordinary file permissions, current connection and key checks, transfer leases, retry limits and independent dispatch approval. A schedule cannot approve a file on a reviewer's behalf.

Each schedule family claims a file revision once, including across configuration versions. Renaming a file or keeping its size unchanged does not make it new input. An interrupted upload is not published input. The selector requires the accepted-file event and the current published-path event to precede the occurrence's due time; backdating a file's displayed modification time cannot change that fact. It checks current read/list/traversal permissions and required intake checks before claiming bytes.

## Prepare and activate

Open **Schedules**, choose an approved workflow, source folder and filename pattern, then configure the calendar and processing bounds. The workflow picker shows current-authority approved definitions owned by this account. Preview displays the receiver effects and their fingerprints, local times and corresponding UTC instants. Previewing and saving a draft make no receiver contact.

Review the exact metadata before saving. The definition hash is its fingerprint: changing the source rule, receiver effects, calendar, account authority or processing bounds changes that fingerprint. Saving creates an immutable version. A separate activation decision authorizes a worker to claim matching future file revisions. The reviewer must have the existing workflow approval and execution permissions; a saved draft alone grants no sending authority.

Activation of a newer version suspends the previous active version. Previously claimed revisions and queued delivery meanings stay intact. They are not silently moved to the new settings or claimed again. To roll back configuration, prepare a new reviewed version using the earlier settings. Suspension/revocation stops further sending under that version; it cannot recall receiver bytes.

### Keep selections in Git

A schedule's selection can live in the partner's declarative configuration
file ([workflows and schedules in the file](partner-config.md#workflows-in-the-file)):
`config-plan` previews it as drafting would and lists the schedule when its
newest version differs, and `config-apply` drafts exactly that version.
Activating it stays the ordinary decision above.

## Calendar contract

The calendar contains an IANA time-zone name, an explicit UTC start/end horizon, local clock times, permitted weekdays and explicit holiday dates. Weekdays use Sunday=0 through Saturday=6. Clock times use `HH:MM:SS`; holiday dates use `YYYY-MM-DD` in the selected zone. No remote calendar is fetched.

Preview records the selected zone's concrete UTC offset intervals inside the hashed definition. Execution uses those frozen intervals. A host time-zone update cannot silently move an approved job. A changed legal time-zone rule requires a new preview and approval. Go's bundled zone-data fallback is included for installations without host zone files; native minimal-install qualification remains separate.

Missing local times during a forward clock change are skipped. Repeated local times during a backward change explicitly choose `first`, `second` or `both`. The preview shows both the local label and actual UTC instant, so two repeated clock labels cannot be confused. The same mechanism covers changes other than one hour and skipped civil dates.

A calendar horizon is bounded to `5 × 366` days, with at most 96 local clock times, seven weekdays, 512 explicit holidays and 64 frozen offset intervals. Oversized calendars are rejected without truncation. Renew the horizon through a new reviewed version. These are processing bounds, not commercial edition limits.

## Missed runs, cutoffs and capacity

- `skip` discards due starts outside `late_start_grace_seconds`; ordinary polling jitter inside that grace is allowed. A skipped range records its endpoints without inventing a count of individual runs.
- `latest` discards earlier due occurrences and considers only the most recent one. Its execution cutoff still applies.
- `all` considers every due occurrence in order, within `max_catch_up` per request. The durable cursor retains the remaining backlog for another bounded pass.

`execution_deadline_seconds` defines the sender's cutoff after a due time. Admission, direct CLI sending, lease checks, streaming and publication all recheck it. This is a boundary on sender authorization, not proof that a downstream business system finished by a deadline. An expired occurrence records a missed decision and consumes no file revision. A queued intent that reaches its cutoff retains its history; it is not automatically rebound or resent under a later occurrence.

`max_active_runs` and `max_files_per_occurrence` bound admission. The ordinary per-actor delivery capacity also applies. A full queue leaves the due cursor in place; it does not consume a file or acknowledge new work. Replacing a version stops its old queued authority and preserves its input claims. Current active-run accounting does not let an inactive version's unsendable queue occupy the replacement's admission slots.

The configured bounds allow 1–100 catch-up decisions, 1–64 current active runs and 1–64 files per occurrence. The execution cutoff is 1–604800 seconds; skip grace is 1–3600 seconds and cannot exceed that cutoff. Within the cutoff each transfer has the ordinary [sixty attempts](delivery-worker.md#how-long-a-delivery-keeps-trying).

## Run the worker

One worker for the whole workspace follows every active schedule, whoever approved it:

```sh
freightctl worker --dsn-file .private/pg-runtime.dsn --storage .private/custody \
  --token-file .private/worker.token --tenant "$tenant" --partner "$partner"
```

[One worker for everything that is due](worker.md) says how to give it an account. A new
schedule needs no new process: it starts when somebody activates it.

## Schedules on the command line

All CLI operations use protected database/token references and the ordinary tenant, partner and storage flags. Use `workflow-schedule-workflows`, `workflow-schedule-preview`, `workflow-schedule-draft`, `workflow-schedule-status`, `workflow-schedule-list`, `workflow-schedule-history` and `workflow-schedule-occurrence` to inspect metadata. Version controls are `workflow-schedule-activate`, `workflow-schedule-suspend` and `workflow-schedule-revoke`. They require the exact definition hash and expected revision in a bounded `--request-file`, plus `--idempotency-key`.

`workflow-schedule-tick` takes `{"limit":1}` and queues metadata only. The limit cannot exceed the configured catch-up bound. A lost response is retried with its original operation key; the first response and replays use the same stored receipt. A historical receipt cannot restore current authority.

### One schedule only

`workflow-schedule-worker` follows a single schedule with the credential of its owner. It
suits a machine that shall do nothing else, or a schedule whose queue you want to look at
before anything is sent:

```sh
freightctl workflow-schedule-worker \
  --dsn-file .private/pg-runtime.dsn --token-file .private/operator.token \
  --tenant TENANT_ID --partner PARTNER_ID --storage .private/custody \
  --schedule-id SCHEDULE_ID --version 1 --schedule-poll 1s --execute
```

`--execute` explicitly enables ordinary workflow execution. Without it the worker queues only. Read-only polling adds no event every second while waiting for capacity or independent review. Polling is bounded to 1 second through 1 minute. The worker preserves the original per-step operation key across retries and chooses a different key for the next ordered step. Multiple worker processes still share PostgreSQL admission, unique input claims, transfer leases and fencing.

Stopping a process does not cancel a durable intent or shorten its lease. A replacement waits for the original lease before reclaiming eligible staging work. Publishing/ambiguous outcomes retain their ordinary read-only reconciliation and review requirements. If all transfer receipts succeeded but a worker stopped before updating the run projection, `workflow-refresh` records the ordinary receipt-derived state without sending bytes. It uses an exact retry receipt. A sending cutoff does not prevent that metadata repair or ordinary read-only remote receipt reconciliation; neither operation authorizes a resend.

A lease is a short, recorded right for one worker to handle an intent. Its fence is a counter that increases when another worker takes over; a late worker holding the older counter cannot update the current intent. The receiver of an SFTP or FTPS step must ignore staging names such as `.freightctl-DELIVERY-FENCE.partial`; what a receiver sees of a transfer over [another protocol](workflows.md) stands on the page of that protocol. Only the final name represents publication. Old staging files can remain after an interrupted attempt and are not delivery receipts.

## Follow a run

A run's **timeline** tells its story in order, like a parcel's tracking
page: when the file was expected (for a scheduled run, its occurrence's
due time and deadline), when the source file was accepted and checked,
each change of the run, each step's binding to its delivery and every
delivery state with its attempt and reason (for example
`retry: receiver host key changed`), encryption and reconciliation, and last
the outcome the run observed, such as `succeeded` with every integrity
receipt observed. It shows only what happened, to which part, its state
and reason, never a payload, path or credential, with times in UTC. The
schedule's run view in the browser shows it under the run, and it reads
the same over HTTPS and the CLI:

```sh
curl --cacert ca.pem -H "Authorization: Bearer $(cat operator.token)" \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/workflow-runs/$run/timeline"
freightctl workflow-run-timeline --tenant "$tenant" --partner "$partner" --run-id "$run"
```

For a scheduled run, the source file's acceptance also says whether it came
in time: before it was due, so long after it was due, or after its deadline.

It needs the same permissions as the run's status, and shows at most 500
moments (`truncated: true` when there are more). The outcome is the run's
own observation; for a stronger receiver claim, read its receipts.

## Cancel a run

A run that has not finished can be cancelled from its view in the
browser: **Review cancelling this run** appears only while the server would
accept it, meaning some step is not yet delivered and no step is
`publishing` or `ambiguous`. Those two may already be at the receiver, and
only an observation can settle them. The review lists every step with its
state. Confirming sends the run's exact workflow hash and revision with a
fresh operation key, the same request as
`POST …/workflow-runs/{run}/cancel` or `freightctl workflow-cancel`. A lost
answer is retried with the same key and returns the original receipt.

Think of a courier's day: parcels still in the depot are simply not loaded,
and one being packed at the dock goes back on the shelf, but a parcel
already handed over stays delivered. Steps that had not started are
cancelled and never contact the receiver. A step that is staging (its
worker is writing a stage name at the receiver) is cancelled too: the
worker stops within five seconds, before it delivers, and its partial
stage stays at the receiver for its own cleanup ([cancel while it
stages](protocols/outbound-sftp.md#cancel-while-it-stages)). Delivered
steps stay delivered, and nothing at a receiver is recalled. The notice
says what happened, for example `Run cancelled. 2 steps will not start.`,
and the timeline ends with `Outcome: cancelled`.

`python3 scripts/qualify-schedules.py` cancels a queued run this way in a
real browser. The first answer is lost on purpose and retried with the
same key. Afterwards the run and every step's delivery read `cancelled`
over HTTPS and the CLI, and the stock receiver saw no connection and holds
no file of that run.

## After a restore from backup

A backup is a photograph of the database at one moment. Restore it after a
disaster and the records forget everything that happened after the
photograph, including files a schedule already sent. The schedule then finds
that occurrence due again and runs it again. Before this release, the
re-run got fresh identifiers, so the partner received a second copy under a
different name. Think of a courier who loses the delivery book and redelivers
every parcel since the last copy of the book.

Now the identity of a scheduled run comes from what it is, not from when it
was recorded:
- **The run.** Its ID is derived from the tenant, partner, schedule family and
  file revision (a SHA-256 of those values shaped as a UUID). A family claims
  each revision once, so the same scheduled run has the same ID in the
  original database and in any restored copy.
- **The deliveries.** Each step's delivery ID is derived from its run and step
  ID, so a re-run reserves the same receiver name. This also applies to
  manual and planned runs, where it changes nothing visible: their run IDs
  are unique.
- **SFTP.** The final name contains the delivery ID. When the worker finds its
  own final name already holding exactly the approved bytes (size and
  SHA-256), it records what the receiver shows, as read-only reconciliation
  does: `remote_file_integrity_observed`, `reconciled: true` and no fsync
  claim for this attempt. It sends nothing. Anything else at that name still
  blocks, untouched.
- **FTPS.** The receiver contract already requires it to deduplicate by
  delivery ID; the re-run now carries the same ID, so that contract applies.

What this does not do:
- It cannot recall or recognise effects that a receiver consumed and removed
  before the restored worker looks. A missing file looks like no delivery.
- Runs created by hand after the backup are not re-created by the restore,
  and are not protected by this rule.
- Other protocols keep their own rules for an existing destination.

`TestScheduledDeliveryRestoredFromBackupDoesNotSendASecondCopy` (tags
`integration`, macOS or Linux) runs the whole case on real PostgreSQL with a
stock OpenSSH receiver:
1. A stock `pg_dump` and a `cp -Rp` custody copy are taken while the schedule
   is active and its file published, before the occurrence is due.
2. The occurrence delivers.
3. The backup is restored with stock `pg_restore` into a clean database with
   the custody copy, and the schedule runs again.

The receiver still holds exactly one file. The restored run keeps the
original run ID, and its delivery records the existing copy as reconciled
without staging anything. Two mutations each fail the test:
- With random IDs, a second copy appears.
- Without the worker's recognition, the restored run blocks instead of
  succeeding.

## Interfaces and isolation

The authenticated API uses the existing tenant/partner prefix, with every request and response body in [api/workflow-schedules.openapi.json](api/workflow-schedules.openapi.json):

- `GET /workflow-schedule-workflows`
- `GET /workflow-schedules`
- `POST /workflow-schedules/preview|drafts`
- `GET /workflow-schedules/ID/VERSION`
- `POST /workflow-schedules/ID/VERSION/activate|suspend|revoke|tick`
- `GET /workflow-schedules/ID/history`
- `GET /workflow-schedule-occurrences/OCCURRENCE_ID`
- `POST /workflow-runs/RUN_ID/refresh` for metadata-only projection repair.

History and configuration are private to the owning identity as well as tenant/partner scoped. Another full manager cannot read them through these endpoints. Ordinary audit/event views redact the schedule package and command payload. Existing workflow permissions are reused; no new/default permission is granted. Current execution in this initial workflow engine requires partner-root scope.

Migration 29 adds three forced-RLS relations. Occurrence decisions, input claims, ordinary workflow/delivery intents, cursor movement, events and retry receipts commit together. A failed receipt rolls the whole admission back. SQL guards check due times against the frozen calendar, current approval, exact source and receiver bindings, deadlines and capacity. A credential change joins the sending guard; ordinary status observes metadata without acquiring that effect lock.

[F037 qualification](qualification/evidence/F037-scheduled-workflows.json) records the selected assisted local journey: 111 native steps, 285 verified operation files, three browser summaries and 15 accessibility states. Thirteen new real PostgreSQL cases pass within 82 workflow cases; 62 frontend contracts and six calendar cases also pass. An interrupted worker resumes under its original lease, and uncertain receipt recovery succeeds against a stock read-only receiver after cutoff without another sending attempt. Full scheduled remote collection, folder/event trigger breadth, independent operation, native platforms, scale/endurance and the complete customer journeys remain required. The owner-deferred full replay is separate. Local inference remains off; scheduling does not require a model or scanner.

## Owned record-processing calendars

F193 adds schedule definition schema2 with source kind `owned_released_records`
and a `processing` binding containing profile `owned-record-processing-schedule-v1`
and the complete normalized `records.project` task. The exact approved workflow
ID/version/hash still identifies that task. Existing schema1 definitions and
hashes retain their delivery/collection meaning;an empty delivery list cannot
silently become processing authority.

This profile uses the existing root calendar controls. The actor needs list,
read,write,check_run and workflow_execute;drafting and activation retain their
separate workflow_manage/workflow_approve controls. It needs no deliver grant.
The task's independent approval,when adopted,and exact current output contract
remain live dependencies. Receiving or releasing a file does not supply them.
Third-party authors and confined-root calendar administration remain owed.

Select **Schedules**,choose an approved processing task,then review its full
rules alongside the calendar. The source kind is explicit. Only the actor's
own released revisions with the task's exact source-policy hash are candidates.
Both acceptance and publication must precede the occurrence. Ordinary namespace
permissions,current availability,source reports and signer/scanner requirements
still apply. A claim remains unique across schedule versions. Queuing commits
one ordinary run,processing intent,membership,input claim,events and receipt in
one PostgreSQL transaction;it performs no byte processing or delivery itself.

Processing admission uses the existing sixteen-intent queue and the declared
calendar concurrency/file bounds. Delivery admission remains a separate path.
The original time-zone/offset snapshot,holidays,gap/fold rules,missed-run policy,
catch-up cursor and occurrence deadline remain unchanged. Schedule suspension,
replacement,revocation,expired occurrences,changed credentials/task approval or
output contracts fence subsequent processing. Calendar locks precede namespace
and source locks during current inspection and work. New SQL guards enforce the
same current schedule at intent transitions;old receipts retain their meaning.

The ordinary `workflow-schedule-worker --execute` handles these intents through
the processing service. A restart keeps the original running attempt's key;
a recorded failure may advance to the next of the engine's three attempts.
Completed outputs produce `processing_output_awaiting_checks_and_release`.
They stay held and need fresh checks and a separately authorized exact release.
The calendar grants no release,forwarding,receiver or execution authority over
the output. Browser occurrence inspection opens the existing processing controls
under the current session;pending exact-key commands cannot be replaced.

F193's focused Go/worker/audit checks,twenty affected frontend cases,independent
Go/Python/browser canonical fixture and affected static/metadata stand-ins pass.
Native PostgreSQL without delivery rights,atomic claims/replay/unchanged inputs,
suspension/deadline refusals,verified HTTPS and actual CLI restart/held-output
profiles are prepared/compiled only. Actual runtime evidence and the dedicated
served Chrome schedule/recovery/accessibility profile remain owed. Protected
processing,crash/restore,automatic multi-task chains,reference capacity and all
final-source/GOAL.md qualification remain owed. Source58 adds functions and a
trigger only;77 metadata/76 forced-RLS tables and retained35 are unchanged.
