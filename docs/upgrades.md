# Upgrading with work in flight

An upgrade replaces the freightctl program and moves the database schema
forward. Work that was already accepted must survive it: files waiting to be
sent, a delivery that was halfway out when the old program stopped, drafts
someone reviewed but did not yet approve, and the credentials people and
systems sign in with.

Think of changing a shop's till software overnight. Orders already taken
still go out exactly once. The parcel that was being packed when the lights
went off is finished by the morning shift, not packed twice. Yesterday's staff
badges still open the door.

## What happens to each kind of work

| Work when the old release stops | After the upgrade |
|---|---|
| A delivery approved and queued | Any new worker sends it once. |
| A delivery a worker was sending (it holds a lease: a timed reservation with a numbered ticket, the fence) | A new worker is refused while the old lease lives. After it expires on the database clock, a new worker takes fence 2, stages its own copy and publishes. The old worker's staging file is kept, never guessed away. |
| A delivery whose publication may have happened | The new release treats it as ambiguous, as the old one would: a bounded read-only reconcile decides, and nothing is resent. |
| A reviewed draft | It keeps its definition hash and revision, and is approved with the new release as usual. |
| Accounts and credentials | Every row is unchanged: the same credential fingerprints, permissions, roots and authority revisions. Tokens issued before the upgrade keep working. |
| Accepted files | Unchanged: the same IDs, sizes and SHA-256. |

A finished delivery stays finished. Running a worker on it again sends
nothing.

## How to upgrade

1. **Stop every process of the old release:** the HTTPS server, protocol
   listeners and workers. Running two releases against one database at the
   same time is not supported.
2. **Back up before you change anything.** Dump the database with stock
   `pg_dump -Fc` and copy the custody directory while nothing writes to it.
   Keep both with the old program.
3. **Run the new release's `init`** with the same database references. It
   applies the new migrations in one pass. A second `init` changes nothing.
   `freightctl schema-version` reports the schema a program expects without
   opening a database.
4. **Allow your private networks**, if the old release's schema was older
   than 207 and files, notifications, scans or mail go to servers in private
   networks. The new release reaches those only by a
   [network rule](networks.md); without one that work fails with
   `network_not_allowed`.
5. **Start the new release's processes.** Queued work proceeds as soon as a
   [delivery worker](delivery-worker.md) or your own scheduler takes it up. From
   schema 208 on a delivery keeps trying for about a day instead of three
   minutes; a second person's approval given before still covers eight attempts.
   Work an old worker held resumes after its lease expires: for deliveries at
   most 30 seconds, and two minutes from schema 209 on.

## Going back

Migrations only move forward; there is no schema downgrade. The supported
way back is the pre-upgrade backup:
1. Restore it with stock `pg_restore` into a database and put the copied
   custody directory back.
2. Before starting any freightctl process, run
   `freightctl restore-hold --admin-dsn-file <admin reference>` (see below).
3. Run the old program against it.

What the new release did after the backup is not in the restored database,
so the restored records can be behind what partners already received. The
reserved final names protect against a second copy here. A delivery that the
backup still lists as queued, but that the new release already published,
blocks with `reserved_destination_exists_or_unreadable` instead of sending
again. Resolve such blocks by reading the receiver, not by forcing a resend.
Releases from F786 on recognise such a copy instead. When the reserved SFTP
name already holds exactly the approved bytes, the worker records it as
reconciled and sends nothing; scheduled runs keep the same identity after a
restore ([scheduled workflows](scheduled-workflows.md#after-a-restore-from-backup)).
From F823 and F824 the same holds for WebDAV, S3, Azure Blob, Cloud
Storage, OneDrive/SharePoint (Microsoft Graph) and SMB deliveries. For
SMB, the delivery's partial name must also be gone, which shows that its
own rename happened. A file or object at the delivery's reserved name that reads
back as exactly its bytes is recorded as reconciled, and nothing is sent.
For the object stores, it must also carry this delivery's own metadata.
Anything else at the name still blocks, untouched. PostgreSQL accepts only
a reconciled receipt after that step (migration 156), so it can never pass
for a fresh upload.

A receiver that already removed the earlier copy leaves nothing to
recognise, and only a receiver contract could tell. So after any restore
from backup, before any freightctl process starts, run `freightctl
restore-hold --admin-dsn-file <admin reference>`. Like stopping every parcel
still on the depot's list until someone rings its recipient, it moves every
delivery the backup lists as queued, retrying or staging to `blocked` with
the observation `held_after_restore` (and the state it was in), each
through its own journaled transition, in one transaction. Drafts, deliveries
being published, ambiguous and finished ones stay as they are: drafts never
sent anything, and the others already wait for an observation. An AS2
contracted replay keeps its own receiver contract. It prints how many it
held; running it again holds nothing new. Workers refuse a held delivery.
For each one, its owner asks the receiver whether the copy arrived, then
either `delivery-release` (back to the queue, `released_after_restore`; the
worker still checks dispatch approval before sending) or `delivery-cancel`
(`cancelled_after_restore`), both with `--delivery-id`, `--definition-hash`,
`--expected-revision` and `--idempotency-key`, or over HTTPS `POST
.../outbound-deliveries/<delivery>/release` and `/cancel`. In the browser,
**Approvals** lists held deliveries as `blocked`; inspecting one says it was held
after a restore and offers **Review releasing this delivery** and **Review
cancelling this delivery**. Migration 178
allows exactly these two ways out of the hold and nothing else, so a
delivery blocked for any other reason cannot be released this way, even
by a changed program. In the browser, **Approvals** lists the held deliveries as "blocked (held after a restore)"; select several and choose **Review releasing** or **Review cancelling** to decide them together, each still by its own release or cancellation.

Forgetting the hold is not possible either. Migration 179 records the
database's own identity (its OID). A dump restored into a new database
carries the old identity, like a photocopied ledger whose page header
still names the original book, so until `restore-hold` runs, PostgreSQL
refuses every new delivery attempt with `restore_not_acknowledged` (409
over HTTPS; the CLI names `restore-hold`), and `/metrics` reports
`freightctl_restore_acknowledged 0`, which the shipped
`FreightctlRestoreNotAcknowledged` alert pages on. Drafts, status, releases and
cancellations still work. `restore-hold` reports `"restored": true`, holds
what was in flight and records the new identity, which acknowledges the
restore; running `init` again does not. A dump also carries no
database-level privileges, so a restored database lets every role create
temporary tables again and the runtime refuses to start there (`/readyz`
says `runtime_role`) until `restore-hold` or `init` takes that back. A database copied with
`CREATE DATABASE ... TEMPLATE` counts as restored too. Only these logical
copies are detected. A physical restore (a base backup replayed from WAL)
and a promoted replica keep every identity, so after a physical restore run
`restore-hold` yourself; a dump restored into the very database it came
from is not detected either, so restore into a new database as the drill
does.

## Proof

`python3 -I scripts/qualify-upgrade-queued-work.py` runs this on one machine.
It exports the old release with `git archive` (no checkout) and builds it
offline against the existing module cache. Both releases run as real
processes against a fresh task-owned PostgreSQL database, one custody
directory and a separate stock OpenSSH receiver on loopback.
1. **Old release (schema 147).** It accepts four files through stock curl.
   - One delivery is queued.
   - One is left as a reviewed draft.
   - On a third, the worker is killed (SIGKILL) after the receiver holds the
     complete staging file.
   - On a fourth, the success record fails after publication, which leaves it
     publishing with an uncertain outcome.
2. **Backup.** Stock `pg_dump` and a copy of the custody directory.
3. **Upgrade to schema 149.** Every credential, delivery and file row is
   identical before and after, and the old token authenticates through the
   new release.
4. **New workers.** They deliver the queued file and refuse both intents the
   old workers held until their leases expire.
   - The killed worker's intent is then published under fence 2.
   - The uncertain one becomes ambiguous and nothing is resent. A read-only
     reconcile finds the exact final file.
   - The draft is approved and delivered.

   Repeating any worker sends nothing, and an independent stock `sftp` reads
   all four exact files.
5. **Rollback.** The backup, restored with stock `pg_restore`, runs under the
   old release, and its stale queued delivery blocks instead of duplicating.

Raw output stays under the ignored `evidence/raw/upgrade-*` and `.private`
directories.

## Not covered

- Mixed-version operation (old and new processes at once) and rolling
  upgrades across several hosts.
- Work other than outbound SFTP deliveries, such as schedules, collections,
  protocol listeners' open sessions, notifications and agents. Agents update
  through their own signed releases ([remote agents](agents.md)).
- Upgrades that span many releases, upgrades of large estates, and timing.
  The walk covers one step, from the F779 release to this one.
- A native Linux run in CI.
