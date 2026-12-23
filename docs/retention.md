# Retention, legal holds and byte deletion

Think of every accepted file as a sealed box plus its paperwork. The box is
the bytes on disk; the paperwork is the file row (size, SHA-256), its
acceptance event, receipts and the journal. Retention decides when the box
may be thrown away. Deletion throws away every box that holds the content
and keeps the paperwork, so audits still show what arrived, when, and who
deleted it.

## The three rules

1. **Policy.** Each tenant/partner has a versioned policy:
   `minimum_seconds` (0 to 10 years) keeps every file at least that long, and
   optional `expire_after_seconds` (at least one hour and at least the
   minimum) marks files as due for the sweep. Optional
   `expire_refused_after_seconds` is a shorter limit for files whose content
   failed its [check](intake.md): nobody can release them, yet they take up
   storage. It must lie between the minimum and `expire_after_seconds`, and
   also works without the latter. Both limits count from the file's arrival.
   Each change appends the next
   revision with its own `RetentionPolicyChanged` event; an old revision is
   never edited. Changing the policy needs root `admin` and
   `accounts_manage`.
2. **Legal hold.** A hold names one file and an opaque case reference
   (`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$`, no free text). While any hold is
   active, nothing deletes the file, not even an expired policy. A hold is
   released exactly once. Holds need root `admin` and `audit_read`.
3. **In use.** A file is not deleted while it is still doing a job: a
   current path, an active delivery, a queued or running workflow, an open
   exchange, a running check, or a pending re-check, projection or
   collection input. The refusal names the reason (`file_in_use_current_path`
   and so on), so you know what to finish first.

Deletion needs root `admin` and `manage_paths`.

## What deletion removes

The database lists every custody object holding the content: the accepted
object, the upload checkpoints it was assembled from (even another actor's,
which row security would normally hide), delivery ciphertexts and prepared
AS2 envelopes. The checkpoints are normally [gone already](protocols/resumable-uploads.md#what-happens-to-the-pieces),
removed when the upload finished; if a crash left them, the deletion removes
them, and its record leaves out copies already recorded as removed. `freightctl_file_objects` builds that list inside an isolated
`NOLOGIN NOBYPASSRLS` reader role. That role has fixed function bodies,
column-limited credential reads (never `token_hash`), and
`freightctl_retention_reader_safe()` checks it before every deletion.

Deletion runs in two phases:

1. **Start.** Insert a `file_deletions` row with the exact object list and a
   `FileDeletionStarted` event carrying the object count and the list's
   SHA-256. From this moment the file is unavailable: downloads return
   `410 file_bytes_deleted`, publishing it to a path is refused, and new
   deliveries, runs, exchanges, re-checks, projections, ciphertexts or AS2
   envelopes cannot reference it.
2. **Remove.** Unlink each object, sync the directory, and confirm every name
   is absent. Only then is the row stamped `deleted` with a
   `FileBytesDeleted` event. A crash between the phases leaves the row
   `removing`. Resend the same idempotency key (or any authorized caller's
   new key) and the deletion resumes; an already-missing object counts as
   removed.

The runtime role cannot rewind `deleted` to `removing`, change the object
list, or delete the record. Read-only reconcile reports `deletion_pending`
for a started deletion and `deleted_bytes_present` if a deleted object
reappears on disk.

## Expiry sweep

`retention-sweep` (`POST …/retention/sweep`) first finishes deletions that
were interrupted after they began, whoever began them, and then deletes files
whose limit has passed: up to 100 in all. Each file uses the
key `<sweep key>:<file id>`, so a repeated sweep does nothing twice.
Held and in-use files are not candidates, so they never use up the limit. A
file that becomes held or used between listing and deletion is skipped and
listed with its reason, never forced. So is one whose bytes would not go
(`bytes_still_present`) or that has more than 4,200 copies
(`too_many_copies`). When the disk refuses to delete a file, the sweep ends
with that error, but only after it has deleted the others.

The search reads the old files in the order they arrived, 10,000 at a time,
and rules out those in a folder or already deleted by an index. So it gets
through however many files a partner has.

`retention-worker` does that by itself, like a cleaner who comes every night
with the same instructions:

```sh
freightctl retention-worker --tenant TENANT --partner PARTNER --token-file .private/retention.token --storage /var/lib/freightctl/custody
```

It deletes everything that is due, however much that is, and looks again
every hour (`--poll`, one minute to a day). `--once` makes one pass, for a
scheduler you already have. Each pass that deleted or skipped something
prints one line of JSON. The policy still decides: without
either limit it only finishes interrupted deletions. Its account
needs root `admin` and `manage_paths`, so keep the credential on the server
that holds the storage. Several workers may run side by side. When the
account loses its rights, the worker stops with an error.

## Surfaces

| Action | HTTPS | CLI |
|---|---|---|
| Read policy | `GET …/retention/policy` | `retention-policy-status` |
| Set policy | `PUT …/retention/policy` | `retention-policy-set --request-file` |
| File view | `GET …/files/{file}/retention` | `retention-status --file-id` |
| Place hold | `POST …/files/{file}/legal-holds` | `legal-hold-place --file-id --case-reference` |
| Release hold | `POST …/legal-holds/{hold}/release` | `legal-hold-release --hold-id` |
| Delete bytes | `POST …/files/{file}/deletion` | `file-delete --file-id` |
| Sweep expired | `POST …/retention/sweep` | `retention-sweep --retention-limit`, or `retention-worker` for every hour |

Agents use the same calls as MCP tools (`retention_policy`,
`set_retention_policy`, `file_retention`, `place_legal_hold`,
`release_legal_hold`, `delete_file_bytes`) under their own credential.
`delete_file_bytes` must also name the file's SHA-256, so an agent can only
delete the exact revision it looked at.

The browser **Retention** tab (root accounts with `inspect`, `audit_read` or
`admin`) shows the policy and one file at a time. It offers only the actions
the account's permissions allow, removes the delete control while any hold is
active, and needs an explicit confirmation before deleting. Its commands use
keys derived from the account and the command's meaning, so a double click
replays instead of acting twice.

Every write takes an `Idempotency-Key` (`--idempotency-key`). The same key
with the same meaning replays the stored result. The same key with a
different meaning is refused with `409 idempotency_conflict`. The contract is
[docs/api/retention.openapi.json](api/retention.openapi.json); a test keeps
its paths and schemas equal to the registered routes and Go types.

## Moving to another installation

The partner's retention policy moves with the estate
([file bundles](file-bundle.md#restore-an-estate-in-another-workspace)):
`estate-export` carries its current revision, and `estate-restore` saves it
in the destination when the destination binds its own current revision
(`expected_revision`), so a rule is never replaced unseen.

Legal holds travel with the files they hold. A hold names a file, and a
restored file gets a new ID in the destination, so the hold cannot simply
be copied; instead `estate-files-export --history` writes each revision's
active holds (their case references) into the files sheet, and
`estate-files-restore` places each one again on the restored revision with
the ordinary hold command, like re-taping the "do not destroy" note onto
each box after the move. Released holds stay behind: they no longer keep
anything. Two paths that shared one revision become two destination files,
and each is held. The restore needs root `admin` and `audit_read` to place
holds; if a hold cannot be placed the run fails and says which file is
missing it, so a held file never lands unheld. An export run by an account
that may not read holds writes `legal_holds: "not_read"`, and its restore
report says `legal_holds: "not_read_at_source"`: there, ask the source's
auditor for the holds and place them yourself
([file bundles](file-bundle.md#carry-each-files-history)).

## Portable bundle restores

A portable bundle (`bundle-export`) is a backup you can carry. Each restored
file remembers which tenant, partner and file it came from. Think of it as a
spare key with a tag saying which door it opens: if that door was bricked up
on purpose, the spare key must not open it again.

`bundle-restore` into the same partner is refused with `file bytes were
deleted under retention` when that partner deleted the source revision's
bytes, in either deletion phase. The
check runs before any byte is staged and under the same per-partner retention
lock as deletion, so a deletion running at the same moment cannot slip
between check and commit. A restore receipt recorded before the deletion
still replays, because it describes a separate copy made earlier; delete
that copy on its own if it must go too. Another partner or tenant cannot see
this partner's deletions, so a restore there is that custodian's decision.

## Deletion ledger for whole-system restores

A whole-system restore (database and custody from the same earlier moment)
brings back the bytes and also forgets that they were deleted. Think of the
ledger as a copy of the shredding orders kept in a different building: after
the archive is restored from an old copy, you hand the same orders to the
shredder again.

`freightctl retention-ledger-export --output <new file>` writes every
tombstone of this partner (file ID, size, SHA-256, reason, state, times) to a
new private read-only file and never overwrites one. It needs root `admin`,
`inspect` or `audit_read`. Keep it outside the backups it protects against,
and export again after deletions.

After a restore, `freightctl retention-ledger-reapply --request-file <ledger>
--idempotency-key <prefix>` (root `admin` and `manage_paths`, like
`file-delete`) refuses a ledger for another tenant or partner, then reports
one outcome per entry:

- `deleted`: the file was back with the exact size and SHA-256, and ordinary
  deletion removed it again (`resumed` if a deletion was half done).
- `already_deleted`: the restore kept the tombstone; nothing to do.
- `absent`: no such file here.
- `digest_mismatch`: this file ID names different bytes, so nothing is
  touched. A ledger can only delete the exact bytes it names.
- `legal_hold`, `retention_period`, `in_use_<reason>`: the ordinary rules
  refused. A hold placed after the backup no longer exists after the
  restore, so place it again before re-applying if it still matters.

In the browser, the Retention tab's Deletion ledger section saves the same
file (Prepare, then Save) for anyone who may see retention, and lets an
administrator with `manage_paths` choose a saved ledger and, after ticking the
confirmation, delete its exact bytes again tray by tray. A file for another
tenant or partner is refused before anything is sent.

The same two calls exist over HTTPS and MCP, under the caller's own
credential. `GET .../retention/deletion-ledger?limit=&after=` returns one page
(1 to 1000 entries, default 100; pass `next` as `after`). `POST
.../retention/deletion-ledger/reapply` takes a batch of at most 100
`{file_id, size_bytes, sha256}` entries with an `Idempotency-Key` prefix of at
most 64 characters. Agents use `freightctl.deletion_ledger` (pages of at most
100) and `freightctl.reapply_deletion_ledger`. A batch is a tray of shredding
orders: send a long ledger tray by tray. Each file deletes under
`prefix:file_id`, so resending a tray with the same prefix resumes instead of
repeating. The CLI file holds the full ledger; its entries carry extra fields
(reason, state, times) that the HTTPS and MCP batches refuse, so send only the
three that name the bytes.

Running it again is safe. Treat the ledger like any administrative input: it
cannot widen the operator's authority, and anyone who can edit it can only
add files whose exact size and SHA-256 they already know.

### Restore drill

`TestRetentionRestoreDrillReappliesTheLedger` (build tags
`integration,restoredrill`) rehearses the disaster on two throwaway databases
inside a task-owned PostgreSQL container named by
`FREIGHTCTL_RESTORE_DRILL_CONTAINER`. Stock `pg_dump` and a copy of custody
take the backup. A file is deleted afterwards and the ledger exported. Stock
`pg_restore` and the old custody copy rebuild the system. After `restore-hold`
(the step after any restore: it holds in-flight deliveries, takes back the
temporary-table privilege a restored database grants every role, and
acknowledges the restore), the test checks that the restored database passes
the runtime startup gate and that the deleted bytes really came back. Then `retention-ledger-reapply` must delete exactly
those bytes and nothing else. Both databases are dropped afterwards. Run the
same rehearsal with your own backup tooling before relying on it.

## What this does not promise

- **Backups.** Backups taken before the deletion still hold the bytes until
  their own retention ends. Restoring one brings back files the journal
  says were deleted. Reconcile flags them as `deleted_bytes_present`; delete
  them again. A whole-system restore from before the deletion also loses the
  deletion record itself; re-apply it from a deletion ledger (above). Portable bundle restores into the same partner are refused (above).
- **Physical erasure.** This is logical deletion, not secure erasure.
  Copy-on-write filesystems, snapshots, SSD wear levelling and remapped
  blocks can keep physical remnants. Use encrypted storage with key
  destruction, or media sanitization, where that matters.
- **Replicas and receivers.** Copies already delivered to partners, agents
  or other systems are outside custody, and deletion does not recall them.
- **Platforms.** Unlinking sealed objects is proven locally on macOS
  (APFS); the Linux CI run is owed after push. Windows sealed-object
  removal is not natively proven.
- **Sweeps by agents.** Agents get policy, file view, holds and deletion
  as MCP tools under their own credential, but not the expiry sweep, which
  stays an operator job (HTTPS or CLI).
