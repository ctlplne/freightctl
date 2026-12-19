# PostgreSQL failover

freightctl keeps every durable fact in PostgreSQL: which files it accepted,
which deliveries it promised and every event. When the database server dies,
nothing freightctl has already acknowledged may be lost. Nothing new may be
acknowledged until a server exists that will keep it.

Think of a shop that writes every sale into two ledgers at once: the main
ledger at the counter and a copy in the back room. The clerk hands over a
receipt only after the back-room copy has the line too. If the counter
ledger burns, the back-room copy becomes the main ledger, and every receipt
ever handed out is in it. If the clerk cannot reach the back room, the
clerk says "I'm not sure that sale went through; ask me again with the same
ticket" instead of handing over a receipt. If the burnt ledger somehow turns
up again, the clerk notices it is the old edition and does not write in it.

## The declared failure model

This is what freightctl promises, and under which conditions.

- **One primary, one synchronous standby.** PostgreSQL's own streaming
  replication, with the primary naming the standby in
  `synchronous_standby_names` and `synchronous_commit = on` (or stronger).
  A commit returns only after the standby has the commit record on its disk.
- **Promotion is operator-driven.** An operator, or a cluster manager the
  operator runs (Patroni, pg_auto_failover, a cloud provider's managed
  failover), promotes the standby with `pg_promote()` or
  `pg_ctl promote`. freightctl does not elect a primary and never promotes
  anything.
- **The old primary is fenced or rebuilt.** After a promotion the old primary
  must not come back as a writable server. Rebuild it as a standby of the new
  primary (`pg_rewind` or a fresh `pg_basebackup`), or keep it stopped.
  freightctl adds its own fence, described below, but it limits damage; it
  is not a replacement for this step.
- **Storage is separate.** Accepted bytes live on custody storage, not in
  PostgreSQL. That storage must survive the same failures independently: a
  replicated volume, an object store or a shared file system the operator
  qualifies. The rehearsal below shares one disk and proves only the
  database side.
- **Acknowledged means replicated.** An upload, a delivery request or any
  other write is acknowledged (HTTP 201, a CLI success, an event) only after
  the commit returned success with no warning. Everything else is reported
  as an unknown outcome.

## The runtime reference

List every server, primary first, and ask for a read-write session:

```text
postgres://freightctl_runtime:<password>@db-a.internal:5432,db-b.internal:5432/freightctl?sslmode=verify-full&target_session_attrs=read-write
```

The driver tries each host in order. `target_session_attrs=read-write`
skips a server that is in recovery (a standby), so after a promotion every
new connection reaches the promoted server with no configuration change and
no restart. Connections the pool opened to the dead primary fail and are
replaced on the next request.

## What freightctl checks

### A commit is acknowledged only when the standby confirmed it

PostgreSQL has two ways to finish a commit without the standby. freightctl
refuses both.

1. **The wait is cancelled.** If anything cancels a commit while it waits for
   the standby, PostgreSQL still answers `COMMIT` with success, plus a
   WARNING (`canceling wait for synchronous replication ...`). The cause can
   be an operator's `pg_cancel_backend`, as many runbooks advise for a stuck
   standby, or a driver cancel request. The transaction is already in the
   primary's local WAL; only the standby copy is in doubt. freightctl watches
   every notice on the connection. It reports such a commit as
   `ErrCommitUnconfirmed`, never as success.
2. **The wait never ends.** PostgreSQL turns `statement_timeout` off before
   it commits, so a commit behind an unreachable standby would wait forever.
   freightctl bounds each `COMMIT` to 10 seconds. When the bound is reached,
   the driver cuts the connection and the commit's fate is unknown.
   freightctl reports `ErrCommitUnconfirmed` for any commit that ended
   without a reply from PostgreSQL. A reply that is an error still means
   "rolled back" and is reported as before.

The HTTP API answers an unknown outcome with `503` and the code
`commit_outcome_unknown_retry_same_key`. Retry with the **same idempotency
key**. If the commit survived, freightctl replays the original result
(`200`, `"replayed": true`) and stores nothing twice. If it did not, the
retry performs the operation.

### The old primary is refused by its timeline

Every promotion starts a new **timeline**: PostgreSQL numbers each history
branch, and a promoted standby always uses a higher number than the server
it replaced. The current timeline is the first eight hex digits of the
current WAL file name.

When freightctl opens a connection, before using it, it reads the server's
`system_identifier` (the cluster's birth certificate, shared by a primary
and every standby built from it) and its timeline. A server is refused, and
the driver moves on to the next host, when either of these holds:

- it belongs to a different cluster than the first one this process used; or
- it is on an older timeline than one this process has already used.

So once a running freightctl has written to the promoted server (timeline
2), an old primary that comes back writable on timeline 1, even if it is
first in the reference, is skipped. Standbys are admitted for reads and
never move the floor.

**The limit:** the floor lives in the process. A freightctl process that
starts while the old primary is back and writable has no floor. It may
connect to the old primary and read its older state. It still cannot
acknowledge a write there: the old primary still names the standby, which
now follows nobody, so every commit waits, is cut at the bound and is
reported as an unknown outcome. That process shows stale data and fails
writes until the operator fences or rebuilds the old primary, which is why
the failure model makes that step mandatory.

## What an operator does

1. **Primary lost.** freightctl fails writes with a database-unavailable or
   unknown-outcome error. Nothing is acknowledged, and clients retry with
   their idempotency keys.
2. **Promote the standby** (`SELECT pg_promote();`). Within a few seconds,
   the next request from every running freightctl process reaches it.
   Retries replay or complete.
3. **Before anything else, fence the old primary.** Do not start it as a
   writable server. Rebuild it as a standby of the new primary, then name it
   in `synchronous_standby_names` on the new primary so commits are
   replicated again.
4. **Until a new standby exists**, the promoted server has no synchronous
   standby. Either accept single-copy commits for that window and record
   that decision, or keep `synchronous_standby_names` set so writes wait
   (and are reported as unknown outcomes) until the standby is back.

## Proof

`internal/api/failover_integration_test.go`
(`TestPostgreSQLFailoverKeepsAcknowledgedFilesAndFencesTheOldPrimary`, tags
`integration failoverpeer`) runs stock PostgreSQL 16.15 twice on a
task-owned Docker network: a primary and a streaming standby built with
`pg_basebackup`, named as the synchronous standby, each on a fixed loopback
port. Each container gets 512 MiB and one CPU. One freightctl process uses
the two-host reference above. The test:

1. Accepts a file. It is acknowledged only after the standby has it.
2. Pauses the standby. The next upload's commit is cut at the bound and
   reported unknown. A second upload's commit is cancelled by the operator;
   PostgreSQL answers success with the WARNING, and freightctl still reports
   unknown. After the standby resumes, both retries with the same keys
   replay the committed results.
3. Kills the primary. An upload fails; nothing is acknowledged.
4. Promotes the standby. The same running process reaches it, the failed
   upload succeeds on retry, and all four acknowledged files read back
   byte-exact on the promoted server, now on timeline 2.
5. Starts the old primary again at its old address, writable on timeline 1
   and first in the reference. The running process refuses it by timeline,
   and its next upload lands on the promoted server only.
6. Opens a fresh process. It reaches the old primary, but its upload is
   reported unknown, not acknowledged.

Mutation testing removes each check in turn: the WARNING check, the commit
bound, the cut-connection rule, the timeline floor, the fence installation
and the transaction wrapper. Each removal fails the rehearsal.

Run it from the repository root:

```bash
sh scripts/go.sh test -tags 'integration failoverpeer' -count=1 -race -v -run TestPostgreSQLFailover ./internal/api/
```

## Not covered

- This is a single-machine rehearsal on one Docker host. It does not prove
  multi-host availability, network partitions between real hosts or a
  cluster manager's behaviour. A delivery worker cut off from PostgreSQL
  mid-transfer is shown separately (it stops writing and never publishes;
  see [outbound SFTP](protocols/outbound-sftp.md)), also on one machine.
- Custody storage redundancy is declared, not proven. Both "hosts" share one
  disk.
- No automatic promotion, quorum commit (`ANY n`) or more than one standby
  is exercised. Quorum settings follow the same commit rules, but nothing
  has observed them yet.
- The timeline floor does not survive a process restart, as described
  above.
- Session advisory locks that size worker slots are held per connection.
  They vanish with the old primary and are taken again on the promoted
  server. Leases, fencing tokens and ambiguous-delivery tracking continue
  to protect external effects.
