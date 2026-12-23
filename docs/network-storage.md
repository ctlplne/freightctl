# Custody on NFS and other mounted storage

freightctl keeps file bytes in one custody directory (`--storage`) and all
metadata in PostgreSQL. The custody directory may live on a network
filesystem such as NFS, as long as the mount keeps the promises a local
disk keeps: a write that `fsync` confirmed is on the server's stable
storage, and a write that has not been confirmed is never reported as done.

Think of the custody directory as a warehouse across the street. freightctl
only signs the delivery slip (answers `201`) after the warehouse has put the
parcel on a shelf and said so. If the street is closed (the NFS server is
down), the hard mount makes the courier wait at the door instead of
pretending the parcel was delivered. If somebody swaps the warehouse for an
identical one overnight, the old keys stop working (a stale handle):
freightctl gets new keys, checks the nameplate on the door (the storage
identity file) and asks the sender to come back in a moment. If the new
warehouse has a different nameplate, or none, freightctl refuses to put
anything inside.

## Mount it hard

Use NFSv4 over TCP (4.2 or 4.1 where client and server agree, see below)
with a **hard** mount (the Linux default):

```sh
mount -t nfs4 -o vers=4.2,hard,proto=tcp,timeo=600,retrans=2 nfs.example:/share /srv/freightctl
```

With `hard`, a server outage makes reads, writes and `fsync` wait until the
server answers again. With `soft` (or `softerr`), the client gives up after
`retrans` retries and returns an error, and data the application already
wrote may never reach the server. On Linux, `freightctl serve` reads
`/proc/self/mountinfo` before it opens custody and refuses to start on an
NFS mount with `soft` or `softerr`:

```text
custody storage is on an NFS soft mount; remount it hard (the default) so a slow server delays writes instead of losing them
```

It also refuses NFS version 3. Over NFSv3, a server can keep a replaced
storage directory alive behind the handle freightctl holds and go on
answering reads from the old one: with stock NFS-Ganesha 6.5, freightctl
kept serving files after its storage directory had been replaced, and
noticed only when it next wrote (even mounted with `noac` and
`lookupcache=none`). Writes were refused safely, but freightctl must know
when its storage is no longer its own, so NFSv3 is refused before anything
is served
([F767](qualification/evidence/F767-nfsv3-custody-refused.json)):

```text
custody storage is on an NFSv3 mount, where a replaced storage directory can go unnoticed; mount it with NFSv4 (vers=4.0 or later)
```

Other requirements, the same as on a local disk:

- The custody directory is owned by the account that runs freightctl and
  has mode `0700`. With `sec=sys`, the uid seen on the server must be that
  account's uid (do not squash it to `nobody`).
- The server must honour `COMMIT` (no `async` export on a kernel NFS
  server); freightctl calls `fsync` on every stored file and on its
  directory before it acknowledges.
- Do not put PostgreSQL's data directory on the same soft-mounted or
  `async` storage; PostgreSQL has its own rules.
- Export a subdirectory of the server's filesystem, not the root of a
  volume mount (NFS-Ganesha's VFS backend could not answer attribute
  requests on a volume's mount point).
- Check that client and server agree on optional NFSv4.1 operations.
  Recent Linux clients ask for directory delegations
  (`/sys/module/nfsv4/parameters/directory_delegations` is `Y`); NFS-Ganesha
  6.5 answers that request with "illegal operation" instead of "not
  supported", and the client then fails ordinary directory lookups with
  "Remote I/O error". With that pair, mount NFSv4.0 (no directory
  delegations), turn the client parameter off, or use a server that answers
  "not supported". freightctl reports such errors as `503` and never
  acknowledges a file it could not store.

## What happens when the server goes away

| Event | What freightctl does | What the client sees |
| --- | --- | --- |
| NFS server down during an upload | The write or `fsync` waits (hard mount); nothing is committed in PostgreSQL | No answer while the server is down; then `201` once the bytes are on the server. Retrying with the same `Idempotency-Key` returns the one stored file |
| NFS server back after a restart | The kernel client reclaims its state after the server's grace period; waiting operations continue | Normal answers |
| Custody directory replaced by a copy (restore, re-created export) | Before it stores anything, and at every readiness check and scrape, freightctl looks whether the storage path still leads to the directory it holds. If not (or if the server says the handle is stale), it reopens the path, checks the storage identity file is the same storage and swaps the handle | That request gets `503 storage_reopened_retry`; the retry works. Until the client stops resolving the path from its lookup cache (Linux: up to `acdirmax`, 60 s by default) requests may fail with `503 operation_unavailable`. An upload that was still arriving gets the same `503 storage_reopened_retry` when its last byte is in: its bytes went to the old directory, and freightctl checks that the file it is about to accept is the very one it wrote, so a half-filled copy of it is never accepted |
| Custody directory replaced by an empty or another storage | Reopens, sees a different or missing identity, keeps the old handle and writes nothing there | `409 storage_identity_mismatch` (after the same cache window, `503` before it) until the right storage is back; then normal answers |
| Custody directory moved away | Stores nothing more, since its next start would not find it there; `/readyz` and `freightctl_dependency_up{dependency="custody_storage"}` say so | `503` until the directory is back at its path; then normal answers |
| Mounted soft | Refuses to start | The command exits with the message above |

While an upload arrives, its file in the custody directory is named
`recv_...`, already has the upload's full size, and carries a lock that says
"in use" (one byte far past any file's end, so it never stops a read or a
write). Over NFS the server keeps that lock. It is how a storage check tells
a slow upload from one whose server died, and how a later upload knows which
leftovers it may clear. Losing the lock in an outage costs the upload
nothing.

A stale handle is never silently retried inside freightctl: the request
that hit it may have been half way through a multi-step operation, so the
safe answer is "try again", and every upload and change is idempotent.

Why not notice the replacement at once? A server can keep a deleted
directory alive while a client still uses it: NFS-Ganesha keeps it in its
cache, so lookups through freightctl's old handle return "not found"
rather than "stale". And the Linux client keeps answering "what is at
/srv/freightctl/custody?" from its own cache until the parent directory's
cached attributes expire. freightctl compares the directory it holds with
what the path names after every failed operation, so it switches as soon as
the client looks the name up again. Mount with `lookupcache=none` to shrink
that window at the cost of more lookups.

## What is proven

`TestCustodyOnStockNFSGanesha` in `cmd/freightctl` (tags `integration
nfspeer`) runs stock NFS-Ganesha 6.5 (VFS backend) as the NFSv4.2 server and
the stock Linux kernel NFS client, with the real `freightctl serve` process
as uid 10001 in the client container and stock curl as the HTTP client,
against real PostgreSQL. Build the peer with
`docker build --tag freightctl-nfs-peer:ganesha-6.5-5 scripts/peers/nfs` and
run the test with the PostgreSQL references; it needs Docker (one privileged,
task-owned client container to mount NFS) and `openssl`, and reaches
PostgreSQL through the `freightctl-postgres-v1` container on the default
bridge network (`FREIGHTCTL_TEST_PG_CONTAINER` names another). It mounts
NFSv4.2, or NFSv4.0 when the client kernel asks for directory delegations.

In one run: a soft mount stops `serve` before it listens or writes; a
3 MiB file with mixed line endings goes in and out byte for byte; an 8 MiB
upload is cut by killing the NFS server, gets no answer for the 25 seconds
the server is down, is answered `201` after the restart, and the same key
replays that one file; a directory replaced by a copy is reopened with one
`503 storage_reopened_retry` and serves exact bytes; an empty replacement
gets `409 storage_identity_mismatch` with nothing written to it or recorded
in PostgreSQL; the restored storage heals, the refused upload then succeeds
with the same key, and a restarted daemon serves every file. A storage check
during a slow upload reports it as `receiving`; after the daemon is killed
the check reports its leftover at once, and a later upload clears it.

## Not yet

- SMB/CIFS, cloud file shares (EFS, Azure Files, Filestore) and NFS
  appliances; NFSv3; Kerberos (`sec=krb5p`).
- Two freightctl hosts sharing one NFS custody directory (shared-storage
  high availability).
- Windows and macOS soft-mount detection.
