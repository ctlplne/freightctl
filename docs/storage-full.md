# When custody storage is full

freightctl keeps accepted files on the custody filesystem. If that
filesystem runs out of space, a new file can't be kept. Think of a warehouse
with no empty shelf: the delivery is turned away at the door and the van
keeps what it carries. Nothing is left half unloaded.

## What people and partners see

| Interface | Answer |
|---|---|
| HTTPS API, browser, tus and WebDAV | `507 storage_full`. The browser says the disk is full and that nothing past the last confirmed position was kept. |
| FTP and FTPS | `452` (RFC 959: insufficient storage space in system), a temporary reply that partners' clients retry. `curl` reads replies only when it has finished sending; if the disk fills while it still sends, it prints a send failure instead. |
| SFTP and SCP | A failure status with the message `custody storage is full; retry after space is freed`. SFTP version 3 has no "disk full" code, so clients that show server messages print the reason; OpenSSH's `scp` with `-O` does, its `sftp` prints only "Failure". The filesystem's own error text, which names internal storage paths, is never sent. |
| Mail drop | `452 4.3.1`, a temporary reply: the partner's mail server keeps the message and tries again. |
| AS2 and AS4 | HTTP `503`, nothing committed: the partner's system sends the message again. |
| OFTP2 | The session ends with ESID 08 (resources) and nothing is said about the file, so the partner's station sends it again. |
| PeSIT | Diagnostic 2 201 (resources temporarily short). |

freightctl's own configured quota (`MaxStored`) is a different refusal, set
by an administrator inside freightctl: `507 storage_quota_reached` over
HTTPS, `552` (exceeded storage allocation) over FTP, a failure that names the
quota over SFTP, and diagnostic 2 206 over PeSIT. Mail drop, AS2, AS4 and
OFTP2 have no answer of their own for it; they put the file off, as above.

A quota is about how much room is left, not about how large a file may be.
Some protocols (OFTP2, PeSIT, AS4) only learn a file's exact size at its end.
Such a file takes a little room at first and more as it grows, like a guest
who asks for another shelf once the first is full. So a small file is taken
as long as it fits, however large `--max-file-bytes` is. If the partner
announces a size that does not fit now, it hears so before it sends anything.
Only a file over `--max-file-bytes` itself is refused for good.

## One tenant may not take it all

All tenants of a server share its storage. Think of a house whose flats
share one cellar: without a rule, whoever moves in first can fill it, and
nobody else can put anything down.

`--tenant-storage-percent 40` is such a rule: no tenant may hold more than
40 percent of `--max-stored-bytes` or of `--max-stored-objects`. The default
is 100, which means no rule. Several tenants together may be promised more
than there is (three times 40), since few use all of theirs.

A tenant at its limit gets `507 tenant_storage_quota_reached` over HTTPS,
and the same answers as for a full quota over the other protocols: `552`
over FTP, `452` for mail. Everybody else goes on. Deleting files gives the
room back at once. What counts is everything stored for the tenant: files,
pieces of unfinished uploads, encrypted copies, and the room reserved for
files that are just arriving.

Give every program that stores files the same value: `serve`, `serve-sftp`,
`serve-ftps` and the other servers and workers. Each one checks what it
stores itself.

### A limit for a single tenant

The rule above is the same for everybody. If one tenant pays for more, or
another only tries the service out, give that one a limit of its own. It
replaces the general rule for this tenant, whether it is larger or smaller:

```bash
freightctl storage-limit --tenant TENANT_UUID --max-bytes 50000000000 --max-objects 200000
```

Either number may be left out; the general rule then still applies to it.
`--remove` takes the limit back. Without a number the command lists what was
set so far, by which database user and when. It needs the database
administrator's reference (`--admin-dsn-file`), because a limit is the
operator's decision: neither a tenant nor a running server can change one.

PostgreSQL keeps the limits. Every running server copies them into the
storage when it starts and every 30 seconds, like a notice at the cellar
door, and every program that stores files reads them there. So a new limit
is in force within a minute, for the workers too, and nothing needs a
restart. If PostgreSQL cannot be reached, the last limits stay in force. If
the copy is lost, the general rule applies until a server writes it again,
which takes at most 30 seconds.

A limit below what a tenant already holds deletes nothing. The tenant can
read and delete its files, and store new ones once it is below the limit.
The storage as a whole stays the last word: a limit larger than
`--max-stored-bytes` does not make room.

### A limit for a single partner

A tenant works with several partners, and they share its part of the
storage. Without a rule one partner can fill that part and leave no room for
the others, like one roommate who fills the flat's cellar.

So whoever administers the tenant can limit a single partner. In the
browser: **Partners**, **Storage per partner**, **Change limit**. The same
place shows how much the tenant and each partner store, and what the
operator allows the tenant. On the command line:

```bash
freightctl partner-storage --tenant TENANT_UUID --partner ADMIN_PARTNER_UUID --token-file .private/manager.token
```

```bash
freightctl partner-storage-limit --tenant TENANT_UUID --partner ADMIN_PARTNER_UUID --token-file .private/manager.token \
  --target-partner PARTNER_UUID --max-bytes 5000000000 --expected-revision 0 --idempotency-key payroll-5gb
```

Over HTTPS these are `GET …/partner-directory/storage` and
`PUT …/partner-directory/{target}/storage-limit`
([contract](api/partner-workspace.openapi.json)).

- `--expected-revision` is the limit you saw and want to replace, 0 if there
  is none. If somebody changed it meanwhile, yours is refused with
  `409 revision_conflict` instead of silently undoing theirs.
- A number you leave out takes that limit away; without either the partner
  has no limit of its own. The rule below then decides, if there is one.
- Only a tenant administrator can see or change these limits. The partner
  cannot, nor can its own account managers, who could otherwise lift it.
- Each change is an event (`PartnerStorageLimitSet`) in the audit history of
  the administrator's own partner, with who made it and when.

### One rule for every partner

With fifty partners, fifty limits are a lot of work, and the fifty-first
partner would start without one. So a tenant administrator can also make one
rule for all of them, like the line in the house rules that gives everybody
two shelves of the cellar. In the browser it is **Change the rule for every
partner**, in the same place. On the command line:

```bash
freightctl partner-storage-limit --tenant TENANT_UUID --partner ADMIN_PARTNER_UUID --token-file .private/manager.token \
  --every-partner --max-bytes 2000000000 --expected-revision 0 --idempotency-key everybody-2gb
```

Over HTTPS this is `PUT …/partner-directory/storage-rule`.

- It holds for each partner on its own: every partner may store that much,
  not all of them together. What they may store together is the tenant's
  limit.
- It holds for partners you add later too, and for the administrator's own
  partner.
- A partner's own limit replaces it, number by number, whether it is larger
  or smaller. A partner limited only to 5 GB keeps the rule's number of
  files.
- To make an exception for one partner, give it a larger limit of its own.
  "No limit at all for this one" cannot be said while there is a rule.
- `partner-storage` shows the rule as `every_partner`. Each change is an
  event (`PartnerStorageRuleSet`).

### At the limit

A partner at its limit, or at the rule's, gets `507 partner_storage_quota_reached` over HTTPS
and the usual answers for a full quota over the other protocols. The limit
of the tenant and the size of the storage still apply: whichever is reached
first refuses the file. A limit below what the partner already has deletes
nothing.

A limit set in the browser or over HTTPS is in force at once for every
server on the same storage. One set on the command line, which may run on
another machine, takes up to a minute, as for a tenant's limit.

These limits and the rule move with the estate to another installation
([file bundles](file-bundle.md#restore-an-estate-in-another-workspace)). The
tenant's own limit does not: it is the operator's, not the tenant's.

### A warning before a limit is reached

A fuel gauge is of little use if it only speaks when the tank is empty. So
from 80 percent of a limit on, **Attention** lists who is running out of
room, in the section **Storage nearly full**:

| Who looks | What they see |
| --- | --- |
| a tenant administrator | the tenant itself and every partner that has used 80 percent of its limit or of the rule for every partner, the fullest first |
| an administrator of a partner | that partner alone, and nothing about the others or the tenant |
| any other account | that the section is hidden from them |

An entry reads `near_limit: 85 percent of the bytes the partner may store`,
or `full: all of the files the partner may store` once nothing more fits.
Bytes and files are both compared, and the one closer to its end is named.
A large file can be refused before the limit is quite reached, because it
must fit as a whole.

What to do: remove files nobody needs, or raise the partner's limit under
**Partners**, or the rule for all of them. Only the server's operator can raise
the tenant's.

The same warning comes in three more ways:
- **By mail.** An [attention digest](attention-digests.md) counts it like
  any other section, or alone with `"sections": ["storage_near_limit"]`.
- **As an alarm.** `GET …/attention/metrics` counts it, and the shipped
  alerts `FreightctlPartnerStorageNearLimit` and
  `FreightctlPartnerStorageFull` watch those counts.
- **On the command line**, with `freightctl attention`.

How much is stored is written down beside the files, not in the database. So
the digest worker and the command line must be told where that is, with the
servers' `--storage`, `--max-stored-bytes`, `--max-stored-objects` and
`--tenant-storage-percent`. Without `--storage` they say that storage was not
checked. The section then counts as hidden, never as "nothing to do". The
same holds on a server that has not finished its first count.

A partner without a limit is never listed, if there is no rule for every
partner either, because only the tenant's limit or the whole storage can stop
it. How full the whole storage
is concerns all tenants, so it is shown to the operator alone.

### Who holds what

`freightctl storage-tenants --storage DIR` on the server lists what each
tenant holds, the largest first, with the limits. A tenant's own limit is
shown as `max_bytes` and `max_objects` as soon as it is in force. `/metrics`
reports how much the largest tenant holds, and with
`freightctl_custody_fullest_tenant_ratio` how near any tenant is to its
limit, without naming one. The alert `FreightctlTenantStorageNearLimit` warns
at 80 percent.

Tenants and partners are counted when a server starts and then kept up to
date with every change. Until the first count after an upgrade is done, only
what a tenant or partner stored since then counts toward its limit. A limit that is
reached is checked against a new count at most every ten minutes, so after a
crash one of them may be refused that long for room it no longer uses.

## What is kept

- **A resumable upload** (HTTPS uploads, tus, the browser) keeps every chunk
  it confirmed before the disk filled. Its ticket stays open at that
  position, and the refused chunk is not kept.
- **An OFTP2 or PeSIT transfer with restart** keeps what arrived when the
  connection breaks, but not when it is refused for lack of room: that part
  would go on taking the room everybody else is short of too. It starts again
  from the beginning.
- **A single-request upload** is refused whole. Nothing is accepted or
  published.
- Files already accepted are unaffected.
- The database lives elsewhere and keeps working.

## Warning before it fills

The installation's Prometheus endpoint (`/metrics`, behind its scrape
token) reports two figures:
- `freightctl_custody_filesystem_free_bytes`: the bytes the custody
  filesystem still gives this service, after reserved blocks and quotas;
- `freightctl_custody_filesystem_size_bytes`: the filesystem's total size.

Alert on the free bytes falling, so the warning comes before people see
refused uploads. For example, alert when less than 10% remains:

```yaml
- alert: FreightctlCustodyFilesystemLow
  expr: freightctl_custody_filesystem_free_bytes < 0.1 * freightctl_custody_filesystem_size_bytes
  for: 10m
```

These are installation-wide figures, because every tenant shares the custody
root. They are not in any tenant's Attention list: watching shared free space
would reveal other tenants' upload volume. Platforms that cannot report free
space (Windows today) omit both gauges rather than guess.

## What to do

1. Free space on the custody filesystem, or grow it. Do not delete files
   inside the custody directory by hand; freightctl's
   [retention](retention.md) deletes accepted files safely.
2. Resume. An open upload continues from its confirmed position, and partners
   retry.

## How it works

The filesystem answers a full disk with `ENOSPC`, or `EDQUOT` for an
exhausted disk quota (Windows: `ERROR_DISK_FULL` or `ERROR_HANDLE_DISK_FULL`).
The custody layer names those `ErrStorageFull` wherever it writes. It does
not treat them as a stale storage handle, so the storage directory is never
reopened because the disk is full.

## Proof

`TestFullCustodyDiskRefusesHonestlyAndResumesAfterSpaceReturns` (tags
`integration` on macOS, `integration smalldisk` on Linux) puts custody
storage on a real 24 MiB filesystem that the test creates, mounts and removes:
HFS+ through stock `hdiutil` on a Mac, ext4 through a loop device on Linux.
Mounting needs root on Linux, so the test asks `sudo` for that one step. A
filler file leaves about 3 MiB free.

1. **A resumable upload.** A 6 MiB upload confirms 2 MiB, and its next chunk
   gets `507 storage_full`. The upload stays open at 2 MiB, and nothing is
   published.
2. **A single-request upload.** A 4 MiB upload is refused the same way.
3. **Space returns.** After the filler is removed, the upload resumes from
   2 MiB and completes. The published file is the exact original bytes, with
   exactly six checkpoints.

`TestStockClientsOnAFullDisk` (same tags) sends 4 MiB to the same kind of
disk with OpenSSH's `sftp` and `scp` and with `curl` over FTPS. Each is
refused with its protocol's answer from the table above, and none shows a
folder of the server. Nothing is published, and the room is given back at
once: a small file still arrives right after. Once there is space, the same
commands succeed. It then does the same with the quota used up.

`TestASmallFileNeedsOnlyItsOwnRoom` sends a small file, one that does not fit
and one over `--max-file-bytes` through OFTP2, PeSIT and AS4 receiving, each
into a store with less room than the largest file.

Without the classification, the first test sees the vague
`503 operation_unavailable`. Unit tests pin the FTP replies (452 and 552)
and the SFTP message, and check that no storage path leaks.

Not shown yet:
- Free-space gauges on Windows.

## When the database's storage is full

freightctl keeps two things for every file: the bytes, on the custody disk
above, and the record of them, in PostgreSQL. If the disk under
PostgreSQL's data fills up, the record cannot be written, so the file is not
accepted either, just as a full custody disk turns the bytes away. Writes
that still fit into pages PostgreSQL already has go on succeeding; the
first one that needs the database to grow is refused:

| Interface | What the client sees |
| --- | --- |
| HTTPS, browser | `507` with `{"error": "database_storage_full"}` |
| FTP, FTPS | `452` "insufficient storage space in system: the freightctl database is full and the file was not accepted; retry after space is freed" |
| SFTP | a failure whose message says the freightctl database's storage is full |
| CLI | "the database's storage is full, so nothing was recorded: free space on the PostgreSQL data volume or add storage, then retry" |

Nothing is acknowledged that was not recorded, and reads keep working.
PostgreSQL's own message, which names its internal files, is never passed
on. Free space on the PostgreSQL data volume or add storage, then retry the
same request with the same key; freightctl and PostgreSQL need no restart.
Watch the volume with your database monitoring: freightctl's readiness check
reads, so it stays green while writes are refused. Keep the write-ahead log
on its own volume, or with enough headroom: a full write-ahead log makes
PostgreSQL stop, which readiness reports as `database`.

`TestFullDatabaseVolumeRefusesByNameAndRecoversWithoutRestart` (tags
`integration dbfullpeer`) runs stock PostgreSQL in its own container with its
data on a 160 MiB volume and its write-ahead log on another, fills the data
volume under a running server, and uploads until the first upload needs the
database to grow. That upload is refused with `507 database_storage_full`
and not recorded, reads continue, and after the filler is dropped the same
keyed upload is accepted and reads back exactly. Without the classification
the same upload answers `503 operation_unavailable`. Unit tests pin the FTP
and SFTP answers and check that PostgreSQL's file names do not leak.
