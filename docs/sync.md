# Folder sync

`freightctl sync` keeps one folder on your computer and one freightctl folder
in step. Think of two copies of a shared binder kept by two people. A small
state file remembers the last version both copies agreed on, called the
*base*. Each run compares both sides with that base and does the one safe
thing for each file:

| Local | Remote | What sync does |
| --- | --- | --- |
| new | absent | uploads it **create-only**: if a file appeared remotely meanwhile, nothing is replaced |
| absent | new | downloads it and links it into place, so an existing local file is never replaced |
| same bytes | same bytes, no base yet | records them as agreed (`resolved`) |
| changed | unchanged | uploads it with `If-Match-Revision` set to the agreed remote revision, so a change that lands meanwhile is never overwritten |
| unchanged | changed | downloads it and replaces the local file only if it still holds the agreed bytes |
| changed | changed differently | a **conflict**: both sides are left alone, and the remote revision is saved beside the local file as `name (freightctl r<revision>).ext` |
| deleted | unchanged | reported in `pending_local_deletions`; the remote file stays until a person approves deleting it |
| unchanged | deleted | reported in `pending_remote_deletions`; the local file stays until a person approves deleting it |

Sync never deletes on its own: deleting data needs a person's explicit
decision, path by path (see [Approve a deletion](#approve-a-deletion)). A
file deleted on one side but changed on the other is brought back from the
side that changed it.

## Run it

```bash
freightctl sync --url https://files.example.net:8443 --tenant <tenant UUID> --partner <partner UUID> --token-file .private/partner.token --local ~/Shared/team --remote /team
```

`--remote` is a folder relative to the credential's own root, and it must
exist. `--ca-file` adds a PEM CA for a private listener. The credential is
read from the protected file and never printed. Every copy is an ordinary
upload or download through the HTTPS namespace API with the credential's
own permissions, so intake checks, quotas, events, retention and
[sharing](shares.md) apply exactly as for any other file.

The run prints one JSON report: `uploaded`, `downloaded`, `resolved`
(with each file's ID, revision and SHA-256), `conflicts`,
`pending_local_deletions`, `pending_remote_deletions`, `skipped` (with a
reason), `unchanged` and `hashed` (how many local files the run read; see
[What a run reads](#what-a-run-reads)). `result` is `synced` when nothing needs a person,
`attention` when something does, and `failed` with a non-zero exit when the
run stopped. Run it again at any time; a run with nothing to do changes
nothing.

### Keep it running

Add `--every 5m` (any interval from 1s to 24h) and sync keeps going: one run,
a wait, the next run, until you stop it with Ctrl-C or `SIGTERM`. Each run
prints its own one-line JSON report, so the output is one report per line.
Like a caretaker who walks the same rounds on a timer, it does exactly what a
single run does, every time. A run that fails (the network drops, the server
is busy) is reported as `failed` and tried again at the next interval; a
refusal of the credential itself (401 or 403) stops the watcher, because
retrying cannot fix it. A stop during a run is reported as `stopped` and ends
the watcher cleanly. On Linux and macOS a run reads only the local files
that may have changed (see [What a run reads](#what-a-run-reads)); on other
systems it reads every file, so pick an interval that suits the folder's
size there. `--every` does not take `--keep-local`,
`--delete-remote` or `--delete-local`: those are a person's decisions, made
in a single run.

## Large files move in pieces

A file larger than 4 MiB moves piece by piece, like a long letter posted as
numbered pages: each 4 MiB page is its own request, a page whose connection
is cut is sent again on a fresh one, and the letter counts only when every
page has arrived and the SHA-256 of the whole matches. Files of 4 MiB or
less move in one request, as before.

- **Up:** sync opens a segmented [upload ticket](protocols/resumable-uploads.md)
  for the exact size and SHA-256 it hashed, create-only or bound to the
  agreed remote revision just like a single upload, and records the ticket
  in the state file before any piece moves. The server accepts the file only
  when the whole of it matches; nothing is published before that.
- **Down:** sync reads the exact remote revision (its file ID) with ranged
  requests into a hidden `.freightctl-part-…` file beside the destination,
  with a journal of the pieces already on disk, and places the file only
  after the SHA-256 of the whole matches the server's.

Both use the [accelerated transfer](accelerated-upload.md) client, so on a
long, lossy link with spare capacity a large file may use several
connections; on a full link it stays at one.

**Why it matters.** `serve` gives every request at most 90 seconds to
arrive and 90 seconds to be answered. A file sent in one request must
cross the link in that time: a 1 GiB file needs about 95 Mbit/s. A 4 MiB
piece needs about 0.4 Mbit/s, so large files sync over slow links too.

**A stopped run continues.** If a run is stopped, reaches its `--timeout`
(10 minutes by default, up to 6 hours), loses the network or the computer
restarts, the next run continues the same upload ticket and sends
only the pieces the server does not hold, and continues the partial
download from its journal. A ticket whose file changed meanwhile, or whose
remote base changed, can never finish: the next run stops it (`abort`)
instead of leaving it open on the server, and starts again. A ticket also
[expires](protocols/resumable-uploads.md#when-an-upload-expires), 7 days after
it was opened unless the server is set otherwise; a run after that sends the
file from the start. After a run with
no error, sync also stops any ticket and removes any partial download that
no file needs any more (a file deleted, settled as a conflict, or replaced
remotely with a newer revision). A file larger than the server stores is
skipped with `larger_than_server_limit` before any piece moves.

## What a run reads

To notice a local change, sync must know each file's bytes. Reading every
file on every run is safe but slow for a large folder, so on Linux and macOS
sync keeps a seal on each file it has agreed on, like the seal on a weighed
parcel: when it reads a file and finds the agreed bytes, it records what
the kernel says about the file without reading it (size, modification
time, change time, inode and device) and when the read began. A later run
that finds the same five values does not read the file again.

- The **change time** moves on every write, and also when a tool sets the
  modification time back, so a file rewritten with the same size and its
  old modification time is still read and uploaded.
- A file whose times lie within **2 seconds** of the read is read again on
  the next run, even though nothing changed, because some file systems keep
  times in steps of up to 2 seconds and a second write in the same step
  would not move them (git treats its index the same way). Once a read
  begins more than 2 seconds after the last write, the seal holds.
- A downloaded file is read once on a later run to seal it. A file renamed
  or replaced by a copy has a new inode, and is read again.
- `hashed` in each report counts the files that run read; an idle folder
  reports 0.
- `--rehash` reads every file, trusting no seal, for example after
  restoring a folder from a backup tool that rewrote files without changing
  their times. On Windows and other systems without a change time sync
  reads every file on every run.

## Resolve a conflict

Open both files and decide:

- **Keep the remote version:** copy the conflict copy over the local file. The
  next run sees equal bytes and records them as agreed.
- **Keep the local version:** run sync with `--keep-local /path/in/folder`. It
  uploads the local file over exactly the remote revision the conflict saw.
  If either side changed again since, it refuses and asks you to run sync
  again first.

Conflict copies stay on your computer. Sync never uploads a file named
`… (freightctl r<n>)…`, because that would only copy a remote revision back
under another name. Delete or rename them when you are done.

## Approve a deletion

A report lists deletions it did not copy. To carry one out, name it on the
next run, like signing a shredding request for one labelled folder:

- `--delete-remote /path` for a file in `pending_local_deletions` (you
  deleted it here): sync removes the remote copy, but only at the exact
  revision and file the run listed and the state agreed on. If anyone
  changed it meanwhile, the server refuses and the file is reported as
  `remote_changed_during_sync` instead.
- `--delete-local /path` for a file in `pending_remote_deletions` (it was
  deleted there): sync removes the local copy, but only if it still holds the
  agreed bytes when it is about to remove it. Otherwise it is reported as
  `local_changed_during_sync`.

Each flag takes one path relative to `--local`, using `/`, and may be
repeated (up to 100 of each per run). Before anything moves, every approval
is checked against this run's view: a path that is not a pending deletion of
that kind now (approved for the wrong side, already done, or changed since
the report) stops the run with an error and changes nothing. Carried-out
deletions are listed in `deleted_remote` and `deleted_local`. The remote
removal is an ordinary `remove` path command with the credential's own
permissions (`manage_paths`), so retention and events apply as for any other
removal.

## The state file

By default it is `<local>/.freightctl-sync.json`, mode 0600, replaced
atomically after every change, so a stopped run resumes from what actually
happened. It records the tenant, partner, both folders and, per file, the
agreed file ID, revision, SHA-256 and size, plus any open conflict, and
under `uploads` the ticket of each large file still moving (its ID, the
SHA-256 it carries and the remote revision it replaces, or `new`), and per
agreed file the seal described in [What a run reads](#what-a-run-reads)
(`local_stamp`). It holds no credential. It belongs to one tenant, partner and pair of folders; using it
for another pair is refused. Use `--state-file` to keep it elsewhere. Names
beginning with `.freightctl-sync` and temporary `.freightctl-part-…` files are
never synced; the `.freightctl-part-…` names are sync's own partial
downloads, and a run with no error removes the ones no file needs.

Only one sync at a time uses a state file. Each run, and a watcher for its
whole life, holds an operating-system lock on `<state file>.lock` beside it
(`flock` on Linux and macOS, `LockFileEx` on Windows). A second sync for the
same state file is refused at once with "another freightctl sync is using
this state file" and prints no report, so a watcher and a run started by hand
never replace each other's state. The system releases the lock when the
process ends, even after a crash, so nothing stale is left to clean up.

## Limits and bounds

- At most 10,000 entries and 32 folder levels on each side; files up to
  10 GiB (the server's own limit may be lower: `serve --max-file-bytes`,
  64 MiB by default and at most 1 GiB; a larger file is skipped with
  `larger_than_server_limit`).
- Each piece must arrive within the server's 90-second request limit: at
  4 MiB, about 0.4 Mbit/s. A file of 4 MiB or less is one request and needs
  the same speed for its whole size.
- Only regular files and folders. Symbolic links, devices and names the
  server would store differently (not Unicode NFC, a trailing dot or space,
  `:` or `\`, reserved Windows names) are skipped with a reason.
- **Names that differ only in case.** The server keeps names exactly, so
  one folder may hold `Report.csv` and `report.csv`, but a Windows or macOS
  disk sees them as one file. Like two pupils with the same name read
  aloud from a register, sync will not guess which is meant: every name in
  such a group, whether the clash is in the file's name or any of its
  folders (`/Dir/a.txt` and `/dir/b.txt`), local or remote, is skipped with
  `names_differ_only_in_case` on every run, and nothing is downloaded,
  uploaded or replaced for it. Case is compared by Unicode case folding
  (so `Straße` and `STRASSE` clash too). Remove or rename all but one
  spelling and the next run syncs it as usual. A local file whose name
  clashes with a different remote one is not uploaded as a second
  spelling.
- A run reads the bytes of every local file that is new, changed or not yet
  sealed, so a first run over a large folder reads all of it; later runs on
  Linux and macOS read only what changed. A file system that does not move
  the change time on a write would hide changes from the seal: use
  `--rehash` there.
- A download is checked against the server's size, SHA-256 and revision ID
  before it is placed. An upload is read back by path and must name the file
  the server accepted.
- Retries reuse an idempotency key derived from the path, the remote revision
  it replaces and the bytes, so a lost response replays the original
  acceptance instead of creating a second revision. A large file's ticket
  and its pieces carry their own keys, so a repeated piece or completion
  changes nothing.

## Evidence and what is not done

`TestSyncKeepsAFolderInStepWithoutOverwritingOrDeleting` runs `sync` against
a real HTTPS server on PostgreSQL and custody. It covers a first run with a
remote-only file and an identical name on both sides, local-only files with
a new remote subfolder, an idle run, a local edit, a remote edit, a two-sided
conflict that keeps both versions and never uploads its copy, `--keep-local`,
deletions on both sides that are reported but not propagated, approved
deletions (refused for the wrong side, a path that is not pending, a repeat,
a local copy changed since the report and a remote copy changed since the
report; carried out once per side otherwise), and a state file refused for
another folder. Changing sync to overwrite on a conflict, to upload local
edits without the revision guard, to upload conflict copies, to skip the
approval check or the side check, or to delete pending files without an
approval each fails it. The same test then starts a watcher (`--every 1s`):
a run started by hand while it runs is refused by the lock without a
report, a local file and a remote file each arrive on the other side within
a few runs, stopping it ends it cleanly with every report line `synced` or
`stopped`, and a run afterwards takes the lock again. Wrong watcher options
(under 1s, over 24h, or with an approval) are refused. Removing the lock,
running once instead of repeating, or accepting approvals with `--every`
each fails it. `TestSyncSkipsNamesThatDifferOnlyInCase` (on this Mac's
case-insensitive disk) has two remote files differing only in case skipped
on two runs with nothing written locally or remotely, the survivor
downloaded once the other is removed, and a local name clashing with a
different remote one not uploaded; without the clash check, one spelling
was downloaded at random and the other reported as
`local_appeared_during_sync` on every run.

`TestSyncMovesLargeFilesInPiecesThatSurviveStops` runs sync against a real
HTTPS server on PostgreSQL and custody whose request deadline is cut to one
second, through a 256 KiB/s link with small socket buffers, with 64 KiB
pieces. A 1 MiB file sent or fetched in one request is cut on that link,
and nothing is placed; piece by piece both arrive with exact bytes, and a
large local edit replaces exactly the agreed revision. An upload stopped
part way is finished by the next run on the same ticket, which sent about
610 KB of the 1 MiB file because the server held 448 KiB; a download
stopped part way is finished from its journal (about 614 KB fetched). A
ticket for bytes that changed while stopped is aborted; a replacement
stopped part way and then changed remotely becomes a conflict and its
ticket is aborted; a partial download of a revision replaced meanwhile is
removed; and a 9 MiB file on an 8 MiB server is skipped with
`larger_than_server_limit`. Always restarting tickets, never aborting
unused ones, never removing unused partial downloads, never resuming a
partial download, or sending large files in one request each fails it.

`TestSyncReadsOnlyLocalFilesThatChanged` (Linux and macOS) counts the files
each run reads against a real HTTPS server on PostgreSQL and custody: 12 on
the first run and 0 when nothing changed; 1 for a file rewritten with the
same size and its modification time set back, which is uploaded; 2 for a
touched file and a file replaced by an identical copy, with nothing sent;
1 for a file written just before a read, read again on the next run inside
the 2-second window; 1 for a file just downloaded; and every file with
`--rehash`. Ignoring the change time (the rewrite is then missed and never
uploaded), dropping the window, never trusting a seal, or not saving seals
when nothing else changed each fails it.

Not yet done: noticing changes the moment they happen (the watcher looks at
its interval, and every run checks every file's seal), a browser view,
removing emptied folders after an approved deletion, resuming a file of
4 MiB or less part way (it is sent again whole), and a side-by-side
comparison with a licensed GoAnywhere GoDrive installation. The final "local file still holds
the agreed bytes" check before a replacement narrows, but cannot close, the
window in which another program writes the same file.
