# Resumable upload tickets

A ticket lets an authorized sender continue a large file after interruption. It fixes the destination, expected length and SHA-256 before receiving bytes. The receiver seals bounded chunks and records their exact contiguous offset in PostgreSQL. The final path stays unavailable until complete-file verification and publication commit. A chunk receipt is durable progress; it is not file acceptance, malware clearance or business delivery.

The current profile uses the existing protected service token or enrolled SSH identity, with the same tenant, partner, actor, mount policy and write permission. Tickets are private to their creating actor, even when another actor has a full-root admin grant. Key rotation can use a newly enrolled key for the same actor; revocation stops the old key. Account-policy changes invalidate the ticket's frozen authority. Folder permissions and parent identity/revision are checked again before more writes. Recovery/reapproval after policy or parent changes is still required work; the server does not silently move the destination.

## HTTPS and CLI

Use the existing `/v1/tenants/{tenant}/partners/{partner}` prefix and bearer-token header:

| Request | Meaning |
| --- | --- |
| `POST .../uploads` | Create a ticket from strict bounded JSON and an Idempotency-Key. |
| `GET .../uploads/{id}` | Read current owned state, committed_offset and when it [expires](#when-an-upload-expires). |
| `PATCH .../uploads/{id}` | Append one chunk with Upload-Offset, X-File-Size, X-Content-SHA256 and Idempotency-Key. |
| `POST .../uploads/{id}/complete` | Assemble and durably accept; configured intake policy holds publication. Empty body and Idempotency-Key required. |
| `POST .../uploads/{id}/abort` | Stop an open ticket and [remove its pieces](#what-happens-to-the-pieces). An accepted file is never deleted. |

Creation JSON uses `path`, `expected_size`, `expected_sha256` and optional `expected_revision`, `mode`, `modified_at`. Replacing an existing file requires its exact current revision. The server also pins the parent identity/revision. Unknown fields and trailing commands are rejected. Normal paths cannot use the reserved `.freightctl` component.

A PATCH succeeds only at the exact recorded offset. Its chunk digest and length must match the actual body. Chunks are 64 KiB–8 MiB, except that the final remaining piece may be smaller. A repeated key/meaning returns the original receipt without appending again; a changed body, offset or operation under that key fails. Read status to find current progress rather than assuming an old replay receipt is current.

The corresponding CLI commands are `upload-create`, `upload-status`, `upload-append`, `upload-complete` and `upload-abort`. Use the same tenant/partner/token references as identity/namespace commands, `--storage` for the configured store and `--idempotency-key` for each mutation. Creation reads `--request-file`; append reads a bounded regular `--chunk-file` at `--upload-offset`; other commands use `--upload-id`. No token values are printed. Creation can initialize a new private store; read-only status cannot create or replace a missing store identity.

Storage has a persistent UUID marker. A ticket cannot resume on another directory merely because both processes use the same database. Use the same initialized store on restart. Invalid markers are preserved and rejected, not overwritten. Metadata-only abort remains possible when storage is unavailable. Existing experimental unbound tickets cannot be guessed into a new store.

## Segmented (accelerated) tickets

Creation may add `segment_size`: a multiple of 64 KiB from 64 KiB to 8 MiB, with at most 4,096 segments. Such a ticket takes aligned segments in any order, over several connections at once. A segment at offset *N × segment_size* must be exactly that segment's length (the last one may be shorter). For these tickets `committed_offset` counts received bytes, and status adds `received_ranges` (merged half-open spans the server holds). PostgreSQL refuses misaligned, short, overlapping or past-the-end segments and any counter that differs from the stored segments. The same bytes sent again change nothing; different bytes for a held segment are a conflict. Completion is unchanged: whole-file length and SHA-256, then durable acceptance. Segmented tickets have no SFTP/FTPS path, and tus refuses them, because those protocols resume a contiguous prefix. [Accelerated upload](../accelerated-upload.md) describes the sender that uses them.

One credential may have 8 pieces (segments, ordinary `PATCH` or tus chunks) on their way at once; a ninth gets `503 upload_lanes_busy` with `Retry-After: 1`. The server checks authority and the piece's place before reading the body. It then receives the body into a reserved private file, holding no lock and [no turn](../api.md#how-many-requests-at-once), and adds the piece to its upload in one short transaction.

## Browser transfer-client tickets

The browser can prepare the same immutable receiving job without sending bytes. Choose the source and destination under **Uploads**, then **Prepare transfer ticket**. It displays the returned SFTP/FTPS paths and the exact expected digest/length. **Refresh upload status** reads durable progress or the saved accepted file ID after a lost reply. Reload discovers the same owned ticket. These browser controls use the same scoped upload API; [F067](../qualification/evidence/F067-ftps-browser-tickets.json) records their passing actual native Linux x86 Chrome/process-crash replay in both FTPS modes, with exact original output closure and independent bytes. Broader browser/platform and whole-journey qualification remain open.

## Stock SFTP

Creation returns a private protocol path such as `/.freightctl/uploads/<upload-id>`. It is a receiving job, not an ordinary published file. Use stock sftp with explicit host-key trust and your enrolled identity:

```text
reput local-file /.freightctl/uploads/<upload-id>
```

For a new zero-offset ticket, ordinary `put` also works. After interruption, `reput` obtains the stored checkpoint offset and sends the suffix. SFTP WRITE replies can cover an in-memory tail; only the recorded offset claims checkpoint durability. The default checkpoint is 1 MiB, configured with `--upload-checkpoint-bytes` between 64 KiB and 8 MiB. Disconnect drops an uncommitted tail while preserving sealed, committed pieces. Normal SFTP filenames keep their previous behavior; resume is opt-in through a ticket.

A successful CLOSE verifies and durably accepts the whole file. Under a configured [intake policy](../intake.md), completion creates a held revision; validation and separate release approval precede publication. The response’s acceptance field distinguishes that from the integrity-only profile. If all bytes were checkpointed but completion did not commit, use `upload-complete`, the HTTPS completion action, or this bound-destination SFTP completion command:

```text
rename /.freightctl/uploads/<upload-id> /the-ticket-destination
```

That control-path rename can finalize only the destination already fixed by the ticket. It cannot retarget it; repeated completion returns the same accepted revision. Ordinary namespace renames keep their existing permissions and revision rules. OpenSSH's client sets APPEND for reput and refuses reput when remote size is already equal/larger, which is why completion is a separate explicit action in that case. See the [OpenSSH client source](https://raw.githubusercontent.com/openssh/openssh-portable/master/sftp-client.c).

Ticket stat reports recorded progress. Ticket get/download is denied before and after completion; retrieve the accepted destination through its ordinary path. Directory enumeration, arbitrary truncation/reset, preservation attributes on the ticket, read/write handles and destination changes are unsupported. Final permissions/time come from the approved creation intent. A mismatched complete-file hash rejects publication; do not bypass it to force a resume.

## Explicit and implicit FTPS

Create the same ticket through HTTPS or the CLI, then use its `ftps_path`. New status/creation responses return this alongside `sftp_path`; historical saved receipts keep their original fields. The reserved path is `/.freightctl/uploads/<upload-id>` in both protocols. It names the actor-owned upload, not a host file or a published partner folder.

Use binary mode (`TYPE I`, or the engine's equivalent binary type). Ticket writers refuse ASCII conversion. `SIZE`/metadata reads report only the PostgreSQL committed offset, not a buffered tail. Resume `STOR` with `REST` at exactly that offset, or use `APPE` to append at the receiver's committed end. A truncated restart, a different offset, another actor or changed authority is refused. Ordinary filenames retain their existing transfer semantics.

For stock lftp, [the documented `put -c` command](https://lftp.yar.ru/lftp-man.html) continues an upload. The native Linux qualification uses:

```text
put -c original.csv -o /.freightctl/uploads/<upload-id>
mv /.freightctl/uploads/<upload-id> /the-ticket-destination
```

The second command can complete or recover only the destination fixed by the ticket. It cannot retarget the upload. The completion key is shared with the existing SFTP writer, so retrying completion recovers the same accepted file revision. An ordinary namespace rename still follows its normal permissions and revision rules.

A clean data completion and successful final reply mean that full length/digest verification and durable acceptance completed. Configured intake checks still hold the file until separate release. If the final reply is lost, read `upload-status`/HTTPS status and inspect its state, file ID and acceptance. A full `SIZE` alone is not file acceptance: all chunks can be durable while final verification is still incomplete. Use the bound completion rename or the ordinary API/CLI completion action when necessary.

Ticket download is refused before and after completion, and the control directories cannot be enumerated. Retrieve only the approved ordinary destination. Failed data transfer drops an uncommitted tail, keeps committed checkpoints and cannot publish a partial file. Set `--upload-checkpoint-bytes` on `serve-ftps` to choose the durable checkpoint size, between 64 KiB and 8 MiB; the default is 1 MiB. Bytes sent after the last committed checkpoint must be sent again after a crash.

The selected native ARM stand-in journey passes both FTPS modes with real PostgreSQL/storage. At `8e01a30`, stock lftp4.9.2/GnuTLS resume, bound completion and independently matched retrieval pass on native GitHub Linux ARM/x86 in both listener modes ([F064](../qualification/evidence/F064-ftps-upload-tickets.json)). [F065](../qualification/evidence/F065-ftps-public-crash-recovery.json) separately drives real CLI/HTTPS controls across an actual task-owned FTPS process SIGKILL/restart. It recovers the unchanged checkpoint and original completion receipt, then checks/releases and independently retrieves the exact bytes. The public CLI wiring defect found by that test is repaired. Both new native Linux ARM/x86 profiles pass at `23cb5c5`: 21 native FTPS records and 194 original commands each, including 12 public crash cases. Browser ticket journeys, power-loss, multi-host, database and broader recovery remain open.

## When an upload expires

An upload nobody finishes ends by itself, like a parcel locker that is emptied after a week. The ticket's `expires_at` says when: 7 days after it was created, or the time the server was started with (`--upload-expiry-seconds`, from 3600, one hour, to 2592000, 30 days). It is fixed when the ticket is created; sending more pieces does not move it.

After that moment the ticket takes no more pieces and cannot be completed: every attempt answers `410 upload_expired`, and reading it shows `state` as `aborted` with `expired` set. To send the file after all, create a new ticket; nothing of the old one is reused. Its [pieces are removed](#what-happens-to-the-pieces) at the first refused attempt, or when the same account next creates an upload (up to two expired tickets each time), whichever comes first.

One repeat still works after the end: the same request for a piece the server already acknowledged gets the same answer, so a client that lost the reply learns the piece was kept. [Folder sync](../sync.md) starts a new upload by itself, the accelerated sender stops at `resume` with `session_aborted`, and the browser's saved uploads show **expired** and ask you to choose the file again. A tus client reads the end from `Upload-Expires` and gets `410` after it.

PostgreSQL holds the server to this. A new ticket must carry an end within those bounds, the end never changes, nobody can mark a ticket as expired early, and five minutes after the end no piece or completion is recorded whatever the server asks for. Tickets that were open when a server was upgraded to this version got 30 days.

## What happens to the pieces

Each piece is sealed on disk as its own object. That is why a broken connection costs at most one piece, but it also means a 1 GiB file sent in 1 MiB pieces is 1,024 objects while it uploads, and each counts toward the store's ceiling (`--max-stored-objects`, a million by default). So when an upload ends, its pieces go, like packing boxes once the furniture is in place:

| The upload ended because | Its pieces are |
| --- | --- |
| the whole file was accepted | removed; the file is stored once, as one object |
| you aborted it | removed |
| its [time ran out](#when-an-upload-expires) | removed |
| your bytes did not match the declared SHA-256 | removed; start a new ticket |
| a stored piece changed on the server's own disk | kept, so a storage check can show the damaged one; the rejection's event names its offset |

The same database transaction that ends the upload marks its pieces as spare. The server then deletes them, checks that each one is gone and records an `UploadPiecesReclaimed` event. If the server stops in between, nothing is lost or misread: the pieces stay marked, a [storage check](../development.md) counts them as `reclaim_pending`, and the same account's next new upload removes them. An account that never uploads again leaves them there, still counted. The record of every piece (its offset, size, SHA-256 and event) is kept for good. If you restore older storage under newer metadata, a removed piece that reappears is reported as `reclaimed_bytes_present`, not as unknown bytes.

Only pieces are removed, never an accepted file, so this works the same while a file is under a [legal hold](../retention.md): the hold protects the accepted object, which holds the exact bytes. Completing an upload still needs room for one more whole copy of the file, because the file is stored before its pieces go.

## Bounds and evidence

This engineering profile has a 1 GiB file ceiling, 4,096 chunks per upload, 128 open tickets per actor, existing file/storage quotas, one-frame SFTP admission, eight handles/session and bounded writers/time. These are operational development budgets, not edition limits. Assembly temporarily needs another full-file allocation on disk. The pieces of an expired ticket stay until its account returns, so an account that never does keeps them. Configurable larger estates, 100 GiB/1 TiB gates, cleanup of strays from a crash in the middle of a piece, fairness, distributed backends and endurance remain open.

`python3 scripts/qualify-uploads.py` uses real PostgreSQL, stock curl and OpenSSH. It verifies private checkpoint receipts, exact retries, wrong offsets/digests, foreign actors, raw-chunk download denial, wrong-store rejection, a killed SFTP server, restart of both protocol services, CLI status and stock reput, independently matched final bytes, complete-prefix recovery, bound-destination denial, replay, CLI creation and abort, and that no piece is left once every ticket has ended. The broader foundation command also runs real database/storage isolation, conflict/corruption/revocation tests, race checks, bounded fuzzing and the previous HTTPS/SFTP journeys. No complete customer journey or enterprise qualification is inferred.

An account with read/deliver can choose **Review accepted artifact** from a
completed browser ticket. The review pins its saved file ID,length and SHA256,
then rereads current ordinary source/endpoint authorization. It sends no offer
or implicit forwarding permission. Held acceptance still needs current checks/
release;partial progress is never an accepted source. This also applies to a
completed ticket whose bytes arrived through its stock SFTP/FTPS transfer path;
actual combined stock-client exchange/collection/onward qualification remains owed.
