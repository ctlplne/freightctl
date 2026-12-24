# Receive files over PeSIT

PeSIT is the file transfer protocol French banks and their customers have
used since the 1980s (version E, 14 July 1989, "hors SIT" profile for
exchanges outside the interbank network). `freightctl serve-pesit` is a
PeSIT server: a partner's PeSIT requester calls it and writes files to it.

Think of a registered-mail counter. The partner introduces itself
(CONNECT: its identifier and password), announces one file (CREATE: name,
transfer number, record format), opens it and says it will write (ORF,
WRITE), then hands the file over in records ("articles") with a numbered
slip every so often (SYN: "you have everything up to slip n"). When it is
done it states how many bytes and records it sent (TRANS.END). Every step
is answered with an acknowledgement carrying a diagnostic; 0 means yes.

freightctl answers "received" (ACK(TRANS.END) with diagnostic 0) only after
it has:

1. counted the bytes and records that arrived and compared them with the
   partner's counts (a mismatch is diagnostic 3 319, nothing is kept);
2. stored the exact bytes in custody, sealed under the transfer's own name;
3. committed the file, its publication (or its hold for intake checks) and
   the PeSIT record in one PostgreSQL transaction.

So "received" means durably accepted. If the answer is lost, the partner
sends the transfer again: the same requester, server, file name, transfer
number and creation stamp name the same file, so a resend stages into the
same sealed object (it must be byte-identical) and is answered "received"
without a second copy.

## Security

PeSIT carries the partner's password (at most 8 characters) in the CONNECT
element. freightctl therefore speaks PeSIT only inside TLS 1.3 (PeSIT-TLS),
from the first byte, with its own certificate; plain TCP is not offered.
The partner's password is configured as its SHA-256, never stored. An
optional pre-connection message (24 EBCDIC bytes: "PESIT", an identifier,
a password) is answered ACK0 and otherwise ignored: CONNECT authenticates.

## Configure

The protected configuration names this server's identity (what partners
call, PI 4) and each partner (identifier PI 3, password SHA-256, folder):

```json
{
  "schema_version": 1,
  "server_id": "FREIGHTCTL",
  "partners": [
    {"requester_id": "WAARPC", "password_sha256": "<sha256 of the password>", "directory": "/inbound/waarp"}
  ],
  "sync_interval_kb": 64,
  "sync_window": 4
}
```

Up to 32 partners per listener; their folders may not overlap. A partner
may also have an `"outbox"` folder: see [Serve reads](#serve-reads). The
checkpoint interval and window are the largest accepted: a partner asking
for smaller values gets them.

`"max_concurrent"` (1 to 1024, default 32) is how many calls there may be at
once. One address may have a quarter of them, and at least four; one more is
closed at once and may call again. A caller has 20 seconds to give its
identifier and password; a partner that has done so may take its time. So
callers who connect and say nothing never keep the partners out.

```sh
freightctl serve-pesit --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/pesit-writer.token \
  --storage .private/custody --request-file .private/pesit-receive.json \
  --cert .private/pesit-tls.pem --key .private/pesit-tls.key \
  --listen 127.0.0.1:28459
```

The credential needs `write` at the partner root. A received file is
published at `<directory>/<file name>`; with an intake policy it is held
for checks instead, exactly like any other upload.

## What this first profile takes and refuses

| Partner asks for | Answer |
| --- | --- |
| Unknown identifier, wrong password, a password change (PI 5 bytes 9-16) | RCONNECT 3 304 |
| Another server identity | RCONNECT 3 301 |
| Version other than E (PI 6 = 2) | RCONNECT 3 308 |
| CRC (PI 1), read-only access (PI 22 = 1) | RCONNECT 3 305 |
| A file that is not binary (PI 16 = 2), a name with characters other than letters, digits, `.` `_` `-` (at most 76), a non-sequential organisation | ACK(CREATE) 2 200 |
| A name already published, or a different file under the same delivery note | ACK(CREATE) 2 204 (checked again at acceptance) |
| A file whose announced size (PI 42) does not fit into the storage, or one that turns out not to | 2 206 at ACK(CREATE), or while it arrives; the same transfer is welcome once there is room |
| The custody disk or the database is full, or the database is away | 2 201 (resources temporarily short) |
| Compression (PI 21) | ACK(ORF) 2 210 |
| Reading a file (SELECT), messages (MSG) | refused (2 226), the connection stays |
| A record longer than announced (PI 32) | ABORT 2 220 |
| More data than the checkpoint interval without a SYN | ABORT 2 222 |
| Counts that disagree at TRANS.END | ACK(TRANS.END) 3 319 |

Records of a binary file are stored back to back (their boundaries carry
no meaning for binary data); the record count, format and length are
recorded with the file.

## Restart

Without `"restart": true` every interrupted transfer starts again from the
beginning: ACK(WRITE) names restart point 0, restarting is not offered
(PI 23 = 0) and checkpoints are acknowledged as flow control only.

With `"restart": true` each transfer is received into a durable partial
beside custody, named after the transfer (requester, server, file name,
transfer number). At every checkpoint (SYN) the partial is synced to disk
and a note records the checkpoint, bytes and records it covers, before the
partner hears ACK(SYN). Like a parcel delivered in several trips: what was
signed for at each slip stays stacked in the back room. If the connection
breaks, the partner's restarted transfer (CREATE with PI 15 = 1) is told
to resume after the last noted checkpoint (ACK(WRITE) PI 18) and the
partial is cut back to it; RESYN during a transfer goes back to that
checkpoint too (an earlier one is refused, 2 218). The file is sealed and
accepted only when it is complete and its counts match; a partial is never
published. Partials untouched for three days are removed when the server
starts.

After a restart, PeSIT E does not say whether the end-of-transfer counts
cover the whole file or only what was sent since: stock Waarp Gateway
counts all the bytes but only the records since the restart. Each count is
accepted when it is exactly one of the two, and echoed as announced.

Text and EBCDIC files (PI 16 = 0 or 1) are not yet implemented: only binary
files are received or served. A partner reading files from this server is
covered under [Serve reads](#serve-reads). Sending files to a partner's PeSIT
server is a delivery: see [PeSIT delivery](pesit-delivery.md).

## Interoperability

Proven with stock Waarp Gateway 0.18.0 (an independent open-source
implementation) as the requester over TLS 1.3: binary files of 60 bytes
and 3 MB arrive byte-identical with their record counts, a wrong password
is refused at connection, and a second file under a name already taken is
refused before any byte travels
([F762](qualification/evidence/F762-pesit-receive-stock-waarp.json)). With
restart on, a 3 MiB transfer aborted at checkpoint 15 was resumed by
Waarp's operator, continued after the 983,040 bytes held and accepted once,
byte for byte ([F764](qualification/evidence/F764-pesit-restart-stock-waarp.json)).

## Messages and acknowledgements

A partner with `"messages": true` may send freightctl's server messages
(MSG, or MSGDM, MSGMM and MSGFM segments of at most 64 KiB in all), such as
the end-to-end acknowledgement stock Waarp Gateway's SENDMESSAGE task sends
after it has processed a file: file type 0 ("acknowledgement of a file's
reception"), the file name and the transfer number freightctl sent it
under. Like a letter tray at the counter: each note is logged once, as it
came, with its event (migration 144) before the partner hears ACK(MSG) 0.
The text is the partner's own words, untrusted: freightctl keeps its SHA-256,
length and at most 2,048 printable characters. A partner without the
setting is refused (2 226). The acknowledgement says what the partner's
side did with the file; freightctl does not turn it into a delivery state.

## Serve reads

A partner with an `"outbox"` folder may read its files by name: SELECT
names a flat file, which is `<outbox>/<name>` and nothing else (a name never
reaches another folder; anything not there is 2 205). freightctl describes
the file (ACK(SELECT): transfer number, binary, variable records of at most
4,096 bytes, size, stamp), opens it (ORF), and on READ from the beginning
sends its records with checkpoints the partner acknowledges, reading
custody with its own read authority rechecked as it goes. A read restarted
from a checkpoint is refused (2 214): it starts again whole. When the
partner states its counts (TRANS.END) and they equal what was sent exactly,
the collection (partner, file revision, bytes, records, transfer number) is
recorded with its event (migration 143) before ACK(TRANS.END) 0; otherwise
nothing is recorded and the answer is 3 319. Like a counter's collection
book: the partner signs for exactly this parcel, once.

## Read files from a partner's PeSIT server

`freightctl pesit-pull` is the other direction of collection: freightctl
calls a partner's PeSIT server as requester inside TLS 1.3 and reads one
file by name (SELECT, ORF, READ), like collecting a registered parcel at
the partner's counter. The records arrive with checkpoints freightctl
acknowledges; when the server says it has sent everything (DTF.END),
freightctl keeps the file (exact bytes sealed, file, publication or hold
and the PeSIT record in one transaction) and only then tells the server how
many bytes and records it received (TRANS.END). The server's confirmation
(ACK(TRANS.END) 0 with the same counts) makes the result `received`; a file
kept but not confirmed is `kept_unconfirmed`.

```json
{
  "schema_version": 1,
  "destination": {"address": "192.0.2.20:6330", "server_name": "pesit.partner.example",
    "ca_reference": "/etc/freightctl/partner-pesit-ca.pem", "ca_sha256": "<sha256>"},
  "requester_id": "FREIGHTC",
  "server_id": "PARTNER",
  "password_reference": "/etc/freightctl/pesit.password",
  "file_name": "out/statement.bin",
  "file_type": 0,
  "directory": "/inbound/partner"
}
```

```sh
freightctl pesit-pull --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/pesit-writer.token \
  --storage .private/custody --request-file .private/pesit-pull.json
```

The file is published as `<directory>/<last segment of file_name>`.
Binary files only. A server that states no record length (stock Waarp
Gateway says 0 for a file it serves from disk) is read with records bounded
by the element size. A name already taken in the folder is refused before
any data (2 204), as is anything the server refuses (for example a missing
file, which stock Waarp answers 2 215). A broken read starts again from the
beginning. Proven with stock Waarp Gateway 0.18.0 as the server
([F765](qualification/evidence/F765-pesit-read-stock-waarp.json)).

