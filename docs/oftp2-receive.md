# OFTP2 receive

A trading partner's ODETTE FTP 2.0 station (RFC 5024, the protocol the
European automotive industry uses for EDI and engineering files) can send
virtual files straight into freightctl custody. `serve-oftp2` is the
responder for one partner agreement: the partner's station calls in over
TLS 1.3, identifies itself, sends files, and receives end-to-end responses
(EERPs), signed with freightctl's own pinned key when it asks for signed
ones.

Think of a goods-in dock for one supplier. The driver shows a badge (the
SSID: the partner's OFTP code and password). Each parcel comes with a
delivery note (the SFID: dataset name, the sender's date and time stamp,
originator, destination, format). The dock checks the note before the
parcel is unloaded, unloads it onto one labelled shelf, counts it against
the note's totals (the EFID), and only then signs "received in good order"
(the EFPA). Later, when the driver hands over the conversation, the dock
gives back a signed delivery confirmation for every parcel it owes one
(the EERP), and writes down that the driver took it (the RTR). A
confirmation the driver never took is offered again the next time the
partner calls; one the driver took is never sent twice.

## What is accepted

The first profile, `freightctl-oftp2-receive-tls-v1`:

- OFTP 2.0 (SSID level 5) over TLS 1.3, as a responder (the partner calls
  freightctl). freightctl identifies itself as a receive-only station
  (SSID mode `R`); a partner that only wants to receive is refused.
- One partner per listener, or several with `partners` (below): the
  calling station's SSID code must be a configured one and its password's
  SHA-256 must equal that partner's pin (compared in constant time); an
  unknown code is ESID 03, a wrong password ESID 04. TLS protects the
  session.
- Secure authentication (SSIDAUTH `Y`, RFC 5024 §4.2.4) with
  `"secure_authentication": true`: both stations must require it (a
  partner that does not is ended with ESID 12 before any file). After the
  SSIDs the partner sends SECD; freightctl challenges it with 20 random
  octets sealed (CMS EnvelopedData, AES-256) to the pinned partner signing
  certificate, which is then required, and the partner must read them back
  in its AURP (ESID 11 otherwise). Then freightctl sends SECD and opens the
  partner's challenge with its EERP key (the EERP certificate must allow
  key encipherment; 3DES or AES-256 challenges). Like each side posting the
  other a note in a box only the real addressee can open, and asking for it
  to be read back. Each step is written to the server log.
- Buffer size and credit are the smaller of what each side offers
  (defaults 4096 octets and 64 buffers). OFTP buffer compression
  (repeated-octet runs) is decoded when the partner asks for it.
- Files from the partner, addressed to this station (SFIDORIG is the
  partner's code, SFIDDEST is this station's code), format `U`
  (unstructured) or `T` (text), not encrypted and not signed. Text files
  are kept as the exact octets sent.
- Record files `F` (fixed) and `V` (variable), without file services, with
  records of 1 to 65535 octets (SFIDLRECL): RFC 5024 leaves the local
  form open (§1.5), so freightctl keeps the records. Fixed records are
  stored back to back and must all have the first record's length; variable
  records are each stored behind a 2-octet big-endian length, the form
  §6.5 defines for keeping records. Like copying a ledger line by line: the
  line breaks survive. A record ends with the end-of-record flag of its last
  subrecord; EFIDRCNT must be the exact number of records and EFIDUCNT the
  record data octets (lengths not counted). A signed EERP for a V file
  hashes the record data alone, as transmitted (not the lengths custody
  adds). Unequal fixed records, a record
  over the announced length, an unfinished last record or a wrong count are
  refused after the last octet (EFNA 99 or 10, the text saying which).
  Restart is offered for U and T files only. F and V files may also come
  inside an envelope (compressed, signed or encrypted; migration 127): the
  unpacked content must already be whole fixed records, or the §6.5
  sequence of lengths and records, and is kept as it is; EFID then carries
  no record count, the transmitted file being treated as U. (Stock
  mendelson announces such files as U anyway.)
- Compressed files (SFIDCOMP `1` with SFIDENV `1`, profile
  `freightctl-oftp2-receive-tls-cms-zlib-v1`): the virtual file is a CMS
  CompressedData envelope with ZLIB (RFC 5024 §6.4, RFC 3274), in DER or
  the streaming BER BouncyCastle writes. freightctl unpacks it as it
  arrives and keeps the **original** octets in custody, bounded by the same
  file limit as the envelope (a small envelope cannot unpack into an
  unbounded file). The record also keeps the envelope's size and SHA-256,
  because a signed EERP carries the hash of "the transmitted Virtual File,
  i.e., not the hash of the original file" (§5.3.13). Like a vacuum-packed
  parcel: the shelf holds the unpacked goods, and the receipt names the
  pack as it arrived. Any other envelope, a damaged ZLIB stream or octets
  after the envelope are refused once the partner has finished sending.
- Signed files (SFIDSEC `02` with SFIDENV `1`, profile
  `freightctl-oftp2-receive-tls-cms-signed-v1`), when the agreement pins the
  partner's signing certificate: the virtual file is a CMS SignedData that
  carries the file. freightctl streams the content into custody while
  hashing it, and only after the last octet checks the one signer: issued
  to exactly the pinned certificate (current, digital signature allowed),
  the digest of the file's cipher suite (SHA-256 for 03/04, SHA-512 for
  05/06), signed attributes naming id-data and the digest of exactly what
  arrived, and an RSA PKCS#1 v1.5 signature over them. Certificates inside
  the envelope are ignored. Only then is the file sealed and published; a
  signature that does not verify gets EFNA 99 and nothing is published.
  The record keeps the envelope's size and SHA-256 (what a signed EERP
  hashes) and the certificate pin. Like a sealed letter: the seal is
  compared with the sender's known stamp before the letter goes in the
  tray.
- Encrypted files (SFIDSEC `01` with SFIDENV `1`, profile
  `freightctl-oftp2-receive-tls-cms-enveloped-v1`), when the agreement sets
  `accept_encrypted_files`: the virtual file is a CMS EnvelopedData to this
  station's certificate (the EERP certificate, which must then allow key
  encipherment as well as digital signatures; one station certificate, as
  OFTP2 stations commonly use). The content key must be transported to
  that certificate (issuer and serial number) with RSA PKCS#1 v1.5, and
  the content cipher must be the suite's: 3DES-CBC for 03 and 05,
  AES-256-CBC for 04 and 06. freightctl decrypts as the octets arrive and
  keeps the plaintext; the padding and the envelope's end are checked
  before anything is sealed, and every failure (another recipient,
  another cipher, broken padding or envelope structure) gets the same
  EFNA 99. The record keeps the envelope's size and SHA-256 and the
  certificate pin. Like a locked courier bag opened with the station's
  own key.

  A lock keeps the contents private; it does not prove nobody changed
  them. CBC encryption has no checksum, so a changed block in the middle
  decrypts to different bytes without any error. Even a change to the
  last block passes the padding check about 1 time in 256. Three things
  carry integrity:
  - TLS protects the bytes on the way.
  - A signed EERP returns the suite's hash of exactly the envelope that
    arrived, so the sender can compare it with what it sent.
  - When the file itself must prove it is unchanged, the agreement asks
    for signed and encrypted files (below), whose signature check
    refuses any change
    ([F778](qualification/evidence/F778-cbc-damage-claims.json)).
- Files with two or three file services (SFIDSEC `01`–`03`, SFIDCOMP `1`,
  SFIDENV `1`, profile `freightctl-oftp2-receive-tls-cms-layered-v1`,
  migration 128), when each service on its own would be accepted. RFC 5024
  §6.1 fixes the sender's order (sign, then compress, then encrypt), so the
  envelopes nest like boxes in boxes: EnvelopedData outermost, then
  CompressedData, then SignedData around the original. freightctl opens
  them in reverse as the octets stream in (decrypt, unpack, verify) and
  keeps the original. The record names the services (`file_security`
  `cms-signed`, `cms-encrypted` or `cms-signed-encrypted`, and
  `file_compression`), both certificate pins and the outer envelope's size
  and SHA-256. A failure in any layer refuses the file after its last
  octet (EFNA 99).
- A signed EERP (SFIDSIGN `Y`) is answered with cipher suites 03 to 06:
  SHA-256 for 03 and 04, SHA-512 for 05 and 06. Suites 01 and 02 (SHA-1)
  and 07 (SHA3) are refused before any octet travels.
- Restart (RFC 5024 §1.5.4, §4.3.3) is offered when the agreement sets
  `"restart": true` and the partner offers it too (SSIDREST `Y`). A plain
  `U` or `T` file is received into a durable partial object beside custody;
  every MiB, and when a session breaks, freightctl syncs it and notes how
  many octets are on disk. When the partner calls again with the same
  delivery note and asks to restart (SFIDREST, in 1K blocks), freightctl
  answers with the whole blocks it holds, never more than asked (SFPA),
  cuts the partial back to that point and appends the rest; the end-of-file
  count must be the whole file's. Only the complete file is sealed, checked
  and published, exactly as a file sent in one go, and the partial is then
  removed. Like a parcel delivered in two trips, counted in the back room
  and shelved only when complete. Compressed, signed and encrypted files
  always restart from 0 (they are unpacked as they arrive). A partial in
  progress counts toward the storage bounds and shows in custody
  reconciliation as an object without a record; when the receiver starts,
  partials untouched for 72 hours (abandoned by the partner) are removed.

## What the partner gets back

| Situation | Answer | Partner's station |
| --- | --- | --- |
| Wrong code, wrong password | ESID 03 or 04, session ends | Records a failed connection |
| Partner wants to receive only, OFTP 1.x, or secure authentication on one side only | ESID 10 or 12 | Records a failed connection |
| Wrong answer to this station's authentication challenge | ESID 11 | Records a failed connection |
| File for another station, from another originator | SFNA 02 or 03 | Records a refused file |
| Records over 65535 octets; encrypted without `accept_encrypted_files`, signed without a pinned partner certificate, enveloped without a file service, or a file service without a CMS envelope | SFNA 04, 05, 16, 19 or 18 | Records a refused file |
| Signed file whose signature does not verify with the pinned certificate | EFNA 99 after the last octet | Records a failed file |
| Encrypted file this station cannot decrypt (another certificate or cipher, broken padding or envelope) | EFNA 99 after the last octet | Records a failed file |
| Compressed file whose CMS envelope or ZLIB stream is damaged | EFNA 99 after the last octet | Records a failed file |
| Signed EERP with suite 00, 01, 02 or 07 | SFNA 15 | Records a refused file |
| Announced size above the file limit | SFNA 06 | Records a refused file |
| Same dataset, date and time already received | SFNA 13 (duplicate, no retry) | Records a duplicate |
| Database or storage unavailable before any octet | SFNA 99 with retry `Y` | Retries later |
| Announced size does not fit into the storage now (full, or a quota reached) | SFNA 99 with retry `Y` | Retries later |
| Octet or record count disagrees with what arrived | EFNA 11 or 10 | Records a failed file |
| File grows past the limit while sending | ESID 99, session ends, nothing kept | Records a failure |
| Storage or database failure while the octets arrive or after, the storage filling up included | ESID 08, session ends, nothing accepted | Retries later |
| Accepted | EFPA (asking for the turn) after the file is durable | Marks the file sent |
| Partner hands over the turn | One EERP per accepted file not yet acknowledged, each waiting for RTR, then CD | Marks each file delivered |
| Nothing owed and the partner handed over the turn unasked | ESID 00 | Ends normally |

"Received in good order" (EFPA) is sent only after the file, its
publication and the OFTP record have committed in one PostgreSQL
transaction. If anything fails before that commit, freightctl ends the
session without EFPA, so the partner's station still holds the file as
unsent and calls again.

## Where the file goes

Each virtual file is stored as `<directory>/<key>.bin`, where `key` is
`oftp-in-` followed by the SHA-256 of the originator, destination, dataset
name, date and time: the five fields RFC 5024 uses to identify a virtual
file. The custody id is derived from the same key, so a transmission that
broke off after the octets were sealed but before acceptance reuses the
same object (its octets must be identical; otherwise the file is refused
with EFNA 13 and the earlier object stays as a retained orphan). The folder
must already exist and the account must be able to write there.

Migration 108 keeps two append-only tables:

- `oftp_inbound_files`: one row per accepted virtual file, binding the
  delivery note, the session's two codes, the format, description and
  suite, the SHA-256 of the octets (which must be the file's), the suite's
  hash for a signed EERP (equal to the SHA-256 for suites 03 and 04, 128
  hex digits for 05 and 06), the EERP certificate pin, the storage and the
  authority revision, and checking that its key is the one derived from the
  delivery note.
- `oftp_inbound_responses`: at most one row per file, written when the
  partner acknowledged the EERP (RTR), naming the SHA-256 of the exact EERP
  command sent, whether it was signed (exactly when the file asked for it)
  and the pin it was signed under.

The file and its record commit together with their domain events
(`FileAccepted` carrying `oftp_receive`, `OFTPInboundAccepted`), and each
response with `OFTPResponseDelivered`; rows are readable and insertable only
inside their own tenant and partner by the runtime role, and never updated
or deleted.

## Held files: EERP after release, NERP after rejection

An EERP tells the partner its file reached its destination. When the
partner has an [intake policy](intake.md), every received file is held
for checks, and a held file has not reached its destination yet: like a
parcel held at customs, the sender hears nothing until it is cleared or
turned back. So freightctl owes nothing for a held file. Once its check is
**released**, the EERP is owed and handed over the next time the partner
calls. Once its check is **rejected**, a **NERP** is owed instead: reason
34 (file processing failed, RFC 5024 §5.3.14), from this station as its
creator, with the suite's hash of the transmitted file and signed by the
station certificate exactly when the partner asked for signed responses
(NERPSIG covers the EERP's fields plus the creator; the reason is not
signed). Each is acknowledged with RTR and recorded once. A file whose
check failed (could not run) stays owed nothing until a retry decides it.
PostgreSQL (migration 124) records an EERP only for a published or
released file and a NERP only for a rejected one.

A stock mendelson station received such a NERP (reason 34, with the
reason text) in the session after the check rejected its file, and verified
its signature against freightctl's EERP certificate (F759).

## Signed EERPs

The signature is the one RFC 5024 §5.3.10 defines: CMS SignedData that
carries the signed octets inside it (id-data), over the dataset name, date,
time, destination, originator and file hash, each in its full padded width.
The file hash is computed over the octets as they arrived, with the suite's
algorithm, while they stream into custody. freightctl signs with RSA
PKCS#1 v1.5 and the suite's digest, adds no signing time, and uses the
certificate pinned in the agreement (RSA-3072 to 8192, `digitalSignature`,
not a CA, within its validity). The same EERP therefore always signs to the
same octets, and a resent EERP is identical to the first.

The key and certificate files are read each time an EERP is signed. If the
certificate file changes, its pin no longer matches and no EERP is sent
(the session ends with ESID 08) until the pinned file is restored; files
accepted under one pin are always answered under that pin.

## Configure and run

Write an owner-only JSON agreement. It names references and pins, never
secret values.

```json
{
  "schema_version": 1,
  "station_code": "O0013FREIGHTCTL",
  "station_password_reference": "/etc/freightctl/oftp-station.password",
  "partner_code": "O0013PARTNER",
  "partner_password_sha256": "<sha256 of the partner's password>",
  "directory": "/inbound/partner",
  "eerp_certificate_reference": "/etc/freightctl/oftp-eerp.der",
  "eerp_key_reference": "/etc/freightctl/oftp-eerp.p8",
  "eerp_certificate_sha256": "<sha256 of that certificate file>",
  "buffer_size": 4096,
  "credit": 64,
  "max_concurrent": 32,
  "partner_signing_certificate_reference": "/etc/freightctl/oftp-partner-sign.der",
  "partner_signing_certificate_sha256": "<sha256 of that certificate file>",
  "accept_encrypted_files": true,
  "secure_authentication": true
}
```

- Codes are OFTP strings: upper-case letters, digits and `/ - . & ( )`, at
  most 25 characters; the two differ.
- The station password file holds the password freightctl sends in its own
  SSID (1 to 8 upper-case letters or digits). The partner's password is
  pinned as `printf %s PASSWORD | sha256sum`.
- The references are distinct absolute paths. The certificates are DER,
  the key PKCS#8 DER. The partner signing certificate (owner-only, like the
  others) is optional; without it signed files are refused (SFNA 19). It is
  read and checked against its pin for every signed file.
- Files routed through a clearing centre (migration 137): with
  `routed_originators` (top level, or per partner), the partner may also
  deliver files whose originator (SFIDORIG) is one of those stations, as
  a clearing centre or VAN routes them. The record keeps both codes and
  says `routed`; the EERP is addressed to the originator and handed to the
  partner, which routes it back. Like a post office forwarding a letter
  from someone else: the sender's name stays on it, the reply goes back
  through the same office. Originators are listed for one partner only and
  are never a configured partner or this station; any other originator is
  refused (SFNA invalid origin).
- Several partner stations on one listener: instead of the top-level
  `partner_code`, `partner_password_sha256`, `directory`,
  `partner_signing_certificate_*` and `secure_authentication`, give
  `partners`, a list of up to 32 entries with those same five settings
  each. Like one loading dock with a named bay per supplier: the code
  each caller gives picks its bay, and everything after (password,
  authentication, folder, files, EERPs and NERPs) is that partner's alone.
  Codes differ, and no partner's folder lies inside another's; a file
  whose originator is not the calling partner is refused (SFNA invalid
  origin) as before.
- `buffer_size` (128 to 99999) and `credit` (1 to 999) bound one session's
  memory, and `max_concurrent` (1 to 1024, default 32) the number of
  sessions. One address may have a quarter of the sessions, and at least
  four. A call beyond that is closed before the greeting. A caller has 20
  seconds to give its code and password; a partner that has done so may
  take its time. So callers who connect and say nothing never keep the
  partners out.

Run the listener with a root-scoped account that has `write`:

```sh
freightctl serve-oftp2 --listen 127.0.0.1:28457 \
  --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/oftp-writer.token \
  --storage .private/custody --request-file .private/oftp-receiver.json \
  --cert .private/receiver-tls.pem --key .private/receiver-tls.key
```

Give the partner your station code, the TLS certificate it should trust,
the EERP certificate it should verify signed EERPs with, and the address.

## Proven so far

[F716](qualification/evidence/F716-oftp2-receive-mendelson.json):
`TestOFTPReceiveFromStockMendelsonWithSignedEERPs` (tags
`integration oftppeer`) drives the stock mendelson opensource OFTP2 1.1b53
station against `serve-oftp2`'s TLS 1.3 listener. With suite 04 it sent a
4 MB CSV and a 106-byte EDIFACT file, and with suite 06 a 1 MiB CSV; freightctl
kept each byte for byte, and for every file mendelson verified the signed
EERP with freightctl's certificate, found the hash in it equal to the hash
of what it sent, and deleted its outbound copy. With a wrong password
mendelson was turned away six times with ESID 04 ("Invalid password") and
nothing got in.
`TestOFTPReceiveCustodyEERPsAndRefusals` (tag `integration`) drives the
responder with an OFTP2 initiator against real PostgreSQL and custody: the
configuration refusals, a wrong password, a signed-EERP file and a text
file accepted before EFPA, seven refusals before any octet, a SHA-256
signed EERP verified against the pinned certificate, a duplicate, a count
mismatch and a file past the limit leaving nothing behind, and a SHA-512
EERP that the partner did not acknowledge sent again, identical, in the
next session and recorded once. `TestOFTPReceiveTellsNoRoomFromTooLarge`
fills the storage: a small file still arrives, one that does not fit is put
off before it is sent or in the middle, both arrive once there is room, and
only a file over the limit is refused as too large. The codec and session rules have unit
tests in `internal/oftp`.

Build the peer with
`docker build --tag freightctl-oftp2-peer:mendelson-1.1b53 scripts/peers/mendelson-oftp2`
and run the journey with the PostgreSQL references and `openssl` on the
path.

## Not yet

- Receiving through a clearing centre (files whose originator is not the
  calling station), and sending files back while the partner is connected.
  Sending is [OFTP2 delivery](oftp2-delivery.md).
- Restart for compressed, signed, encrypted or F and V files (plain U and T
  files restart).
- OFTP over plain TCP or X.25/ISDN, listeners on non-loopback addresses.
- A commercial or Odette-certified OFTP2 station as the partner, and an
  observed Linux CI run of the mendelson journey.
