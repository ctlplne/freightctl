# OFTP2 delivery

OFTP2 (ODETTE File Transfer Protocol 2.0, RFC 5024) is how the European
automotive and manufacturing supply chain exchanges files: call-offs,
dispatch advices, invoices, CAD data. Each company runs an OFTP2 "station"
with an identification code (an Odette ID such as `O0013000000ACME`). An
OFTP2 delivery calls one partner station over TLS 1.3, offers one accepted
file as one "virtual file", sends its exact octets, and counts it as
delivered only when the partner returns an end-to-end response (EERP),
signed with the partner's pinned certificate over the hash of exactly those
octets.

Think of a recorded courier service between two factories. Every parcel has
a delivery note (the virtual file: its name, a date and a time stamp, who
sent it, who gets it). The gatekeeper signing for the parcel at the door
(EFPA, "file received") is not proof that it reached the right department.
Proof is the signed delivery confirmation (EERP) that comes back later,
sometimes with the next courier, naming the delivery note and the parcel's
fingerprint. If you are not sure the parcel arrived, you send the same
parcel with the same delivery note again: the partner sees the note, refuses
the parcel as already received, and hands over the confirmation it owes.

## The definition

A delivery request names the partner's endpoint, both station codes, this
station's password by reference, the partner's EERP certificate, the virtual
file's name and the cipher suite, and the receiver's written promise. It
never contains a password.

```json
{
  "file_id": "<accepted file>",
  "filename": "orders.csv",
  "oftp2": {
    "destination": {
      "address": "192.0.2.10:6619",
      "server_name": "oftp.partner.example",
      "ca_reference": "/etc/freightctl/partner-oftp-ca.pem",
      "ca_sha256": "<sha256 of that CA file>"
    },
    "station_code": "O0013000000ACME",
    "station_password_reference": "/etc/freightctl/oftp-station.password",
    "partner_code": "O0013000000PARTNER",
    "eerp_certificate_reference": "/etc/freightctl/partner-oftp-eerp.der",
    "eerp_certificate_sha256": "<sha256 of that certificate file>",
    "dataset": "ORDERS.CSV",
    "description": "December call-offs",
    "cipher_suite": 4,
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the receiver's written contract>",
      "response": "signed-eerp",
      "duplicates": "virtual-file-identity",
      "payload": "unstructured-exact-octets"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`.

- `address` is the partner's IP address or DNS name, and the port. The
  operator's [network rules](networks.md) decide whether it may be reached. Who
  answers there is checked separately: `server_name` is the name its TLS
  certificate must carry, and `ca_reference`/`ca_sha256` pin the one CA (or self-signed
  certificate) that must issue it. Only TLS 1.3 is offered.
- `station_code` and `partner_code` are OFTP strings (upper-case letters,
  digits and `/ - . & ( )`, at most 25 characters) and must differ.
  `dataset` is the virtual file name (at most 26 such characters);
  `description` is at most 64 printable ASCII characters and may be empty.
- `station_password_reference` is a protected file holding this station's
  OFTP password (1 to 8 OFTP characters, one trailing newline allowed). It
  is read for each attempt. Neither password is pinned or hashed in the
  definition: an 8-character password has so few possibilities that a
  stored digest could be reversed by anyone who can read the definition.
  The review shows only the SHA-256 of the reference path.
- `eerp_certificate_reference` is the partner's EERP signing certificate
  (DER), compared to `eerp_certificate_sha256` before anything is sent.
- `cipher_suite` is 3 or 4 (SHA-256) or 5 or 6 (SHA-512): it names the hash
  the signed EERP must carry. The file travels inside TLS 1.3, and is
  signed, compressed and/or encrypted when the contract says so.
- `receiver_contract.payload` is `unstructured-exact-octets` (the accepted
  octets as they are) or `cms-zlib-decompressed-exact-octets`: freightctl
  then sends them ZLIB-compressed in a DER CMS CompressedData envelope
  (SFIDCOMP 1, SFIDENV 1, RFC 5024 §6.4), announcing the envelope's size
  (SFIDFSIZ) and the original's (SFIDOSIZ), and the receiver promises to
  unpack exactly the accepted octets. Like vacuum-packing a parcel: less
  to carry, same goods out of the pack. The envelope is built the same way
  every time (Go's ZLIB at the default level is deterministic for one
  toolchain), so freightctl measures it, hashes it and streams it from
  custody without keeping a packed copy, and every attempt offers the
  same octets. The signed EERP then hashes the envelope as it travelled
  (§5.3.13).
- `receiver_contract.signed_by_certificate_sha256` (optional) makes
  freightctl sign each file: a DER CMS
  SignedData carrying the octets (SFIDSEC 02, SFIDENV 1, RFC 5024 §6.2),
  RSA PKCS#1 v1.5 with the suite's digest over signed attributes (content
  type and message digest, no signing time), the certificate included.
  `file_signing_certificate_reference` (DER, its SHA-256 must be that pin)
  and `file_signing_key_reference` (PKCS#8 DER) name this station's
  signing identity; both are required exactly when the contract names a
  signer, and must differ from every other reference. Like sealing each
  letter with the company stamp the partner already holds a copy of. The
  envelope is deterministic too, so it is built from custody for each
  attempt, and the reviewer sees the signer pin in the contract. With the
  compressed payload as well (migration 129), the file is signed first and
  the signed envelope then compressed, the order RFC 5024 §6.1 fixes: seal
  the letter, then vacuum-pack it. The SFID says both (SFIDSEC 02,
  SFIDCOMP 1) and the transmitted file is the compressed envelope.
- `receiver_contract.record_format` (optional, migration 134) sends the
  accepted file as text (`T`: the octets as they are, announced as text)
  or as records with `record_length`: `F`, fixed records of exactly that
  length stored back to back (the file must be whole records), or `V`,
  variable records of at most that length, each stored behind a 2-octet
  big-endian length (RFC 5024 §6.5, the form freightctl keeps them in on
  receipt). freightctl measures the records from custody before anything
  leaves (a file that does not match is blocked as
  `oftp2_records_invalid`), sends them record by record with the
  end-of-record flag on each record's last subrecord, and gives the exact
  record count in EFID. For `V` the transmitted file is the record data
  alone, so the signed EERP carries the hash of the record data without
  the lengths. Like reading a ledger out line by line, saying "next line"
  after each. Text and record files travel without file services, and
  restart is offered for `U` and `T` only.
- `receiver_contract.routed_destination_code` (optional, migration 138)
  addresses the virtual file to a final station that the partner routes it
  to as a clearing centre (SFIDDEST is that code, the session is still with
  the partner). Only that station's signed EERP, handed back through the
  partner, proves the delivery. It is neither this station nor the
  partner.
- `receiver_contract.authenticated_by_certificate_sha256` (optional) makes
  every session use OFTP2 secure authentication (SSIDAUTH `Y`, RFC 5024
  §4.2.4, migration 131): after the SSIDs freightctl sends SECD, opens the
  partner's challenge (20 random octets sealed to this certificate) with
  `authentication_key_reference` (PKCS#8 DER) and reads it back, then
  challenges the partner with 20 octets sealed to its pinned EERP
  certificate (which must allow key encipherment) and checks the answer.
  `authentication_certificate_reference` (DER, its SHA-256 is the pin) may
  be the file-signing identity. A partner that does not require secure
  authentication too, or answers wrongly, ends the session before any
  file is offered; the delivery stays ambiguous with nothing sent.
- `receiver_contract.encrypted_to_certificate_sha256` (optional, suites 04
  and 06 only) makes freightctl encrypt each file to the partner's
  certificate, named by `file_encryption_certificate_reference` (DER, its
  SHA-256 must be that pin, key encipherment allowed; it may be the EERP
  certificate). The file (signed and/or compressed first, when asked) is
  sealed as a DER CMS EnvelopedData (RFC 5024 §6.3, SFIDSEC 01 or 03,
  SFIDENV 1): a fresh random AES-256 key in CBC mode, transported to the
  certificate with RSA PKCS#1 v1.5 (rsaEncryption, the RFC 5024 key
  transport). Because that key is random, the envelope would differ every
  time it was built, so freightctl seals it **once per delivery**, before
  any connection, as its own custody object (migration 130,
  `oftp2_prepared_files`, recorded with an `OFTP2FilePrepared` event under
  the live lease). Every attempt, restart and reconciliation sends exactly
  those octets, and the signed EERP must hash them. Like locking the parcel
  in a box once and keeping that box, instead of repacking it for every
  courier. PostgreSQL refuses to publish or succeed an encrypted send
  without its exact sealed envelope; retention counts the envelope as a
  copy of the file and deletes it with the file.

When the delivery is created, freightctl mints the virtual file's date
(`CCYYMMDD`, UTC) and time stamp (`HHMMSS` plus a random 4-digit counter,
as RFC 5024 allows) and stores them in the definition. A replay of the same
create request returns the original delivery and the original stamp. Every
attempt offers exactly the same virtual file.

The definition is checked in Go, again in PostgreSQL (migration 109), and in
the browser review. All three refuse: a host name of one label such as
`localhost`, a port of 0 or with a leading zero; relative or dotted references; the
password, EERP certificate and CA sharing a reference; equal pins for the CA
and the EERP certificate; lower-case or over-long codes; the same code on
both sides; a dataset with spaces; a description with control characters;
SHA-1 suites; an impossible date or time; caller-chosen date or time; and
any receiver promise other than those above.

## What one send does

| Step | What happens | If it fails |
|---|---|---|
| 1. Trust | Read the station password and the EERP certificate; compare the certificate to its pin; hash the accepted octets with the suite's hash. | Blocked: `oftp2_trust_reference_changed` |
| 2. Promise | Commit `publishing` in PostgreSQL **before** connecting. | — |
| 3. Call | TLS 1.3 to the pinned address, trusting only the pinned CA for `server_name`. Wait for the partner's ready message (SSRM), send this station's SSID (OFTP 2.0, sender only, no compression, secure authentication exactly when the contract names it), and check the partner's SSID: its code, OFTP 2.0, that it receives files, that it did not raise the buffer size or credit, and that it requires secure authentication exactly when this station does. Then, with secure authentication, prove keys both ways (SECD, AUCH, AURP). | Ambiguous: `oftp2_partner_identity_unverified` or `oftp2_response_missing` |
| 4. Offer | Send the start-file command (SFID): unstructured format, restart from octet 0, signed EERP requested, size in 1K blocks. | Ambiguous: `oftp2_file_refused` (SFNA), `oftp2_duplicate_virtual_file` (SFNA 13) |
| 5. Data | Send exactly the accepted octets in DATA buffers under the agreed credit, rechecking delivery authority every MiB, then the end-of-file command (EFID) with the octet count. | Ambiguous: `oftp2_file_failed` (EFNA) or `oftp2_response_missing` |
| 6. Turn | Hand the turn to the partner (CD) and take the end-to-end responses it owes. | — |
| 7. EERP | Our EERP must name exactly this dataset, date, time, this station as destination and the partner as originator, carry the suite's hash of the accepted octets, and be signed (CMS, DER or BER) by the pinned certificate. | Ambiguous: `oftp2_eerp_invalid`, `oftp2_nerp_received`, or `oftp2_eerp_pending` when the partner held the file (EFPA) but has not sent the EERP yet |

Once step 2 has committed, every failure is **ambiguous**. freightctl never
sends again on its own, because the partner may already hold the file.

### Responses are kept before they are acknowledged

A partner station owes its end-to-end responses per partner, not per
delivery, and hands them over oldest first in whichever session freightctl
next opens. So the session that sends one file may first receive the EERPs
for other files. For every EERP or NERP addressed to this station from this
partner, freightctl writes the exact octets and an `OFTPOutboundResponseReceived`
event to PostgreSQL in their own transaction, and only then acknowledges it
(RTR), whatever it says. Acknowledging therefore never loses a response,
and an EERP that arrived in another delivery's session is found later.
Without this, one response freightctl could not use (an EERP signed by a
rotated certificate, say) would stay owed and end every later session.

A response for another station or partner is never acknowledged: the
session ends and the partner keeps it. At most 64 responses are kept per
session. The kept rows are immutable, tenant- and partner-scoped with
forced row-level security, and PostgreSQL refuses one whose octets do not
match their hash, whose command letter differs from its kind, or that does
not name the station and partner of an OFTP2 delivery.

## Recovering a pending or lost EERP

`Reconcile` first looks among the kept responses for this virtual file; a
valid signed EERP there proves the delivery without calling the partner.
Otherwise it calls the partner and offers the identical virtual file again.
The receiver contract promises duplicate detection by virtual file
identity: a partner that already holds the file refuses it as a duplicate
(SFNA 13), so nothing is delivered twice, and hands over the EERP it owes;
a partner that never saw the file receives it now. Only a valid signed EERP
resolves the delivery, recorded with `reconciled: true` and
`held_before_resend: true` when the partner refused the resend as a
duplicate. Anything else leaves it ambiguous.

### A session cut in the middle of the file

freightctl offers no OFTP restart. A partner that saw the start of a file
may keep it as an unfinished transmission and refuse the same virtual file
from then on, without ever sending an EERP; stock mendelson does exactly
that. The delivery then stays ambiguous for good, and freightctl claims
nothing. Ask the partner to confirm the file is not held, then cancel the
delivery and create a new one for the same accepted file: it gets a new
date and time stamp, so it is a new virtual file the partner can accept.
Never do that without the partner's confirmation, since the first copy may
in fact be complete.

Like AS4, reconciliation here sends, which is why duplicate detection is a
required, reviewed part of the receiver contract.

## What the receipt claims

```json
{"code": "oftp2_eerp_verified", "protocol": "oftp2",
 "server_name": "oftp.partner.example",
 "station_code": "O0013000000ACME", "partner_code": "O0013000000PARTNER",
 "dataset": "ORDERS.CSV", "date": "20261204", "time": "1530450042",
 "cipher_suite": 4, "file_hash": "<suite hash of the accepted octets>",
 "eerp_sha256": "<sha256 of the EERP command>",
 "eerp_certificate_sha256": "<pin>", "size_bytes": 2097160,
 "sha256": "<accepted sha256>", "held_before_resend": true,
 "reconciled": true, "business_acceptance": "unknown",
 "receiver_certificate_not_after": "2027-03-01T12:00:00Z"}
```

`receiver_certificate_not_after` is when the TLS certificate the partner's
station presented stops being valid, as the session that carried the file
and brought the EERP back saw it. It feeds the
[partner certificate warning](receiver-certificates.md#warning-before-a-certificate-expires).
An EERP read from a response kept from an earlier session has none.

Under the compressed contract the receipt adds `compressed_size_bytes` and
`compressed_sha256` (the envelope that travelled), and for suites 03/04
`file_hash` is that envelope's SHA-256; under the signed contract it adds
`signed_size_bytes` and `signed_sha256` in the same way. A file both
signed and compressed names only the compressed envelope (the outer one,
what travelled and what the EERP hashes). An encrypted file names only
`encrypted_size_bytes` and `encrypted_sha256`, the sealed envelope, whatever
is inside it. `sha256` and
`size_bytes` still name the accepted octets.

The receipt means the partner's station received exactly these octets as
this virtual file and signed for them. It does not mean the partner's
back end processed the file or that the business accepted it. PostgreSQL
refuses a success receipt that names another endpoint, station, partner,
virtual file, suite, certificate, size or set of octets; whose SHA-256-suite
file hash is not the accepted SHA-256; that claims a duplicate refusal
outside reconciliation; or that claims business acceptance.

## Review

When outbound dispatch needs an independent reviewer, the preview shows the
virtual file (dataset, date, time), the address, TLS name and CA pin, both
station codes, the SHA-256 of the password reference path, the cipher suite
and its hash, the EERP certificate pin, the description and the receiver
contract hash. It never shows a password or a reference path. The browser
view states that holding the file (EFPA) is not success, that recovery
offers the identical virtual file which the partner refuses as a duplicate
while handing over its EERP, and that a negative or unverifiable response
proves nothing. PostgreSQL recomputes the expected effect and refuses a
review that differs from the delivery.

## Receiver setup

Agree with the partner, in writing:

- both station codes and passwords, OFTP 2.0 over TLS 1.3 to an address and
  port, and the CA or certificate of their TLS server;
- unstructured files received as their exact octets, signed EERPs over the
  suite's file hash, and their EERP signing certificate;
- that an identical virtual file (dataset, date, time, originator,
  destination) is refused as a duplicate.

Hash that document and put the hash in `receiver_contract.document_sha256`.

## Proof

[F717](qualification/evidence/F717-oftp2-send-mendelson.json):
`TestOFTP2DeliveryStockMendelsonSignedEERPDuplicateRefusalAndCutSession`
(tags `integration oftppeer`) runs against real PostgreSQL and the stock
mendelson opensource OFTP2 1.1 build 53 station in its receive role
(`scripts/peers/mendelson-oftp2`), in a task-owned container capped at
1 GiB and one CPU. The peer script makes fresh TLS and EERP signing keys,
points the partner entry at freightctl, sets its TLS listener to TLS 1.3
only, and publishes its two certificates. freightctl calls it directly, or
through a TCP fault proxy that can only cut encrypted bytes. The receiver's
operator reads mendelson's inbox.

The journey covers:

1. an EERP signed with mendelson's real key while the delivery pinned
   another certificate: kept, acknowledged, and the delivery stays
   ambiguous however often it is reconciled;
2. a 2 MiB CSV with CRLF lines, suite 04: mendelson holds it (EFPA) and
   signs its EERP after the session, so the first attempt is ambiguous with
   the EERP pending; reconciliation offers the identical virtual file,
   mendelson refuses it as a duplicate and hands over the signed EERP,
   whose hash is the accepted SHA-256; mendelson holds one copy;
3. suite 06: the EERP carries the SHA-512 of the octets;
4. a session cut after 64 KiB of encrypted bytes: mendelson keeps the
   partial file as pending, refuses every identical offer as an existing
   transmission and never answers, so the delivery stays ambiguous through
   reconciliation and mendelson holds no complete copy; after cancelling
   it, a new delivery of the same accepted file (a new virtual file) is
   proven by its signed EERP and held once;
5. an EERP certificate file changed after approval: blocked before any
   connection;
6. unsafe definitions, invented receipts and forged kept responses refused
   by PostgreSQL on the real rows.

Unit tests cover the initiator against freightctl's own responder (file
sizes around buffer and credit boundaries, owed responses, declined
responses, refusals, identity checks), BER-encoded CMS signatures as
mendelson produces them (with a captured mendelson EERP as a fixture), TLS
trust refusals, and the Go, PostgreSQL, browser and CLI definitions.

## Limits

- Routing through a clearing centre names one final station per delivery;
  EERPs from other stations in the same session are left owed.
- File services and record formats combine only as described above:
  compression, signing and encryption in any combination (F736, F737, F747,
  F748), or a text or record file (F755) without them.
- Restart (F744): freightctl offers restart in its SSID. When the partner
  offers it too and an earlier attempt was cut (`oftp2_response_missing`),
  reconciliation asks to restart at the whole 1K blocks that attempt sent;
  the partner answers with at most that, and freightctl skips exactly what
  it holds and sends the rest, with the whole file's count at the end.
  Stock mendelson offers no restart, so with it a cut file still needs a new
  virtual file, as above. A resend after a freightctl
  toolchain change could pack differently; the EERP hash check then keeps
  the delivery ambiguous rather than claim it. The file travels inside TLS 1.3
  only. A session cut mid-file can need a new virtual file, as above.
- OFTP over plain TCP, X.25 or ISDN is not offered.
- The partner's SSID password is not checked; the partner is authenticated
  by its pinned TLS certificate chain, server name and code.
- In reconciliation the RTR for our own EERP goes out after the response is
  kept but before the delivery's own transaction commits; if that commit
  fails, the next reconciliation finds the kept EERP.
- Proven against stock mendelson only, not a commercial or
  Odette-certified station (ENGDAT, OpenText, Seeburger, Axway).
