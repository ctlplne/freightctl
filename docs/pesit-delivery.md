# PeSIT delivery

A PeSIT delivery (schema 14) writes one accepted file to one partner's
PeSIT server (PeSIT version E, "hors SIT" profile) inside TLS 1.3.

Think of a registered parcel handed over at a partner's counter. freightctl
introduces itself (CONNECT: its identifier and password), announces the
parcel (CREATE: file name, transfer number, creation stamp, record length),
hands it over in records with a numbered slip every 64 KiB (SYN, answered
by ACK(SYN)), and says how many bytes and records it handed over
(TRANS.END). The clerk's signature is the acknowledgement of the end of
transfer, ACK(TRANS.END), with diagnostic 0 and the same counts. Only that
signature makes the delivery `succeeded`.

## The definition

```json
{
  "file_id": "<accepted file id>",
  "filename": "ledger.bin",
  "pesit": {
    "destination": {
      "address": "192.0.2.20:6330",
      "server_name": "pesit.partner.example",
      "ca_reference": "/etc/freightctl/partner-pesit-ca.pem",
      "ca_sha256": "<sha256 of that CA file>"
    },
    "requester_id": "FREIGHTC",
    "server_id": "PARTNER",
    "password_reference": "/etc/freightctl/pesit.password",
    "file_name": "in/ledger.bin",
    "file_type": 0,
    "record_length": 4096,
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the partner's written terms>",
      "confirmation": "ack-trans-end-counts",
      "duplicates": "resend-same-name-same-bytes",
      "payload": "binary-exact-octets"
    }
  }
}
```

- **Address** is an IP address or DNS name with a port, which the operator's
  [network rules](networks.md) must allow. TLS 1.3 only, trusting only the
  pinned CA for `server_name`.
- **Identities** are PI 3 (`requester_id`, what the partner knows freightctl
  as) and PI 4 (`server_id`, the partner's server).
- **Password** (PI 5, 1 to 8 printable characters, a trailing newline is
  ignored) is read from its protected file at send time. It is never stored
  in the definition, not even as a digest: 8 characters can be guessed from
  a digest. A missing or invalid password file blocks the delivery before
  anything leaves (`pesit_trust_reference_changed`).
- **File name** (PI 12) is what the partner's server files it under:
  letters, digits and `. _ -` in `/`-separated segments, at most 76.
- **Record length** (PI 32) is the longest variable-length record (1 to
  65,527 bytes); records never straddle a checkpoint.
- **Transfer number** (PI 13, 1 to 16,777,215) and **creation stamp** (PI 51,
  AAMMJJhhmmss) are minted by freightctl when the delivery is created and
  fixed in the definition, so every attempt announces the same transfer.
  A caller cannot choose them.
- **Receiver contract** is the reviewed promise of the partner's server: its
  ACK(TRANS.END) 0 confirms the exact counts; a resend of the same transfer
  under the same name leaves one copy of the same bytes; binary data is kept
  as exact octets.

The reviewed effect (outbound dispatch review) shows all of this; the
password reference appears only as its SHA-256. PostgreSQL checks the
definition and the receipt (migration 140) exactly as Go does.

## What one send does

1. Read the password; commit the send intent (`publishing`).
2. Connect over TLS 1.3 to the pinned address; CONNECT with version E,
   checkpoints every 64 KiB with a window of 4 (the server may lower both),
   write access, no resynchronisation.
3. CREATE, ORF, WRITE; the server's restart point must be 0 for a new
   transfer.
4. Send the file as binary records, packed several to an element within
   the agreed entity size, with a SYN at every interval and at most the
   window unacknowledged. Authority is rechecked every MiB.
5. DTF.END, then TRANS.END with the byte and record counts.
6. On ACK(TRANS.END) 0 with the same counts: `succeeded`, with a receipt.
   CRF, DESELECT and RELEASE follow as courtesy; the outcome is decided.

Anything else is `ambiguous` with a code:

| Code | Meaning |
| --- | --- |
| `pesit_refused` | The server answered with a diagnostic (RCONNECT, ACK(CREATE), ACK(ORF), ACK(WRITE), ABORT or ACK(TRANS.END)); `stage` and `diagnostic` say where and why, for example `connect` and `3 304` for a wrong password |
| `pesit_send_incomplete` | The connection ended before TRANS.END left: the server never confirmed anything |
| `pesit_confirmation_missing` | TRANS.END left but its acknowledgement never came: the outcome is unknown |
| `pesit_partner_identity_unverified` | The TLS identity did not match the pinned CA and name |

## Reconciliation

`delivery-reconcile` hands the same transfer over again, marked restarted
(PI 15). A server that holds part of it may answer with a restart point n:
freightctl puts checkpoint n exactly n intervals into the file, so it
resumes there and announces the whole file's counts at TRANS.END. A server
that refuses the restart gets the transfer again whole, under the same
number and name. Either way only ACK(TRANS.END) 0 with the exact counts
resolves the delivery (`reconciled: true`, `resent: true`).

## End-to-end acknowledgements

A partner's PeSIT system may confirm later that it processed the file, by
calling freightctl's PeSIT server with a message naming the file and the
transfer number (stock Waarp Gateway's SENDMESSAGE task does). With
`serve-pesit` running and that partner configured with `"messages": true`,
the acknowledgement is recorded with the delivery's transfer number and file
name ([PeSIT receive](pesit.md#messages-and-acknowledgements),
[F770](qualification/evidence/F770-pesit-acknowledgement-stock-waarp.json)).
The browser's outbound delivery view and
`GET .../outbound-deliveries/{delivery}/acknowledgements` show the same list
([F775](qualification/evidence/F775-pesit-acknowledgements-browser.json)).
`freightctl delivery-acknowledgements --delivery-id ID` lists the messages
recorded for the delivery: those carrying its transfer number and its file
name (the last part of `file_name`, as the partner files it), at most 32,
oldest first. Like matching a returned postcard by its tracking number and
addressee: the transfer number is freightctl's random 24-bit number, so the
requester identity on each message tells which partner wrote it. The
delivery's receipt still claims only the protocol confirmation
([F771](qualification/evidence/F771-pesit-delivery-acknowledgements.json)).

## What the receipt claims

`pesit_trans_end_confirmed` with the server name, both identities, the file
name, transfer number and stamp, the accepted file's size and SHA-256, the
records sent, the last acknowledged checkpoint, whether it was a resend and
whether reconciliation found it, and `business_acceptance: "unknown"`: the
partner holds the bytes; what its applications do with them is not known.
`receiver_certificate_not_after` says when the TLS certificate the partner's
server presented to the connection that carried the file stops being valid
(a UTC time to the second). It feeds the
[partner certificate warning](receiver-certificates.md#warning-before-a-certificate-expires).

## Proof

Stock Waarp Gateway 0.18.0 as the PeSIT-TLS server
([F763](qualification/evidence/F763-pesit-send-stock-waarp.json)):
`TestPeSITDeliveryStockWaarpConfirmedCountsRefusalAndCutSession` in
`internal/api` (`-tags 'integration pesitpeer'`) sends a 2 MiB file through
an approved review, refuses a wrong password, blocks an invalid password
file and reconciles a session cut mid-file.

The receipt's `resumed_at_checkpoint` names the partner's checkpoint a
resend resumed after (0 when the transfer went whole). After a restart the
counts at TRANS.END are all the file's bytes and the records this
connection sent, as stock Waarp Gateway counts them; the partner's echo
may use either reading of each count.

## Limits

Binary files only; no compression, messages or secured hors-SIT profile.
A delivery only writes: reading a file from a partner's server is the
separate `pesit-pull` command (see
[reading from a partner](pesit.md#read-files-from-a-partners-pesit-server)).

Waarp 0.18.0 keeps a transfer whose connection was cut in its RUNNING
state and refuses it again (restarted or whole) until its operator pauses
or cancels it, so such a delivery stays ambiguous until then; after a
pause the reconciliation resumes after Waarp's checkpoint
([F764](qualification/evidence/F764-pesit-restart-stock-waarp.json)).
