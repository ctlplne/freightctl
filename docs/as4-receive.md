# AS4 receive

A partner's AS4 access point can push signed business messages straight
into freightctl custody. `serve-as4` is the receiving counter for one
partner agreement: it checks the partner's seal, stores the attachment as
its exact bytes, and answers in the same HTTP response with a
non-repudiation receipt signed by freightctl's own key.

Think of a post-office counter that only takes registered parcels from one
known sender. The clerk first checks the wax seal against the sender's
stamp on file (the pinned signing certificate), and checks the label: right
sender, right addressee, right contract, right kind of parcel (the P-Mode).
Only then does the clerk open the parcel, weigh it and compare its
fingerprint with the one written under the seal (the signed SHA-256 of the
attachment). If everything matches, the parcel goes on the shelf and the
sender gets a slip stamped with the counter's own stamp that lists exactly
the seals the clerk checked (the receipt). If the sender never got the
slip and brings the same parcel again, the clerk recognises the tracking
number (the message id), fingerprints the copy without keeping it, and
stamps a new slip. The shelf still holds one parcel.

## What is accepted

One profile only, `freightctl-as4-receive-push-signed-nrr-v1`:

- ebMS 3.0 one-way **push** over HTTPS (TLS 1.3), `POST /as4`, with the
  receipt in the HTTP response.
- SOAP 1.2 in `multipart/related`: the SOAP part first (at most 64 KiB, the
  `start` part when named), then exactly one attachment sent as
  `application/octet-stream` with `binary`, `8bit` or no transfer encoding,
  then nothing else. `Content-Length` is required and bounded by the file
  limit plus 80 KiB.
- WS-Security signature with RSA-SHA256 (RSA-3072 or larger, non-CA,
  `digitalSignature`) and exclusive canonicalisation, made by the pinned
  certificate, over exactly three things: the `eb:Messaging` header, the
  empty SOAP body and the attachment. A `BinarySecurityToken`, if present,
  must be the pinned certificate itself.
- A `UserMessage` on the default MPC with exactly the expected children:
  message id and timestamp, one sender and one receiver party with roles,
  agreement, service with a type, action and conversation id, and one
  `PartInfo` that names the attachment. The only part property allowed is
  `MimeType`; compression or any other property would change what the bytes
  mean, so it is refused.
- Sender, receiver, roles, agreement, service, service type and action must
  equal the configured agreement.

The attachment's SHA-256 must equal the digest the partner signed before
freightctl seals the stored object. Bytes that do not match are never kept.

## What the partner gets back

| Situation | Answer | Partner's access point |
| --- | --- | --- |
| Accepted | HTTP 200, signed receipt (`eb:Receipt` with `ebbp:NonRepudiationInformation` repeating the three signed references) | Marks the message delivered |
| Same message again (same tracking number, same content) | HTTP 200, a new signed receipt; nothing else stored | Marks it delivered |
| Not a well-formed AS4 request | HTTP 200, ebMS error `EBMS:0004` | Records a failure |
| Seal does not verify, wrong signer, out-of-profile message, attachment digest differs | HTTP 200, ebMS error `EBMS:0101` without `RefToMessageId` | Records a failure |
| Wrong parties, agreement, service or action | HTTP 200, ebMS error `EBMS:0010` | Records a failure |
| A used message id with different content or a different agreement, or a different file already at the message's path | HTTP 200, ebMS error `EBMS:0004` | Records a failure |
| Database, storage, signing key or authority temporarily unavailable, or all receive slots busy | HTTP 503 with `Retry-After`, nothing committed | Resends later (reception awareness) |

An error for a message whose seal failed does not name that message:
freightctl never echoes an identifier it could not authenticate. Errors are
unsigned ebMS signals, as AS4 allows; they promise nothing.

A 503 is safe because nothing is committed before the receipt: the file,
its publication into the folder, the message record and the first receipt
are one PostgreSQL transaction. If freightctl dies after staging the bytes
but before that commit, the resend finds the sealed object under the same
derived name, rereads the incoming copy, checks it is identical and commits.

## Where the file goes

Each message is stored as `<directory>/<key>.bin` where `key` is
`as4-in-` followed by the SHA-256 of the sender party, the receiver party
and the SHA-256 of the message id. The folder must already exist and the
listening account must be able to write there. The file is created only if
the name is absent, with mode 0600, and its custody id is derived from the
same key, so two deliveries of one message (concurrent or after a crash)
can only ever produce one object and one file. If an operator already put a
different file at that path, the message is refused (`EBMS:0004`) and the
operator's file is left alone; the sealed copy stays as a retained orphan
(counted against the custody quota) until a resend reuses it.

The record of each message and each receipt is append-only. Migration 102
checks in PostgreSQL that:

- the message record binds exactly the verified fields, the sender and
  receipt certificate pins, the storage, the authority revision and the
  accepted file with the signed SHA-256, and that its key is the one derived
  from the parties and message id;
- each receipt has the next sequence number (1 for the first, 2 and on for
  resends, at most 32), is marked duplicate exactly when it is not the
  first, refers to this message, uses the pinned receipt certificate and
  repeats three references whose attachment digest is the accepted file's
  SHA-256;
- the file, the message and the first receipt commit together, and every
  record has its matching domain event (`AS4InboundAccepted`,
  `AS4ReceiptSigned`, `FileAccepted` carrying `as4_receive`);
- rows are readable and insertable only inside their own tenant and partner
  by the runtime role, and never updated or deleted.

## Configure and run

Write an owner-only JSON agreement. It names file references and pins,
never key material.

```json
{
  "schema_version": 1,
  "from": {"party_id": "urn:partner:sender", "role": "Sender"},
  "to": {"party_id": "urn:freightctl:acme", "role": "Receiver"},
  "agreement": "urn:agreement:invoices",
  "service": "Invoices",
  "service_type": "urn:services",
  "action": "Deliver",
  "directory": "/inbound",
  "sender_certificate_reference": "/etc/freightctl/partner-as4-signing.der",
  "sender_certificate_sha256": "<sha256 of that certificate file>",
  "receipt_certificate_reference": "/etc/freightctl/as4-receipt.der",
  "receipt_key_reference": "/etc/freightctl/as4-receipt.p8",
  "receipt_certificate_sha256": "<sha256 of that certificate file>",
  "max_concurrent": 2
}
```

- Party ids, roles, agreement, service, service type and action are single
  printable tokens; the two parties differ.
- The three references are distinct absolute paths; the two pins differ.
  The certificate files are DER; the receipt key is PKCS#8 and must match
  its certificate. Files are read when needed, so a replaced file is caught
  at its next use: a changed sender certificate fails the pin (EBMS:0101), a
  changed receipt key or certificate makes signing fail (503, nothing
  committed).
- `max_concurrent` (1 to 8, default 2) bounds messages processed at once;
  more get a 503.

Run the listener with a root-scoped account that has `write`:

```sh
freightctl serve-as4 --listen 127.0.0.1:28456 \
  --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/as4-writer.token \
  --storage .private/custody --request-file .private/as4-receiver.json \
  --cert .private/receiver-tls.pem --key .private/receiver-tls.key
```

Give the partner `https://<your name>:28456/as4`, your TLS CA, and the
receipt certificate so its access point can verify receipts. If the
account loses `write` or is revoked, every new message gets a 503 and
nothing is stored; the access point keeps retrying until its own limit.

## Proven so far

`TestAS4ReceiveFromStockHolodeckWithSignedReceiptsAndResends` (tags
`integration as4peer`) pushes from stock Holodeck B2B 8.1.1 to
`serve-as4`'s handler through a fault proxy: a mixed CRLF/LF CSV stored
as exact bytes and its receipt accepted by Holodeck; an 8 MiB message whose
answer is cut, resent by Holodeck and stored once with two receipts; a
signer freightctl does not pin and an action outside the agreement refused
with ebMS errors and nothing kept; a receipt key that no longer matches its
certificate answered with 503, then accepted once when restored.
`TestAS4ReceiveCustodyDuplicatesAndRefusals` (tag `integration`) covers the
configuration refusals, tampered bytes, a reused message id, crash
recovery from a staged object, an occupied path, revoked authority and the
PostgreSQL guards. `TestNativeAS4ReceiveThroughCurl` in `cmd/freightctl`
(tag `integration`) starts the real `serve-as4` process and posts with
stock curl: exact bytes, two different receipts for a resend, and a refused
action; a bad agreement file stops the command before it listens.

Build the peer with
`docker build --tag freightctl-as4-peer:holodeck-8.1.1 scripts/peers/holodeck`
and run the journey with the PostgreSQL references and `openssl` on the
path.

## Not yet

- Pull: a partner pulling messages from freightctl, or freightctl pulling
  from a partner's MPC.
- Asynchronous (callback) receipts, bundled receipts, two-way MEPs.
- WS-Security payload encryption, AS4 compression, split/join, more than
  one attachment per message.
- More than one agreement per listener; listeners on non-loopback
  addresses (the initial development profile).
- A production-grade access point (Domibus, Axway, IBM Sterling) or a
  Peppol network; certificate rollover.
