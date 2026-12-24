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

Two profiles: `freightctl-as4-receive-push-signed-nrr-v1` for plain
attachments and `freightctl-as4-receive-push-signed-gzip-nrr-v1` for
AS4-compressed ones (see [Compressed payloads](#compressed-payloads)).
Both require:

- ebMS 3.0 one-way **push** over HTTPS (TLS 1.3), `POST /as4`, with the
  receipt in the HTTP response.
- SOAP 1.2 in `multipart/related`: the SOAP part first (at most 64 KiB, the
  `start` part when named), then exactly one attachment sent as
  `application/octet-stream` (or `application/gzip` when compressed) with
  `binary`, `8bit` or no transfer encoding, then nothing else. `Content-Length` is required and bounded by the file
  limit plus 80 KiB.
- WS-Security signature with RSA-SHA256 (RSA-3072 or larger, non-CA,
  `digitalSignature`) and exclusive canonicalisation, made by the pinned
  certificate, over exactly three things: the `eb:Messaging` header, the
  empty SOAP body and the attachment. A `BinarySecurityToken`, if present,
  must be the pinned certificate itself.
- A `UserMessage` on the default MPC with exactly the expected children:
  message id and timestamp, one sender and one receiver party with roles,
  agreement, service with a type, action and conversation id, and one
  `PartInfo` that names the attachment. Its part properties are `MimeType`
  (required, once) and, for a compressed payload, `CompressionType` equal to
  `application/gzip` (once). Any other property would change what the bytes
  mean, so it is refused.
- Sender, receiver, roles, agreement, service, service type and action must
  equal the configured agreement.

The attachment's SHA-256 must equal the digest the partner signed before
freightctl seals the stored object. Bytes that do not match are never kept.

## Compressed payloads

AS4 lets a sender gzip the attachment before signing it. That is a parcel
shrink-wrapped before the wax seal goes on: the seal (the signed SHA-256)
is over the shrink-wrap, and what goes on the shelf is what is inside.

- The part must say `application/gzip` and the signed `PartInfo` must carry
  `CompressionType` `application/gzip`; the two must agree, or the message
  is refused with `EBMS:0303` (DecompressionFailure).
- freightctl fingerprints the gzip bytes exactly as they arrive (that is
  what the partner signed) while unwrapping them straight into the sealed
  object. Nothing is unwrapped to a temporary file first.
- Exactly one gzip member, whole, with a correct checksum, and nothing after
  it. A damaged, truncated or doubled member, or extra bytes after it, is
  `EBMS:0303`.
- The unwrapped size counts against the file limit, not the wire size: a
  32 KiB parcel that unwraps to 16 MiB is refused with `EBMS:0303` once the
  limit is reached, and nothing is kept. freightctl writes at most the
  limit, then asks for one more byte; if there is one, the parcel is too big.
- The seal is checked before the unwrapping decides: if the gzip bytes were
  changed after signing, the answer is `EBMS:0101` (a forgery), not
  `EBMS:0303` (a damaged parcel). freightctl reads the rest of the wire bytes
  to finish the fingerprint before it chooses which.
- The receipt repeats the signed digest of the gzip bytes, as the sender
  expects. The message record keeps both fingerprints: `payload_sha256` (the
  signed gzip bytes) and `stored_sha256` (the unwrapped file), and the
  stored file's SHA-256 must be `stored_sha256`.
- A resend of a compressed message is recognised by its tracking number and
  fingerprinted over the gzip bytes, as for plain messages.

## Encrypted payloads

With a decryption identity configured (below), a pushed payload may arrive
encrypted the eDelivery AS4 way (WS-Security SwA 1.1, XML Encryption 1.1,
migration 132): the sender signs the payload, then locks it with a fresh
AES-GCM key (128 or 256 bits) and sends that key sealed under RSA-OAEP
(SHA-256, MGF1-SHA-256) to freightctl's certificate. Like a parcel whose
lock key travels in a small envelope only freightctl can open.

- The security header must hold exactly one `EncryptedKey` naming
  freightctl's decryption certificate by issuer and serial number and
  listing exactly one `EncryptedData`, which must be
  `Attachment-Content-Only`, keyed by that `EncryptedKey`, and point at
  exactly this message's attachment through the
  `Attachment-Ciphertext-Transform`. Anything else is refused.
- The sender's signature is checked first; only then is the payload
  opened. The ciphertext (12-octet IV, content, 16-octet tag) is read
  whole, at most 64 MiB (AES-GCM authenticates only after the last
  octet), and opened into protected memory; a wrong key, a changed octet
  or a cut tag is `EBMS:0102` (FailedDecryption) and nothing is kept.
- The plaintext is what the signature covers and what is stored, so the
  signed digest, `payload_sha256` and the receipt work as for a plain
  payload (an encrypted compressed payload is unwrapped after it is
  opened). The record adds `payload_encryption` (`aes128-gcm` or
  `aes256-gcm`) and `payload_decryption_certificate_sha256`.
- Without a decryption identity an encrypted payload is refused with
  `EBMS:0102`. Unencrypted payloads are accepted either way. A message
  pulled from a partner's channel may be encrypted too (migration 135); its
  record names the channel as well as the cipher and decrypting
  certificate.

## What the partner gets back

| Situation | Answer | Partner's access point |
| --- | --- | --- |
| Accepted | HTTP 200, signed receipt (`eb:Receipt` with `ebbp:NonRepudiationInformation` repeating the three signed references) | Marks the message delivered |
| Same message again (same tracking number, same content) | HTTP 200, a new signed receipt; nothing else stored | Marks it delivered |
| Not a well-formed AS4 request | HTTP 200, ebMS error `EBMS:0004` | Records a failure |
| Compressed payload that does not unwrap into one whole gzip member within the file limit, or a part type that disagrees with `CompressionType` | HTTP 200, ebMS error `EBMS:0303` (category Communication) | Records a failure |
| Seal does not verify, wrong signer, out-of-profile message, attachment digest differs | HTTP 200, ebMS error `EBMS:0101` without `RefToMessageId` | Records a failure |
| Wrong parties, agreement, service or action | HTTP 200, ebMS error `EBMS:0010` | Records a failure |
| A used message id with different content or a different agreement, a different file already at the message's path, or a payload over the file limit | HTTP 200, ebMS error `EBMS:0004` | Records a failure |
| Database, storage (no room left included), signing key or authority temporarily unavailable, or as many messages on their way as allowed | HTTP 503 with `Retry-After`, nothing committed | Resends later (reception awareness) |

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

Migration 107 extends the message check for compressed payloads: a plain
record may not carry `compression_type` or `stored_sha256` and its stored
file's SHA-256 is the signed digest; a compressed record must name
`application/gzip`, carry a signed digest, and its stored file's SHA-256 is
`stored_sha256`.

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
  "payload_decryption_certificate_reference": "/etc/freightctl/as4-decrypt.der",
  "payload_decryption_key_reference": "/etc/freightctl/as4-decrypt.p8",
  "payload_decryption_certificate_sha256": "<sha256 of that certificate file>",
  "max_concurrent": 32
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
- The three `payload_decryption_*` fields are optional and come together:
  a DER certificate that allows key encipherment (pinned, distinct from the
  sender's) and its PKCS#8 key, read for every encrypted message.
- Several agreements on one listener: instead of the top-level `from`,
  `to`, `agreement`, `service`, `service_type`, `action`, `directory` and
  `sender_certificate_*`, give `agreements`, up to 32 entries with those
  same fields each (no `pull` then). Like one post room with a pigeonhole
  per contract: the parties and collaboration a message claims pick the
  agreement whose pinned sender certificate checks it, and only after
  that signature verifies must every field match; the file goes to that
  agreement's folder and the record names its sender pin. A message
  claiming a sender no agreement has is `EBMS:0101`; a verified message
  outside its agreement is `EBMS:0010`. Routes and folders differ between
  agreements.
- `max_concurrent` (1 to 1024, default 32) is how many messages may be on
  their way at once. One address may have a quarter of them, and at least
  four, so a slow or silent sender never shuts the other partners out; more
  get a 503 with `Retry-After`. A payload goes straight to the disk. Only an
  encrypted one is held in memory, and only the part that has arrived;
  together such messages may hold 256 MiB, and one more is told to come back.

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

## Asynchronous receipts

Some partners want the receipt later, on their own endpoint, instead of in
the HTTP answer (the ebMS callback pattern). Add their pinned endpoint to
the agreement:

```json
"receipt_callback": {
  "address": "203.0.113.20:443",
  "server_name": "as4.partner.example",
  "path": "/holodeckb2b/as4",
  "ca_reference": "/etc/freightctl/partner-as4-ca.pem",
  "ca_sha256": "<sha256 of that CA file>"
}
```

Every check and the commit are unchanged. Once the message, its file and its
first receipt are committed, `serve-as4` answers the push with an empty
`202 Accepted`. A second later it posts the signed receipt to the partner
over TLS 1.3, trusting only the pinned CA for `server_name`. Posting at once
raced the partner's own bookkeeping: stock Holodeck could not yet match the
receipt to a message it was still sending, and resent the message. Posts run
in at most 16 background slots; when all are busy, the receipt is posted in
the request itself. Like a parcel counter that signs the slip after the
courier has left and mails it to the sender's office: if the slip is lost,
the sender's reception awareness brings the parcel again, freightctl
recognises it, keeps nothing new and mails a new slip. Refusals still come
back in the HTTP answer.

## Pulling from a partner

Some partners do not push: they keep messages for you on a **message
partition channel** (MPC), and you collect them. That is collecting
registered post from the partner's counter instead of waiting for the
postman. The clerk's checks do not change; only who walks to whom does.

Add a `pull` block to the same agreement file:

```json
"pull": {
  "destination": {
    "address": "203.0.113.20:443",
    "server_name": "as4.partner.example",
    "path": "/holodeckb2b/as4",
    "ca_reference": "/etc/freightctl/partner-as4-ca.pem",
    "ca_sha256": "<sha256 of that CA file>"
  },
  "mpc": "urn:freightctl:mpc:acme"
}
```

If the partner also authorises pulls by a username and password (a
WS-Security UsernameToken in the `ebms`-role header), add `"username"` and
`"password_reference"` to the `pull` block. The reference is a mode-600 file
holding exactly the password bytes (no trailing newline). The password never
travels: each pull carries a fresh 16-byte nonce, the creation time and
Base64(SHA-1(nonce + created + password)), which the partner recomputes. That
is a second lock on the same door, not a replacement for the signature.

Then run:

```sh
freightctl as4-pull --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/as4-writer.token \
  --storage .private/custody --request-file .private/as4-receiver.json --interval 30s
```

Each round:

1. **Ask.** freightctl signs an ebMS `PullRequest` for the channel with the
   agreement's receipt key (the same key that signs receipts) and posts it
   over TLS 1.3 to the numeric address, trusting only the pinned CA for
   `server_name`. The partner's MSH authorises the pull by that signature:
   only the holder of freightctl's key can empty freightctl's channel.
2. **Take.** If something waits, the answer is the signed user message.
   It passes every check a pushed message passes (pinned signer, agreement,
   exact signed attachment digest, compression) and must also sit on
   exactly the configured channel. It is stored, or recognised as a resend,
   exactly as above. Its record uses the profile
   `freightctl-as4-receive-pull-signed-nrr-v1` (or `…-pull-signed-gzip-nrr-v1`)
   and names the channel in `mpc`; migration 113 requires a pulled record to
   name its channel and a pushed one to name none.
3. **Answer.** The signed receipt (or the ebMS refusal) goes back as a
   separate POST to the same endpoint (the ebMS callback pattern), after the
   record committed.

| What happened | `as4-pull` reports | What follows |
| --- | --- | --- |
| Nothing waiting (`EBMS:0006`) | `empty` | Waits `--interval`, then asks again |
| New message stored, receipt taken | `received`, `answer_delivered: true` | Asks again at once |
| Receipt post failed or was refused | `received`, `answer_delivered: false` | The partner offers the message again after its retry interval; the next pull answers `duplicate` with a new receipt and keeps nothing new |
| Message failed a check | `refused` with the ebMS `code` | Nothing kept; the refusal is sent back. A message whose seal failed is refused without naming it (freightctl never echoes an unauthenticated id), so the partner may answer with its own error and offer it again until its retries run out |
| The partner refused the pull (`EBMS:0101`, a SOAP Fault, …) | `error_signal` with the partner's codes | Nothing collected |
| Database, storage, key or authority unavailable | `unavailable` | Nothing committed or answered; the partner offers it again |

`--once` stops at the first empty or failed answer; `--max-messages` bounds
one run. Each result is one JSON line on standard output.

## Proven so far

`TestAS4ReceiveFromStockHolodeckWithSignedReceiptsAndResends` (tags
`integration as4peer`) pushes from stock Holodeck B2B 8.1.1 to
`serve-as4`'s handler through a fault proxy: a mixed CRLF/LF CSV stored
as exact bytes and its receipt accepted by Holodeck; an 8 MiB message whose
answer is cut, resent by Holodeck and stored once with two receipts; a
signer freightctl does not pin and an action outside the agreement refused
with ebMS errors and nothing kept; a receipt key that no longer matches its
certificate answered with 503, then accepted once when restored; and
Holodeck's own AS4 compression (`UseAS4Compression` in its P-Mode) of a
4 MB CSV, unwrapped and stored as the exact CSV with its receipt accepted
by Holodeck.
`TestAS4ReceiveCustodyDuplicatesAndRefusals` (tag `integration`) covers the
configuration refusals, tampered bytes, a reused message id, crash
recovery from a staged object, an occupied path, revoked authority and the
PostgreSQL guards. `TestAS4ReceiveUnpacksGzipPayloads` (tag `integration`)
covers compressed acceptance and resend, a payload of exactly the file
limit and one byte over, a gzip bomb, damaged, truncated, doubled and
trailing-byte members, non-gzip bytes, gzip bytes changed after signing
(`EBMS:0101`) and part types that disagree with `CompressionType`. `TestNativeAS4ReceiveThroughCurl` in `cmd/freightctl`
(tag `integration`) starts the real `serve-as4` process and posts with
stock curl: exact bytes, two different receipts for a resend, and a refused
action; a bad agreement file stops the command before it listens.

`TestAS4ReceiveFromStockHolodeckWithCallbackReceipts` (tags `integration
as4peer`) has stock Holodeck B2B 8.1.1 push with a P-Mode that expects the
receipt by callback, to its endpoint behind stock nginx TLS 1.3: a CSV
stored as exact bytes, answered 202, its callback receipt accepted by
Holodeck with no resend; and a second message whose receipt callback is
cut, stored once, resent by Holodeck and answered with a second receipt
that arrives.

`TestAS4PullFromStockHolodeckWithCallbackReceiptsAndReofferedMessages`
(tags `integration as4peer`) pulls from stock Holodeck B2B 8.1.1 behind
stock nginx TLS 1.3, with one-way/pull P-Modes that authorise only
freightctl's signing certificate for the channel: an empty channel; a mixed
CRLF/LF CSV pulled, stored as exact bytes under the pull profile with its
channel, and its callback receipt accepted by Holodeck; an 8 MiB message
whose receipt connection is cut, stored once, offered again by Holodeck's
reception awareness and answered as a duplicate with a second receipt; a
Holodeck-compressed message unwrapped under the compressed pull profile; a
message signed by a key freightctl does not pin refused with `EBMS:0101`
and nothing kept; and a pull signed by a key Holodeck does not authorise,
answered `EBMS:0101` with nothing collected, before the authorised pull
collects the waiting message.

Build the peer with
`docker build --tag freightctl-as4-peer:holodeck-8.1.1 scripts/peers/holodeck`
and run the journey with the PostgreSQL references and `openssl` on the
path.

## Not yet

A partner pulling messages from freightctl is the other direction and is
built: see [letting the partner pull](as4-delivery.md#letting-the-partner-pull).
Username-token pull authorisation is above.

- Receipts bundled with the next PullRequest (freightctl sends them as a
  separate callback).
- Asynchronous receipts are posted once per acknowledged message; a failed
  post relies on the partner's resend, and errors are never sent by
  callback.
- Bundled receipts, two-way MEPs.
- Encrypted payloads over 64 MiB,
  split/join, more than one attachment per
  message. (Compression is received; freightctl's own AS4 sender does not
  compress yet.)
- Listeners on non-loopback addresses (the initial development profile);
  several agreements combined with pulling.
- A production-grade access point (Domibus, Axway, IBM Sterling) or a
  Peppol network; certificate rollover.
