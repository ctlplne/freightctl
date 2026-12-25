# AS4 delivery

AS4 is how many regulated B2B networks exchange documents: e-invoicing
(Peppol), European customs and energy markets, and large trading hubs. A
partner runs an AS4 "access point", a web endpoint that takes signed
business messages. An AS4 delivery sends one accepted file as the only
attachment of one signed AS4 message to one partner's access point, and
counts it as delivered only when the partner answers with a signed receipt.

Think of registered mail with a tamper seal. You put the document in an
envelope, write who it is from, who it is for and what it is about, and
seal it with your own stamp (the signature). The post office hands you back
a slip, stamped by the recipient, that lists exactly the seals it saw
(the non-repudiation receipt). If the slip is lost on the way back, you send
the identical envelope again; the recipient recognises the tracking number
(the message id), signs another slip, and files the document only once.

## The definition

A delivery request names the endpoint, the key and certificate references,
the two parties, the business collaboration and the receiver's written
promise. It never contains a key.

```json
{
  "file_id": "<accepted file>",
  "filename": "invoices.csv",
  "as4": {
    "destination": {
      "address": "192.0.2.10:443",
      "server_name": "as4.partner.example",
      "path": "/as4",
      "ca_reference": "/etc/freightctl/partner-as4-ca.pem",
      "ca_sha256": "<sha256 of that CA file>"
    },
    "keys": {
      "signer_key_reference": "/etc/freightctl/as4-signing-key.p8",
      "signer_certificate_reference": "/etc/freightctl/as4-signing-cert.der",
      "signer_certificate_sha256": "<sha256 of that certificate file>",
      "receiver_certificate_reference": "/etc/freightctl/partner-as4-receipt-cert.der",
      "receiver_certificate_sha256": "<sha256 of that certificate file>"
    },
    "from": {"party_id": "urn:example:acme", "role": "Sender"},
    "to": {"party_id": "urn:example:partner", "role": "Receiver"},
    "agreement": "urn:agreement:invoices",
    "service": "Invoices",
    "service_type": "urn:services",
    "action": "Deliver",
    "conversation_id": "invoices-2026-12",
    "payload_mime_type": "text/csv",
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the receiver's written contract>",
      "receipt": "signed-nrr-response",
      "duplicates": "duplicate-elimination",
      "payload": "octet-stream-exact-bytes"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`.

- `address` is the access point's IP address or DNS name, and its port. The
  operator's [network rules](networks.md) decide whether it may be reached.
  Who answers there is checked separately: `server_name` is the name its TLS
  certificate must carry, and `ca_reference`/`ca_sha256` pin the one CA that
  must issue it.
- The signing key is an unencrypted PKCS#8 RSA key of at least 3072 bits;
  its certificate is DER, not a CA, with the digitalSignature key usage, and
  must match the key. The partner's receipt certificate follows the same
  rules. All three files are read for each attempt and compared to their
  pins; a changed file blocks the delivery (`as4_trust_reference_changed`)
  before anything is signed or sent.
- The party ids, roles, agreement, service, service type, action and
  conversation id are what the partner's P-Mode (its per-partner AS4
  configuration) expects. They are single printable tokens.
- `payload_mime_type` is the business type the partner sees. It travels in
  the signed part properties; on the wire the attachment is always
  `application/octet-stream` (see below).

When the delivery is created, freightctl mints the message id
(`m-<random>@freightctl.invalid`), the attachment's content id and the
timestamp, and stores them in the definition. A replay of the same create
request returns the original delivery and the original ids. Every attempt
signs exactly the same message, so a resend is byte-identical.

The definition is checked twice, in Go and again in PostgreSQL (migration
101). Both refuse: a host name of one label such as `localhost`, a port of 0
or with a leading zero; a path with `..`, `//`, a trailing `/` or a query; relative
or dotted references; unpinned files; the key reference equal to the
certificate reference; the same pin for signer and receiver; the same party
on both sides; a message id outside `@freightctl.invalid`; a timestamp that
is not millisecond UTC; a payload hash or size that is not the accepted
file's; a MIME type with parameters; and any receiver promise other than
the three above.

## What freightctl sends

One HTTP POST of a SOAP 1.2 message with attachments
(`multipart/related; type="application/soap+xml"`), per the OASIS AS4
ebHandler conformance profile, one-way push:

- the SOAP envelope carries the ebMS 3.0 `eb:Messaging` header: message id,
  timestamp, from and to parties with roles, agreement, service, action,
  conversation id, and one `PartInfo` pointing at `cid:<content id>` with the
  `MimeType` property;
- a WS-Security header carries the signer certificate as a binary security
  token and one XML signature (RSA-SHA256, SHA-256 digests, exclusive
  canonicalisation) over three references: the `eb:Messaging` header, the
  SOAP body, and the attachment through the
  `Attachment-Content-Signature-Transform`;
- the attachment is the custody file's bytes, streamed from disk.

Why always `application/octet-stream`: for `text/*` and XML attachment
types, the attachment transform tells the receiver to rewrite line endings
or canonicalise XML before hashing. A CSV with both CRLF and LF lines would
then hash differently from the accepted file, and the receiver would reject
a good signature or store different bytes. As octet-stream, the signed
digest is the SHA-256 of exactly the accepted bytes, which freightctl
checks before signing.

## Compression

Set the receiver contract's `payload` to `gzip-decompressed-exact-bytes`
only when the partner's written contract says its access point decompresses
AS4 payloads (the AS4 profile's compression feature) and hands its operator
the original bytes. Think of shrink-wrapping a parcel: the courier carries
the small bundle, the partner unwraps it, and what they unwrap must be
exactly what you accepted.

At each send, freightctl reads the accepted file, checks it still hashes to
its accepted SHA-256 and size (`as4_source_changed` blocks the delivery
otherwise), and writes it as one gzip member with an empty header (no file
name, no time) to a private temporary file. The attachment is then an
`application/gzip` part. The signed part properties add `CompressionType`
`application/gzip`, and the signed attachment reference covers the gzip
member's digest. The same bytes compress to the same member with the same
freightctl binary, so a reconciliation resend is identical. The definition
and the review still name the accepted SHA-256 and size. The success
receipt adds `compressed_sha256` and `compressed_size_bytes`, and PostgreSQL
(migration 112) requires the receipt's attachment reference to be exactly
that member's digest. The reviewer sees the contract in the dispatch
review: "sent compressed as one gzip member that the receiver promises to
decompress to exactly the accepted bytes".

## Encryption

Set the receiver contract's `encrypted_to_certificate_sha256` to the pin
of the partner's decryption certificate and add `keys`
`encryption_certificate_reference` (DER, key encipherment allowed; it may
be the receipt certificate) and `encryption_certificate_sha256` (the same
pin). freightctl then signs the payload as usual and encrypts it the
eDelivery AS4 way (migration 133): a fresh AES-128-GCM key and IV per
send, the key under RSA-OAEP (SHA-256, MGF1-SHA-256) to the certificate
named by issuer and serial number, an `EncryptedKey` and an
`Attachment-Content-Only` `EncryptedData` in the security header, and the
attachment part carrying IV, ciphertext and tag. Like a parcel sealed with
the company stamp and then locked in a box only the partner can open.

- The signature covers the plaintext's digest, so the receipt and its
  references are exactly those of an unencrypted send; the receipt record
  is unchanged.
- The payload is encrypted whole (AES-GCM), so an encrypted send is at most
  64 MiB, and only pushed (an offered pull is never encrypted).
- Each send encrypts afresh; a reconciliation resend is the same signed
  message (same message id and digests) under a new lock, which the
  receiver's duplicate elimination answers with a receipt again.
- With compression too, the gzip member is signed and then encrypted; the
  `EncryptedData` names `application/gzip` as the type before encryption.

## Receipts posted back later

Set the receiver contract's `receipt` to `signed-nrr-callback` (migration
136) when the partner answers a push with an empty 200 or 202 and posts
its signed receipt afterwards (the AS4 callback reply pattern). Like a
courier who takes the parcel at the door and mails the signed slip back.

- `delivery-work` sends the message as usual. An empty answer leaves the
  delivery ambiguous as `as4_receipt_pending`; anything else in the answer
  under this contract is `as4_receipt_invalid`.
- The partner posts the signed receipt to freightctl's AS4 receipt counter
  (the pull responder's `/as4` endpoint over TLS 1.3) with
  `"callback_receipts": true` in its configuration; the channel fields may
  then be left out for a counter that only takes receipts. The counter
  finds the delivery waiting for exactly that message id, checks the
  receipt against that delivery's pinned receiver certificate and the
  references freightctl signed, and completes the delivery with the same
  receipt record as a push. A receipt for no waiting message, or one that
  does not verify, is answered with `EBMS:0101` and changes nothing.
- Reconciliation resends the identical message, which the receiver's
  duplicate elimination takes again; only the posted-back receipt resolves
  the delivery. Pushed messages only (an offered pull is answered with its
  own receipt).

## Letting the partner pull

Some partners cannot be reached: their access point only pulls. Then
freightctl keeps the message on a **message partition channel** (MPC) for
them to collect, like leaving a registered parcel at our own counter for
one named courier. The parcel, its seal and the signed slip expected back
are exactly those of a push; only the courier comes to us.

Replace `destination` with `pull` in the request:

```json
"pull": {
  "mpc": "urn:freightctl:mpc:outbox",
  "puller_certificate_reference": "/etc/freightctl/partner-as4-signing.der",
  "puller_certificate_sha256": "<sha256 of that certificate file>"
}
```

A request names `destination` or `pull`, never both (migration 114 checks
this in PostgreSQL). The puller certificate may be the partner's receipt
certificate (an access point usually signs pulls and receipts with one key)
but never freightctl's own signing certificate. The reviewed effect uses the
profile `freightctl-as4-pull-offer-signed-nrr-v1`: it has no address, server
name, path or CA, names the channel and the puller certificate's SHA-256,
and the browser review says that nothing is sent until that partner pulls.

1. **Offer.** `delivery-work` checks trust and the exact source and signs
   the message as for a push (a changed reference blocks it with nothing
   offered), commits the intent, then leaves the delivery `ambiguous` with
   `as4_pull_offered`: out of our hands, not yet signed for.
2. **Pull.** `freightctl serve-as4-pull` answers the partner's pulls at
   `/as4` over TLS 1.3. Its protected configuration names one channel and
   the pinned puller certificate:

   ```json
   {"schema_version": 1, "mpc": "urn:freightctl:mpc:outbox",
    "puller_certificate_reference": "/etc/freightctl/partner-as4-signing.der",
    "puller_certificate_sha256": "<sha256>"}
   ```

   To serve several channels (at most 32) from one responder, list them
   under `channels` instead, each with the one certificate allowed to pull
   it; the channel a PullRequest names only picks which pinned certificate
   its signature must verify against, and an unlisted channel is refused
   with `EBMS:0101`.

   A channel can also require a username token (`puller_username` and
   `puller_password_reference`, a mode-600 file holding exactly the shared
   password): the PullRequest must then carry, in its `ebms`-role header, a
   digest-form UsernameToken for that username whose nonce is new and whose
   creation time is under 5 minutes old (1 minute of clock skew ahead). The
   signature is still required; the token is a second lock. A replayed
   nonce, wrong username or password, or a password sent in clear is
   `EBMS:0101`:

   ```json
   {"schema_version": 1, "channels": [
     {"mpc": "urn:freightctl:mpc:outbox", "puller_certificate_reference": "...", "puller_certificate_sha256": "<sha256>"},
     {"mpc": "urn:freightctl:mpc:outbox-2", "puller_certificate_reference": "...", "puller_certificate_sha256": "<sha256>"}]}
   ```

   It runs with the delivery owner's credential (`read` and `deliver`). A
   PullRequest must be signed by the pinned certificate over exactly its
   `eb:Messaging` and empty Body (`EBMS:0101` otherwise). The answer is the
   oldest offered message on that channel for that puller, the identical
   signed MIME message a push would send, after the delivery's current
   authority, approval and source release are checked again. With nothing
   waiting it is the warning `EBMS:0006` (EmptyMessagePartitionChannel).
3. **Receipt.** The partner posts its signed receipt to the same URL (the
   ebMS callback pattern). It must verify against the pinned receipt
   certificate and repeat exactly the signed references; then the delivery
   succeeds, and its receipt names the channel (`mpc`) instead of an
   endpoint. A receipt that does not verify for any offered message gets
   `EBMS:0101`.

A message handed out is held back for 30 seconds. If no receipt arrives,
the next pull after that gets the identical message again; the partner's
duplicate detection keeps one copy and its receipt completes the delivery.

## What one send does

| Step | What happens | If it fails |
|---|---|---|
| 1. Trust | Read the signer key, signer certificate and receipt certificate; compare each certificate to its pin; check key sizes, usage and that the key matches. | Blocked: `as4_trust_reference_changed` |
| 2. Sign | Build and sign the envelope; verify the signature locally. | Blocked: `as4_message_refused` |
| 3. Promise | Commit `publishing` in PostgreSQL **before** anything is sent. | — |
| 4. Send | One POST over TLS 1.3 to the pinned address, trusting only the pinned CA for `server_name`. The body is the envelope, then the file's bytes, then the closing boundary. | Ambiguous: `as4_receipt_missing` |
| 5. Receipt | Read at most 256 KiB. An ebMS error signal is ambiguous. Otherwise the answer must be a signal message whose `RefToMessageId` is this message, signed by the pinned receipt certificate over its own `eb:Messaging`, whose `ebbp:NonRepudiationInformation` lists exactly the three references freightctl signed, with the same digests. | Ambiguous: `as4_receiver_error_signal` or `as4_receipt_invalid` |

Once step 3 has committed, every failure is **ambiguous**. freightctl never
sends again on its own, because the partner may already have the message.

An error signal is never proof that the partner did not deliver: signals
are not authenticated, and a partner may report an error after it stored
the message. So it stays ambiguous for an operator to look at.

The connection gives up on a partner that makes no progress for a minute
in either direction, but not while it is still accepting the request's
bytes: a slow link that keeps reading the upload is not stalled. So a partner
has a minute to open a large message, store it and sign the receipt.

## Recovering a lost receipt

`Reconcile` resends the identical signed message (AS4 reception awareness).
The receiver contract promises duplicate elimination by message id, so the
resend cannot deliver the document twice; the partner answers it with a
receipt again. Only a receipt that passes step 5 resolves the delivery,
recorded with `reconciled: true`. Anything else leaves it ambiguous and is
journaled.

Unlike the file-share profiles, reconciliation here is not read-only: it
sends. That is why the duplicate-elimination promise is a required part of
the receiver contract, and why it is a reviewed meaning.

## What the receipt claims

```json
{"code": "as4_receipt_verified", "protocol": "as4",
 "server_name": "as4.partner.example", "path": "/as4",
 "message_id": "m-…@freightctl.invalid",
 "receipt_message_id": "<partner's receipt id>",
 "receipt_sha256": "<sha256 of the receipt envelope>",
 "non_repudiation_references": [
   {"uri": "#freightctl-messaging", "digest": "<base64 sha256>"},
   {"uri": "#freightctl-body", "digest": "<base64 sha256>"},
   {"uri": "cid:p-…@freightctl.invalid", "digest": "<base64 of the accepted sha256>"}],
 "receiver_certificate_sha256": "<pin>", "size_bytes": 1048576,
 "sha256": "<accepted sha256>", "reconciled": false,
 "business_acceptance": "unknown",
 "receiver_certificate_not_after": "2027-03-01T12:00:00Z"}
```

`receiver_certificate_not_after` is when the TLS certificate the partner's
HTTPS endpoint presented to the POST stops being valid. It is not part of
the signed receipt, only what freightctl saw on the connection that carried
the receipt back, and it feeds the
[partner certificate warning](receiver-certificates.md#warning-before-a-certificate-expires).
A receipt that came back later by callback, or for a message the partner
pulled, has none.

The receipt means the partner's access point received exactly this signed
message with exactly these bytes, and signed for it. It does not mean the
partner's back end processed the document or that the business accepted
it. PostgreSQL refuses a success receipt that names another endpoint,
message, receipt certificate, size or set of bytes; that lacks or reorders
the three references or gives the attachment another digest; or that claims
business acceptance.

## Review

When outbound dispatch needs an independent reviewer, the preview shows:

- the message id, the endpoint's address, TLS name, path and CA pin;
- both parties and roles, the agreement, service, service type and action,
  and the business MIME type;
- the signer and receipt certificate pins and the receiver contract hash.

It never shows a key or a reference path. The browser view shows the same
and states that success needs a receipt from the pinned certificate that
repeats exactly what was signed, that recovery resends the identical
message, and that an error answer proves nothing. PostgreSQL recomputes the
expected effect and refuses a review that differs from the delivery.

## Receiver setup

Agree with the partner, in writing:

- a P-Mode for one-way push with your party id and role as initiator and
  theirs as responder, your agreement, service and action;
- signed messages from your certificate, signed receipts returned in the
  HTTP response (`ReplyPattern` `RESPONSE`) with non-repudiation
  information, and duplicate detection on;
- their receipt-signing certificate and the CA of their TLS certificate,
  which you pin.

Hash that document and put the hash in `receiver_contract.document_sha256`.

## Proof

`TestAS4DeliveryStockHolodeckSignedReceiptDuplicateEliminationAndLostAnswer`
(tags `integration as4peer`) runs against real PostgreSQL and stock
Holodeck B2B 8.1.1, an independent open-source AS4 access point
(`scripts/peers/holodeck`: the project's release archive checked by SHA-256
on a digest-pinned Eclipse Temurin 17 JRE). Its configuration script makes
new key stores, imports freightctl's test signing certificate for the
sender alias, generates a new RSA-3072 receipt key, and installs one P-Mode
with signed receipts in the response and duplicate detection. Holodeck's own
HTTP listener has no TLS, so stock nginx 1.29 (digest-pinned) terminates
TLS 1.3 in front of it on a task-owned network, with a task-owned CA. Both
containers are task-owned (Holodeck 768 MiB and one CPU) and removed
afterwards. A TCP fault proxy between freightctl and nginx can cut the
request or drop the answer; it never sees plaintext. The receiver's
operator reads what Holodeck delivered from its delivery directory.

The journey covers:

1. a file with mixed CRLF and LF lines, labelled `text/csv`: signed, sent,
   answered by Holodeck's signed receipt, and delivered once as exactly the
   accepted bytes;
   then a 1,488,000-byte file under the gzip contract, sent as a 4,484-byte
   gzip member: Holodeck verified the signature over the member, answered
   with a signed receipt repeating that reference, decompressed it and
   delivered exactly the accepted bytes once;
2. a 20 MiB message whose receipt is lost after Holodeck delivered it: kept
   ambiguous, never worked again, then reconciled by an identical resend
   that Holodeck recognises as a duplicate; still delivered once;
3. a request cut after 64 KiB, which nginx never forwards: Holodeck has
   nothing, and reconciliation's resend is the first delivery;
4. a receipt from a key that is not the pinned one: ambiguous, also after
   reconciliation;
5. a message signed by a certificate Holodeck does not know for this
   sender, and an action the P-Mode does not have: Holodeck answers with an
   error signal, delivers nothing, and the delivery is ambiguous;
6. a signer certificate file changed after approval: blocked before any
   connection;
7. unsafe definitions and invented receipts refused by PostgreSQL on the
   real rows, and forged success receipts refused on the
   ambiguous-to-succeeded path (an honest shape passes).

Unit tests cover the deterministic envelope, signature verification and its
refusals (changed attachment or header, another key, duplicated ids, weaker
algorithms, DOCTYPE, external references, inclusive canonicalisation, a
second security header), receipts for another message or payload or with a
missing reference, error signals, response parsing, the streamed body, the
HTTP exchange against a TLS test peer, trust refusals, the idle bound with a
slow reader and a silent one, and the Go, PostgreSQL, browser and CLI
definitions.

`TestAS4PullOfferCollectedByStockHolodeckWithSignedCallbackReceipts` (tags
`integration as4peer`) has stock Holodeck B2B 8.1.1 pull freightctl's
channel over TLS 1.3 every two seconds with its own signing key: a pull
signed by a stranger refused with `EBMS:0101`; a mixed CRLF/LF CSV offered,
pulled, verified, delivered exactly once and completed by Holodeck's signed
callback receipt, with PostgreSQL's reviewed effect equal to Go's; a
compressed offer unwrapped by Holodeck; and a receipt dropped on its way in,
leaving the delivery offered until the identical message is offered again
after the hold, kept once by Holodeck's duplicate detection and completed by
its second receipt.

## Limits

- One-way push with the receipt in the HTTP response, or one-way pull with
  the receipt by callback ([Letting the partner pull](#letting-the-partner-pull)).
  No two-way exchanges and no asynchronous receipts for pushed messages.
  Receiving is [AS4 receive](as4-receive.md).
- Pull offers: one channel and one puller per `serve-as4-pull`; the 30-second
  hold is per process; receipts bundled with a later PullRequest, pull
  authorisation by username token and a repeated receipt for an already
  completed delivery are not accepted. A worker lost between the committed
  intent and the offer leaves the delivery ambiguous without being offered.
- Payload encryption is AES-128-GCM with RSA-OAEP only (no CBC or other
  key transports), at most 64 MiB, pushed only; no split/join of large
  messages. Compression is gzip only, and a freightctl upgrade that changed
  the compressor's output would make a later reconciliation resend a
  different (still exact once decompressed) member under the same message
  ID.
- One attachment per message, no business document in the SOAP body.
- No Peppol SML/SMP discovery; the endpoint, certificates and parties are
  configured and reviewed.
- Holodeck's own listener has no TLS; the proof's TLS terminates in nginx in
  front of it, as a partner's reverse proxy would.
- Proven against stock Holodeck B2B only, not a commercial access point
  (Axway, IBM Sterling, Domibus in production) or a Peppol network.
