# Prepare and open a signed and encrypted AS2 message

`freightctl as2-message-open` takes captured CMS DER and verifies two layers.
The outer encrypted envelope must match the configured recipient certificate
and private key. The inner detached signature must match the separately pinned
sender certificate and the exact signed MIME entity, including its headers
and line endings. Only then does the command publish the signed entity.

```sh
freightctl as2-message-open \
  --request-file .private/as2-message.json \
  --message-file .private/capture.p7m \
  --recipient-certificate-file .private/recipient.der \
  --recipient-key-file .private/recipient.pkcs8 \
  --signer-certificate-file .private/sender.der \
  --output .private/verified-message.mime
```

The protected request has `schema_version` set to `1` and two lowercase
SHA-256 hex digests. Use `recipient_certificate_sha256` for the configured
recipient DER certificate and `signer_certificate_sha256` for the configured
sender DER certificate. Use the certificates established for those roles
before processing the capture. The recipient file contains a current
key-encipherment leaf certificate and its separate key reference contains the
matching RSA key as protected PKCS#8 DER. The sender leaf must be a current
digital-signing certificate.

The profile uses CMS AuthEnvelopedData with one issuer-and-serial recipient,
RSA-OAEP with SHA-256 and MGF1-SHA-256, and AES-256-GCM with a 12-byte nonce
and 16-byte tag. It admits the empty OAEP label and the attribute-free
`id-data` envelope. The inner SHA-256 RSA signature uses the same
verification boundary as the signed receipt command. [RFC 5083](https://www.rfc-editor.org/rfc/rfc5083.html) · [RFC 5084](https://www.rfc-editor.org/rfc/rfc5084.html) · [RFC 4055, section 4](https://www.rfc-editor.org/rfc/rfc4055.html#section-4)

Pass the decoded binary CMS envelope. The command handles a buffered signed
entity up to 8 MiB, with bounded room for its MIME and CMS wrappers, a single
signature, and bounded headers. It writes a new owner-read-only file in a
private directory, verifies its digest while writing, syncs it, and links
it into place without overwriting another file. The JSON output records
the envelope digest, both certificate digests, the signed entity digest
and its length. Those bytes are the input to a future custody decision.

## Prepare the outbound envelope

`freightctl as2-message-seal` takes the complete CRLF MIME entity as
`--message-file`. Use the same certificate-pin request and the sender's
protected signing key. The command signs the exact entity, wraps it in a
`multipart/signed` message, and encrypts the multipart for the recipient.

```sh
freightctl as2-message-seal \
  --request-file .private/as2-message.json \
  --message-file .private/source.mime \
  --recipient-certificate-file .private/recipient.der \
  --signer-certificate-file .private/sender.der \
  --signer-key-file .private/sender.pkcs8 \
  --output .private/outbound.p7m
```

The command uses a fresh encryption key and nonce for each new envelope,
then seals and syncs the DER file. Keep that exact file and its envelope
digest for subsequent handoff. The `signed_entity_sha256` field identifies
the original entity used for SHA-256 MIC checks.

## Prepare a durable envelope from custody

`as2-outbound-prepare` takes an already accepted, readable and released file
revision. Use a root-scoped account with `read`, `deliver`, `admin` and
`connections_manage` in the source partner. Set the request file to owner-only
access and supply these fields.

- `schema_version` is `1`. `file_id` is the original custody UUID.
- `as2_from` and `as2_to` are the configured peer IDs. This profile accepts
  letters, digits, dots, underscores and hyphens. `media_type` is the
  canonical MIME type, such as `application/octet-stream`. freightctl writes
  CRLF headers and keeps the file bytes in binary transfer encoding. The
  complete signed entity, including the headers, has an 8 MiB limit.
- `target` contains `address`, `server_name`, `path` and `ca_sha256`. Give
  the IP address or DNS name with its port (the operator's
  [network rules](../networks.md) must allow it), independent TLS name, canonical
  absolute path and lowercase SHA-256 hex digest for the destination trust
  material. The command binds these values for effect review.
- `signer_certificate_sha256` and `recipient_certificate_sha256` pin the
  two DER certificates. The local `key_files` object supplies
  `signer_certificate_reference`, `signer_key_reference` and
  `recipient_certificate_reference`. Use protected file paths. The key
  reference points to the sender's PKCS#8 DER key.

```sh
freightctl as2-outbound-prepare \
  --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/sender.token \
  --storage .private/custody --request-file .private/as2-preparation.json \
  --idempotency-key "$preparation_key"
```

Keep the key and the returned preparation ID and definition digest. The
command seals the ciphertext in the configured custody store before
committing the preparation and `AS2MessagePrepared` event together in
PostgreSQL. The event records the source revision, destination, certificate
pins, message ID, Date, MIC digest, and ciphertext digest and length. Key
file paths and file contents stay out of that event.

If the command reply is lost, submit the same request with the original
key. The same actor and authority revision can recover the original
Message-ID, Date and ciphertext digest from a fresh process. Recovery
verifies the recorded custody object and current source authority. Key files
are needed only for new preparation. If storage sealed bytes before a failed
database commit, reconciliation can report the untracked object for review.

```sh
freightctl as2-outbound-export \
  --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/sender.token \
  --storage .private/custody --prepared-id "$preparation_id" \
  --definition-hash "$preparation_sha256" --output .private/outbound.p7m
```

Export checks the same actor, authority revision, source release and definition
digest. The output must be a new path inside a private directory. The command
verifies the ciphertext length and digest before publishing the read-only DER
file. The delivery worker reopens the same custody object directly.

## Prepare an outbound CMS EnvelopedData message

Keep the default AES-256-GCM AuthEnvelopedData profile for peers that
support it. If the trading partner requires CMS EnvelopedData, set
`envelope_profile` to `cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1`
in the protected preparation request. `as2-message-seal` also accepts the
same field for offline output. The sender signs the exact MIME entity
with SHA-256 and RSA before encrypting it with a fresh AES-256-CBC key
and IV. RSA-OAEP with SHA-256 and MGF1-SHA-256 wraps the key for the
single pinned recipient. The signed MIME and HTTPS checks retain their
existing bounds. [RFC 8551 section 2.7](https://www.rfc-editor.org/rfc/rfc8551.html#section-2.7) · [RFC 3560](https://www.rfc-editor.org/rfc/rfc3560.html)

Review the profile alongside the prepared envelope digest and Message-ID.
The profile is immutable once the preparation commits. The sender uses
`smime-type=enveloped-data` on the reviewed HTTPS POST. Each retry uses the
same ciphertext, header and receipt correlation. The listener and
`as2-message-open` use AuthEnvelopedData unless their protected request
selects this exact CBC profile. The compatibility profile provides
outbound encryption and a signed payload. The peer must verify the
signature before accepting or using the decrypted bytes.

## Approve and send the exact prepared envelope

Pass a protected request to `delivery-create` with the original `file_id`
and an `as2` object. Give it the `prepared_id`, `preparation_sha256`, an
absolute `ca_reference` to the PEM trust bundle and an absolute
`receipt_signer_certificate_reference` to the peer's pinned signing leaf
in DER. Set `receipt_signer_certificate_sha256` to the SHA-256 hex digest
of that DER file. Confirm these bindings with the peer before approval.
The TLS trust bundle must match the CA digest from preparation. The
receipt signer can use a different certificate from the envelope recipient.

The default exchange returns the signed receipt inline. To request a
separate signed HTTPS receipt, add `receipt_delivery_option` inside the
`as2` object. Set it to the agreed `https://host[:port]/as2/mdn` endpoint
for this delivery. Use a lowercase DNS name or IPv4 address and omit
credentials, a query and a fragment. This URL is sent to the reviewed
peer as the `Receipt-Delivery-Option` header. The sender contacts only
the reviewed message destination.

Use the same tenant, partner, token and custody options as preparation.

1. Run `delivery-create --request-file .private/as2-delivery.json
   --idempotency-key "$draft_key"`. Keeping the draft key recovers that
   draft. The prepared Message-ID can select one delivery intent.
2. Review the exact delivery ID, definition hash and revision. When the
   partner requires independent approval, use the outbound review controls
   in the browser or the `dispatch-review-*` commands. The review shows the
   Message-ID, Date, ciphertext length and digest, identities, TLS endpoint
   and receipt certificate pin. A separate receipt request also shows the
   exact callback URL. The reviewer records the approval with their own
   current account.
3. Run `delivery-approve --delivery-id "$delivery_id" --definition-hash
   "$delivery_sha256" --expected-revision "$delivery_revision"
   --idempotency-key "$approval_key"` to queue the reviewed draft. Run
   `delivery-work --delivery-id "$delivery_id"` to claim it. Work rechecks
   release, source access, current dispatch approval and the stored envelope.
   For a separate receipt, start the delivery's callback listener before
   running the worker. A PostgreSQL commit records the lease and POST intent
   before peer contact.

The profile uses TLS 1.3, the reviewed address and the configured TLS name,
the reviewed POST path, and the original Message-ID, Date and encrypted
bytes. For a synchronous SHA-256 signed MDN, an HTTP 200 begins receipt
validation. The signed response must match the peer's
receipt signing certificate, original Message-ID, final recipient and
signed MIME digest. The response has a 128 KiB limit. The CMS MIME type
identifies the reviewed envelope format. [RFC 4130](https://www.rfc-editor.org/rfc/rfc4130.html) · [RFC 8551, section 5.3](https://www.rfc-editor.org/rfc/rfc8551.html#section-5.3)

The receipt verifier accepts DER and the bounded streaming BER wrapper
layout emitted by Mendelson b69. The streaming layout must contain one
detached SignedData object, one DER leaf and one signer. Freightctl converts
only the five known wrappers to definite lengths for verification. The
signed MIME, DER signed attributes, signature digest and retained receipt
bytes keep their original values. The pinned leaf, SHA-256 signature,
Message-ID and MIC must all verify. [RFC 5652 section 5.3](https://www.rfc-editor.org/rfc/rfc5652.html#section-5.3)

For a separate receipt, an empty HTTP 200, 202 or 204 records
`as2_async_receipt_pending` on the ambiguous delivery. The HTTP response
acknowledges transport. The separate signed receipt supplies the evidence
that can settle the delivery.

Only a verified positive disposition with a matching MIC and retained
capture marks the delivery succeeded. The recorded evidence includes
the report and signature digests and the peer's disposition. Receiver
persistence and business acceptance stay unknown. Run `delivery-status`
to read the original result and `delivery-receipt-export` with its exact
definition hash and completed revision to export the metadata.

A failure before the POST intent can retry under the same delivery. A
missing, invalid or negative signed reply after intent leaves the delivery
ambiguous. A valid signed warning or failure retains its authenticated
disposition and original bytes. Reconciliation preserves ambiguity through
worker restart. The worker sends again only through the reviewed procedure
below.

## Recover a lost synchronous reply under a receiver contract

Agree with the receiver that an exact duplicate, even one that arrives
while the first request is still running, leads to at most one acceptance
and returns the original committed signed receipt. Agree that reuse of the
same Message-ID with changed request meaning is refused. Keep the contract
document with the trading partner's records. When creating the delivery,
include `receiver_contract` inside `as2` with these fields.

- `schema_version` set to `1`
- `document_sha256` set to the SHA-256 of the agreed document
- `duplicates` set to `exact-request-replays-committed-mdn`
- `replay_until` set to the agreed RFC 3339 UTC time with a `Z` suffix and whole seconds

The review binds the document digest and cutoff to the same prepared
Message-ID, Date, envelope, HTTPS route and receipt pin. This contract is
available for inline signed receipts. The peer's implementation determines
whether it keeps the agreement.

Do not treat duplicate detection alone as this contract. In the stock
Mendelson opensource AS2 1.1 build 69 receiver profile tested in
[F1022](../qualification/evidence/F1022-stock-as2-duplicate-contract.json),
the first encrypted request produced a `processed` MDN and one inbox file.
Sending the identical request again with the same Message-ID and Date kept
the inbox at one file but produced a different `processed/error` MDN. It
therefore cannot recover the first signed receipt under this contract.
Do not set `receiver_contract` for that profile unless a separately tested
receiver configuration actually returns the original committed receipt for
exact duplicates, including a concurrent duplicate. The reverse direction
in F592 (stock sender to freightctl receiver) is a different contract.

When `delivery-status` reports an ambiguous outcome with an unconfirmed
reply, an authorized operator can queue one replay using the current
delivery ID, definition hash and revision. Repeating the command with its
original key recovers the same command result.

```sh
freightctl delivery-retry --delivery-id "$delivery_id" \
  --definition-hash "$delivery_sha256" --expected-revision "$delivery_revision" \
  --idempotency-key "$retry_key"
```

The same decision is available as `POST
/v1/tenants/{tenant}/partners/{partner}/outbound-deliveries/{delivery}/retry`
with `Idempotency-Key: <retry_key>` and a JSON body containing
`definition_hash` and `expected_revision`. A scoped MCP agent calls
`freightctl.retry_outbound_delivery` with `delivery_id`,
`definition_hash`, `expected_revision` and `request_key`. Both return only
the delivery ID, state `retry`, new revision and whether the original keyed
answer was replayed. In the browser, open the ambiguous AS2 delivery in
Outbound dispatch approvals and review the contracted replay decision. Its
confirmation uses the same HTTPS command. These controls only queue the
replay; they do not contact the receiver. The server refuses a missing or
expired contract, an unsupported uncertain outcome, a second replay, stale
revision, changed key meaning or lost authority.

Supply the same tenant, partner and credential arguments as for the
approval. Run `delivery-work` with the original delivery ID and custody
settings. The worker verifies current authority and source release, opens
the original sealed envelope and commits a fresh fenced POST intent before
sending. PostgreSQL enforces the cutoff during authorization and before
publication. The exact positive MDN and retained capture settle the same
delivery. If the second reply is lost or a queued replay expires, the
delivery remains ambiguous for reconciliation. Authenticated negative
receipts retain their original evidence and are ineligible for this retry.

## Plan a receipt signer rollover on the sending side

Agree on the peer's successor signing certificate and the overlap time
before approving a delivery that may wait for a receipt across the change.
Keep the original receipt certificate and pin in the existing fields. Add
`receipt_signer_rollover` under `as2` when creating the draft.

- `successor_certificate_reference` is the absolute protected path to the DER leaf.
- `successor_certificate_sha256` is the SHA-256 of the successor's DER bytes.
- `accept_from` is the first time the successor can verify a receipt.
- `previous_verify_until` is the time the original leaf stops authorizing new receipts.

Use RFC 3339 UTC times with a `Z` suffix and whole seconds. The successor
start can equal the original cutoff for a switch without overlap. The
review shows both pins, both times and a digest of the successor reference.
The plan is part of the immutable delivery. The original Message-ID,
encrypted bytes, route, and reply correlation stay fixed. New deliveries
after the switch can pin the successor directly.

For inline receipts and separate HTTPS callbacks, PostgreSQL time decides
which certificate can verify the reply. During overlap, the verifier can
try each of the two configured leaves against the same original Message-ID
and MIME digest. A successful capture stores the actual signer and verified
time. A historical export uses that stored certificate and time. An exact
committed callback can still replay after its certificate file is removed.
A newly seen reply signed with an expired predecessor remains unconfirmed,
even if its HTTP Date falls within the overlap.
[F604](../qualification/evidence/F604-as2-stock-successor-mdn-retry.json)
observes one stock positive MDN signed under a preapproved successor pin,
followed by an automatic retry after a lost HTTP 204. The stock peer's
signing key was installed in its active database-backed keystore by a
task-owned setup class; this does not establish its GUI onboarding flow
or a completed operational key rotation.
[F611](../qualification/evidence/F611-as2-stock-expired-receipt-signer.json)
checks the other side of that rule with a stock positive MDN whose primary
signature and MIC verify independently. After the immutable delivery's
primary cutoff, freightctl returns HTTP 422, keeps the delivery ambiguous
and refuses receipt export. The stock peer retains its file in pending;
this does not prove a completed key rotation or downstream acceptance.
[RFC 4130 section 8](https://www.rfc-editor.org/rfc/rfc4130.html#section-8)

## Recover the original signed receipt

For verified replies, freightctl seals a MIME capture in custody. It
preserves the HTTP body byte for byte and writes the received Content-Type
value as the MIME header. PostgreSQL commits the capture digest, peer
certificate, verification time and exact delivery transition together.
If the capture cannot be retained, delivery stays ambiguous. If the file
seals before a failed database commit, custody reconciliation reports it
as unreferenced for review.

```sh
freightctl as2-mdn-export \
  --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/sender.token \
  --storage .private/custody --delivery-id "$delivery_id" \
  --definition-hash "$delivery_sha256" --expected-revision "$delivery_revision" \
  --output .private/recovered-mdn.mime
```

Use the current revision from `delivery-status`. To move every signed
MDN with an exit instead of one at a time, `estate-receipts-export
--storage` files each one beside its delivery's receipt ([export delivery
receipts with the estate](../file-bundle.md#export-delivery-receipts-with-the-estate)).
The sender needs current
source access, original authority and release. The export checks the
stored capture's length and digest, verifies the signature at its
original verification time with the retained pinned certificate, and
matches the result to the journal. It writes a new owner-read-only file
in a private directory and records the export in the journal. The JSON
on standard output carries receipt metadata and the capture digest. This
operation opens no connection to the peer. Schema-70 receipts keep the
metadata observed at delivery time and have no retained MIME file.

## Receive a separate signed receipt after an ambiguous delivery

`serve-as2-mdn` opens `POST /as2/mdn` over TLS 1.3 on numeric loopback.
Start it with the original delivery owner's credential, exact delivery ID
and definition hash from `delivery-status`, and the same custody directory.

```sh
freightctl serve-as2-mdn --listen 127.0.0.1:28455 \
  --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/sender.token \
  --storage .private/custody --delivery-id "$delivery_id" \
  --definition-hash "$delivery_sha256" \
  --cert .private/localhost.crt --key .private/localhost.key
```

The peer sends the signed MIME receipt as a separate HTTPS POST with the
AS2 party names reversed, its own receipt Message-ID and an HTTP Date.
The signed report must match the original Message-ID, final recipient and
receipt certificate pinned in the delivery definition. A positive
`processed` report also requires the SHA-256 MIC of the original signed
MIME entity. Signed warnings, processing errors and failures may omit
the MIC. When they include one, it must match. The listener checks current
source release, execution authority and dispatch approval before acceptance.

The listener returns HTTP 204 after PostgreSQL commits the receipt capture
and journal revision. A positive receipt advances the delivery to
`succeeded`. A warning, processing error or failure keeps it `ambiguous`
with the signed disposition recorded at the original fence. A repeat with
the same AS2 party names, receipt Message-ID, MIME framing and exact signed
capture returns HTTP 204 after checking the stored capture. The HTTP Date
must still be a valid AS2 date, but it may change when a peer retries the
same signed receipt. New captures use a versioned callback request hash
that excludes only this unsigned Date; earlier captures retain their exact
original hash on replay. A changed receipt identity or capture returns
HTTP 409. An invalid
signature, original Message-ID or MIC returns HTTP 422. Each request has a
128 KiB body limit and the listener handles up to two in-flight callbacks.
Use `as2-mdn-export` to recover the original signed MIME after either
receipt transport.

The stock Mendelson b69 negative callback in
[F594](../qualification/evidence/F594-as2-stock-negative-mdn-refusal.json)
contained bare line feeds in the human text of its signed error report. The
default `as2-signed-disposition-sha256-v1` receipt profile checks the exact
transmitted report and returns HTTP 422 for this peer output. For a trading
partner with this verified behavior, select
`"receipt_profile":"as2-signed-disposition-canonical-crlf-v1"` in the AS2
delivery draft alongside `receipt_delivery_option`. The resulting
`freightctl-as2-https-async-mdn-canonical-crlf-v1` definition is immutable
and travels through the independent dispatch review. It permits bare LF only
inside the first `text/plain` body of a signed `multipart/report`; headers,
boundaries and the machine disposition must already use CRLF. Freightctl
verifies the complete canonical report with the pinned CMS signer, parses
that same verified report, and permits normalization only for negative
dispositions. It retains and exports the original callback bytes, with the
canonical signed report digest and selected profile in the receipt. A
positive receipt with changed line endings still fails. A verified negative
outcome remains ambiguous and cannot authorize a resend or file acceptance.
[F595](../qualification/evidence/F595-as2-stock-negative-mdn-canonical.json)
records the stock replay and the exact-profile refusal.
[F596](../qualification/evidence/F596-as2-stock-negative-mdn-retry.json)
records a stock automatic retry after the callback's HTTP 204 reply was lost.
The stock peer resent the same signed MIME and receipt Message-ID with a new
HTTP Date. Freightctl acknowledged the retained capture with HTTP 204,
without another artifact POST or journal transition.
[F597](../qualification/evidence/F597-as2-stock-positive-mdn-retry.json)
observes the same automatic retry for a positive signed MDN: the stock peer
received the second HTTP 204, while the delivery reached `succeeded` only
once with a matched MIC and one artifact send. The receipt still does not
prove downstream business acceptance or durable custody.
[F598](../qualification/evidence/F598-as2-stock-positive-mdn-listener-restart.json)
repeats the positive stock retry after the callback listener process is
restarted. The new process reads the committed PostgreSQL capture and
acknowledges the retry without changing the delivery revision.
[F599](../qualification/evidence/F599-as2-stock-positive-mdn-two-retries.json)
observes two lost HTTP replies and two stock retries of the same positive
signed receipt, with a listener restart between the first and second posts.
All three freightctl acknowledgments were 204 and only the first callback
advanced the delivery.
[F607](../qualification/evidence/F607-as2-stock-mdn-postgresql-restart.json)
repeats one successor-signed stock MDN after the first 204 is lost and the
PostgreSQL server restarts on a persistent volume. Fresh status reads before
and after restart show the same succeeded revision, attempt, fence and signed
observation. Stock's automatic retry receives 204 without a second transition;
the signed bytes and receipt Message-ID stay fixed while HTTP Date changes.
The callback listener stayed running, so a combined listener and database
restart still needs its own proof.
[F609](../qualification/evidence/F609-as2-stock-mdn-postgresql-crash-recovery.json)
uses SIGKILL after the first signed receipt commit. PostgreSQL reports WAL
recovery from its retained volume, and a fresh freightctl read still finds
the same succeeded delivery. The stock retry receives 204 without a second
transition. The listener remains running during this database crash.

A callback during publication receives HTTP 503 and `Retry-After`. Wait
for the worker to settle or use `delivery-reconcile` after a lost worker's
lease expires. The listener can record one signed outcome for the previously
unconfirmed delivery. A positive outcome can settle it. A recorded outcome
retains the original wire attempt and its signed evidence. Callback sending
from freightctl's inbound receiver uses the job described below. [RFC 4130 section 7.2](https://www.rfc-editor.org/rfc/rfc4130.html#section-7.2)

## Receive directly into custody

`serve-as2` listens on a numeric loopback address over TLS 1.3. It serves
`POST /as2` for one explicitly configured trading pair and uses the same
PostgreSQL and storage as the ordinary custody service. The tenant, partner
and writer come from the listening process configuration. The request
selects the configured AS2 pair and authenticates the sender through the
exact pinned CMS signing certificate.

Prepare an owner-only JSON request for the listener with these fields.

- `schema_version` is `1`. `as2_from` and `as2_to` are the peer's sender ID
  and this receiver's ID. `directory` is the existing absolute virtual
  directory where the route account can write.
- Set `sender_certificate_reference`, `recipient_certificate_reference` and
  `receipt_certificate_reference` to the absolute protected DER certificate
  paths. Pin their exact bytes in `sender_certificate_sha256`,
  `recipient_certificate_sha256` and `receipt_certificate_sha256`.
- Set `recipient_key_reference` to the absolute protected PKCS#8 DER
  decryption key and `receipt_key_reference` to the separate MDN signing key.
- For a partner sending CMS EnvelopedData, set `envelope_profile` to
  `cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1`. The route then requires
  EnvelopedData with AES-256-CBC and RSA-OAEP with SHA-256. An
  omitted profile requires the existing GCM AuthEnvelopedData format. Keep
  separate listener configurations for partners using different formats.
- The `smime-type` label in `Content-Type` may be missing: RFC 8551 makes it
  optional and OpenSSL 3.0 leaves it off AES-GCM messages. The receiver then
  goes by the kind inside the envelope and answers `403` if it is not the
  agreed one. A label that names the other kind is refused with `400`.

A copied OpenAS2 4.16.0 sender partnership with `encrypt=aes256` and
`sign=SHA-256` emitted AES-256-CBC EnvelopedData, but its recipient key
transport was `rsaEncryption` (RSA PKCS#1 v1.5). The pinned freightctl
CBC route refused that captured wire before returning plaintext because
it requires RSA-OAEP with SHA-256. Stock OpenSSL independently decrypted
the wire and verified the signed file. Check the sender's actual CMS key
transport before choosing this route; the tested OpenAS2 setting does not
establish a compatible inbound exchange. This one wire capture did not
exercise the full TLS receive journey.
[F1030 capture and checks](../qualification/evidence/F1030-stock-openas2-sender-key-transport.json)

```sh
freightctl serve-as2 --listen 127.0.0.1:28454 \
  --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/as2-writer.token \
  --storage .private/custody --request-file .private/as2-receiver.json \
  --cert .private/receiver-tls.pem --key .private/receiver-tls.key
```

Use a root-scoped account with `write` so the configured directory controls
placement. The listener accepts the selected bounded envelope format
with a single signed binary MIME payload, a valid Date and Message-ID,
and a synchronous signed SHA-256 MDN request. It verifies the inner sender
signature before reading the payload for acceptance. CBC padding alone cannot
prove who sent a message. Up to 32 messages may be on their way at once, a
quarter of them from one address; each holds only the memory of the bytes
that have arrived, and two at a time are checked and stored. So a sender
that is slow or stops half way keeps nobody else waiting. One more than fits
gets `503` with `Retry-After`. The configured file and storage limits apply.
The route fixes the filename to `as2-in-<message-binding-hash>.bin` and sets
mode 0600. The peer cannot select a path.

The sender's MIC covers the original signed MIME entity, including its
headers. The custody file contains the exact binary body. When intake checks
apply, the normal policy holds the file and publication waits for release.
The signed response records durable custody and reports a hold when one
applies. Business acceptance stays unknown.

The receiver persists the signed response body together with file
acceptance, its request binding and the journal events. An exact retry
recovers the same response body, Message-ID, Date and media type. A retry
still verifies the incoming envelope and checks current writer authority.
The stored reply can be returned while the original MDN signing key is
unavailable. Reusing a Message-ID with changed request fields or giving
the same ciphertext a different Message-ID is refused. An unconfirmed
commit can leave an unreferenced sealed object for custody reconciliation.
[RFC 4130, section 5.5](https://www.rfc-editor.org/rfc/rfc4130.html#section-5.5)

The stock Mendelson b69 sender creates a new HTTP `Date` for each upload, so
its default resend is a changed request and receives HTTP 409. In the
[F592](../qualification/evidence/F592-as2-stock-exact-sync-retry.json)
journey, the stock uploader's per-send header setting kept Date fixed for
one immutable AS2 message and its retry. After a lost reply and receiver
restart, the stock sender received the original signed MDN; PostgreSQL kept
one file and receipt. Do not keep a frozen Date in a partner-wide setting:
new messages need their own Date and review. This proof does not establish
default stock retry compatibility or receiver business processing.

When the pinned sender's signature verifies and the signed MIME entity
uses an unsupported payload format, the synchronous receiver returns a
signed `processed/error: unexpected-processing-error` MDN. The report
includes the original Message-ID and the SHA-256 MIC of the authenticated
MIME entity. PostgreSQL records the rejection and its sealed receipt
without creating a file or namespace revision. HTTP 200 carries the signed
disposition. An exact request replay recovers the same signed rejection
while current writer authority remains valid. A changed request or
re-labelled ciphertext conflicts with the recorded outcome. [RFC 4130 section 7.3.1](https://www.rfc-editor.org/rfc/rfc4130.html#section-7.3.1)

## Send the inbound message's signed receipt on a separate connection

Add an `async_receipt` object to the receiving route's protected JSON file.
Use the receiving account's `write` and `deliver` permissions at root.
The same account runs the callback job. The configured URL fixes what value
the peer may supply as `Receipt-Delivery-Option`. The configured address and
pinned TLS identity fix where the worker may connect. These inputs describe
one approved receipt destination for this sender. For example, a local
trading partner could use this configuration.

```json
{
  "async_receipt": {
    "url": "https://127.0.0.1:28455/as2/mdn",
    "address": "127.0.0.1:28455",
    "server_name": "127.0.0.1",
    "ca_reference": "/srv/freightctl/private/callback-ca.pem",
    "ca_sha256": "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
  }
}
```

Use the SHA-256 digest of the exact PEM trust bundle. The port must
match the URL, and `server_name` must match its hostname. A request with a
different callback URL is rejected before custody. A request with the header
omitted uses the synchronous role.

The callback path is exactly `/as2/mdn` or the stock Mendelson receiver path
`/as2/HttpReceiver`. Put the chosen full URL in `url`; the worker posts to
that same path through the configured address and pinned TLS identity.
No other path, redirect, hostname change or cleartext downgrade is accepted.

Freightctl commits the verified inbound file and callback intent before
returning an empty HTTP 202. It marks the job `ready` after flushing that
response. If acknowledgment cannot be confirmed locally, the job remains
`awaiting_ack`. The sender can repeat the exact original POST to confirm it.
Freightctl uses the existing file and job on replay. Each receiving account
can have up to 256 active callback jobs within a partner.

Use the file UUID from the accepted namespace entry or the held file's
intake check. To select a job by the sender's original Message-ID, use
`--as2-message-id` in place of `--file-id`. A rejection uses the Message-ID
selector and reports its own `rejection_id`. The job commands use the same
scope, AS2 party names, protected configuration and storage as `serve-as2`.

```sh
freightctl as2-inbound-mdn-work \
  --tenant "$tenant_id" --partner "$partner_id" \
  --dsn-file .private/pg-runtime.dsn --token-file .private/as2-writer.token \
  --storage .private/custody --request-file .private/as2-receiver.json \
  --file-id "$file_id"
```

The worker verifies the original custody bytes for an accepted file and signs
the exact original Message-ID and signed MIME digest. If the sender was
authenticated but the MIME payload format is unsupported, the receiver
commits a rejection and callback job before the empty HTTP 202. The worker
then signs the recorded `processed/error: unexpected-processing-error`
outcome and the authenticated MIME digest. The rejected message has no
file in custody.

The stock Mendelson b69 negative-MDN journey is recorded in
[F590](../qualification/evidence/F590-as2-stock-negative-async-mdn.json).
Mendelson parses and verifies the signed processing error but skips its MIC
comparison when the disposition failed. The recorded MIC was independently
checked against the exact authenticated MIME entity; the callback still
acknowledged one durable rejection and no file.

For either outcome the worker seals the receipt and commits its publication
lease before connecting to the pinned HTTPS endpoint. The callback carries
the signed receipt, its own Message-ID and Date. A missing signing key or
unverified TLS trust bundle before publication leaves the job ready. A bare
HTTP 200, 202 or 204 acknowledges callback transport. A redirect, lost
response or expired publication lease leaves the job ambiguous. Invoking
work again on a terminal job returns its recorded state without another POST.

The stock response-loss journey in
[F591](../qualification/evidence/F591-as2-stock-callback-response-loss.json)
shows why: Mendelson verified one receipt, but the sender could not observe
the HTTPS reply, so another POST would risk duplicating the receipt.

Use `as2-inbound-mdn-status` to read the state and revision. An operator can
cancel a job before publication with `as2-inbound-mdn-cancel` and
`--expected-revision`. Cancellation preserves the accepted file and releases
the queue slot. [RFC 4130 section 7.2](https://www.rfc-editor.org/rfc/rfc4130.html#section-7.2)

## Rotate the receiver's receipt-signing certificate

Set the new receipt certificate, private key reference and certificate
SHA-256 pin as the primary receipt signer in the protected configuration.
For a planned overlap, add one `previous_receipt_signer` with the previous
`certificate_reference`, `key_reference`, `certificate_sha256` and an
absolute UTC `sign_until` in RFC 3339 form. Stop processes using the old
settings before loading the updated configuration.

New messages pin the primary certificate. A queued job keeps the exact pin
recorded on admission. It may sign with the configured predecessor before
`sign_until`. Both certificate validity and the configured cutoff are
checked against PostgreSQL time. Without that signing authority, the job
stays ready and produces no callback. A receipt already sealed before
rotation can be replayed from an exact authenticated request while its
previous pin remains configured, even when the old private key is
unavailable. Removing the previous signer from configuration ends that
overlap for processes that load the new configuration. [RFC 4130 section 8](https://www.rfc-editor.org/rfc/rfc4130.html#section-8)

## Rotate the sender verification and recipient decryption certificates

Set the current sender certificate reference and SHA-256 pin, and the
current recipient certificate reference, private key reference and SHA-256
pin, in the protected receive configuration. To keep the former pair active
during a planned overlap, add `previous_message_certificates` with these
fields.

- `sender_certificate_reference` and `sender_certificate_sha256`
- `recipient_certificate_reference`, `recipient_key_reference` and `recipient_certificate_sha256`
- `receive_until` as an absolute RFC 3339 UTC time with a `Z` suffix and whole seconds

Each certificate pin is the SHA-256 of its DER bytes. If you rotate only one
certificate, carry the other certificate's reference and pin into the
previous pair. Stop receivers using the former configuration before loading
the new one, and remove `previous_message_certificates` when the overlap
ends. Coordinate the pair and cutoff with the trading partner.

The receiver opens the encrypted MIME and verifies its inner signature with
one complete configured pair. During the overlap, it tries the current pair
first and can try the former pair once. A message must satisfy both pins
within the same pair. The committed outcome records the pins that verified
the message. PostgreSQL time governs the former pair's cutoff. A request
authenticated before the cutoff must still pass the cutoff check when it
is about to be stored and before the transaction commits. Requests using
the former pair, including exact replays, lose receive authority at cutoff
or when the process loads a configuration without that pair. An already
admitted callback retains its recorded receipt-signing policy and requires
no sender verification or decryption key to dispatch its receipt.

Independent stock AS2 application qualification, other signed failure cases,
asynchronous retry interoperability, lifecycle controls for queued outbound
envelopes across sender and recipient key changes, coordinated live revocation
and larger streams remain required.
[AS2 acceptance contract](../qualification/protocol-profiles.json)
