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
  the exact numeric address and port, independent TLS name, canonical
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
file. This is the envelope to reuse with the original Message-ID and Date
after a future dispatch approval.

Approved HTTP dispatch, receiving into custody, durable sync and async
receipts, ambiguous send recovery, certificate rollover, large-file streaming
and stock AS2 application qualification remain required. The acceptance matrix
tracks the encryption suites needed by those peers.
[AS2 acceptance contract](../qualification/protocol-profiles.json)
