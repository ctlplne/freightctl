# AS1 receiving and sending

AS1 (RFC 3335) is EDI by email. The trading partner signs a file, encrypts it
to our certificate and mails it. We may owe them a signed receipt, called an
MDN, that names the exact bytes we got.

Think of a locked courier pouch. Only our key opens it. Inside, the partner's
wax seal proves who packed it and that nobody changed the contents. Once the
contents are on our shelf, we write a stamped receipt that quotes the seal's
fingerprint, so the partner can prove which delivery we acknowledged.

freightctl receives AS1 on the [mail drop](mail-drop.md). An AS1 route
accepts only signed and encrypted mail from its one agreed partner. A normal
attachment is refused there.

## Configuration

Add an `as1` block to a mail drop route. It holds file references and SHA-256
pins, never key or certificate values.

```json
{
  "name": "edi",
  "directory": "/inbound/edi",
  "as1": {
    "sender": "edi@partner.example",
    "sender_certificate_reference": "/etc/freightctl/as1/partner-signer.der",
    "sender_certificate_sha256": "<sha256 of that DER file>",
    "recipient_certificate_reference": "/etc/freightctl/as1/our-decrypt.der",
    "recipient_certificate_sha256": "<sha256 of that DER file>",
    "recipient_key_reference": "/etc/freightctl/as1/our-decrypt.pkcs8",
    "receipt_signer_certificate_reference": "/etc/freightctl/as1/our-receipt.der",
    "receipt_signer_certificate_sha256": "<sha256 of that DER file>",
    "receipt_signer_key_reference": "/etc/freightctl/as1/our-receipt.pkcs8"
  }
}
```

Certificates are DER, and keys are unencrypted PKCS#8 DER. Each file must be
owner-only (`0600`). `envelope_profile` defaults to AES-256-GCM
(AuthEnvelopedData). Set it to
`cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1` only if the partner can
only send AES-256-CBC (EnvelopedData).

## What one message goes through

| Step | Check | Refusal |
|---|---|---|
| 1 | Exactly one valid `Message-ID` | `550 5.6.0` |
| 2 | `From` is the agreed partner address | `550 5.7.1` |
| 3 | A receipt request goes only to the partner address, and asks only for a `pkcs7-signature` receipt over SHA-256 | `550 5.7.1` |
| 4 | The body is one base64 `application/pkcs7-mime`. Its `smime-type`, if present, matches the agreed envelope | `550 5.6.0` |
| 5 | The envelope is the agreed kind. Decrypt with the pinned recipient key. Verify the signature with the pinned partner certificate, over the exact signed MIME bytes | `554 5.7.5` |
| 6 | The signed content is one non-multipart file part, within the custody file limit | `550 5.6.0` / `552` |
| 7 | Store the file, the record and (if requested) the signed receipt, then `ready.json` | `451` / `452` |

`smime-type` is a label on the outside of the message, like the word
"fragile" on a box. The standard (RFC 8551) makes it optional, and OpenSSL
3.0, which Ubuntu 24.04 ships, leaves it off AES-GCM messages. So a missing
label is fine: step 5 looks inside the box and opens only the agreed kind. A
label that says something else is refused at step 4.

Only after step 7 does the partner get `250 accepted verified AS1 message as
mail-…`. Certificate or key files that cannot be read answer `451 4.3.0`, so
the partner retries later.

## What lands in custody

One folder per message, `mail-<first 24 hex of sha256(route + "\n" +
Message-ID)>`:

- the file, under the name from `Content-Disposition` or `Content-Type`;
- `as1-receipt.json`, the verification record;
- `as1-mdn.mime`, the signed receipt (only when the partner asked for one);
- `ready.json`, the manifest with every file's size and SHA-256.

The record binds:

- the Message-ID and the partner;
- the SHA-256 of the envelope, of the signed MIME entity and of the payload;
- both certificate pins;
- the receipt's SHA-256.

It also says `receipt_transmission: "not sent by the mail drop"` and
`business_acceptance: "unknown"`.

The receipt is a standard signed `multipart/report`. Its
`Received-Content-MIC` is the SHA-256 of the exact signed MIME entity, and its
disposition is `processed`. It means only that freightctl holds the verified
bytes. It does not mean the EDI was translated or accepted by the business.

## Resends

A partner resends when it loses the 250. The receipt is built
deterministically: its MIME boundaries come from the message identity, and
its signature carries no signing time. A resend therefore rebuilds the same
file, record and receipt bytes, and replays the stored revisions. A different
message that reuses the Message-ID is refused with `554 5.6.0`.

## Proof

`TestNativeAS1MailDropReceive` (tags `integration cmspeer`) runs against real
PostgreSQL and custody storage:

- OpenSSL plays the partner: it signs the file part and encrypts it.
- Stock curl and Python `smtplib` send over implicit TLS.
- OpenSSL then verifies the kept receipt with only our receipt certificate,
  and refuses it under a stranger's certificate.

The journey covers:

1. an accepted message with a receipt, the exact payload and record;
2. a byte-identical replayed receipt on resend;
3. a message without a receipt request;
4. eight refusals that leave nothing behind: wrong `From`, receipt to
   another address, SHA-1 receipt, a stranger's signature, the wrong
   recipient certificate, one flipped ciphertext bit, CBC instead of GCM, and
   an ordinary attachment.

Ten mutations were killed, one per guard.

## Sending

A delivery with an `as1` block sends one accepted file to the partner as one
AS1 message. It is the same courier pouch in the other direction: we seal it
with our key, lock it with the partner's key, and hand it to the partner's
mail counter. The counter's "250, queued" is only a ticket stub. The delivery
completes when the partner's signed receipt comes back and quotes the exact
seal fingerprint.

```json
{
  "file_id": "<accepted file>",
  "filename": "invoice-850.x12",
  "as1": {
    "destination": {
      "address": "relay.corp.example:465",
      "server_name": "mx.partner.example",
      "ca_reference": "/etc/freightctl/as1/partner-mx-ca.pem",
      "ca_sha256": "<sha256 of that CA file>"
    },
    "from": "edi@files.example.net",
    "to": "as1@partner.example",
    "signer_certificate_reference": "/etc/freightctl/as1/our-signer.der",
    "signer_certificate_sha256": "<sha256>",
    "signer_key_reference": "/etc/freightctl/as1/our-signer.pkcs8",
    "recipient_certificate_reference": "/etc/freightctl/as1/partner-decrypt.der",
    "recipient_certificate_sha256": "<sha256>",
    "receipt_signer_certificate_reference": "/etc/freightctl/as1/partner-receipt.der",
    "receipt_signer_certificate_sha256": "<sha256>",
    "envelope_profile": "",
    "receipt_directory": "/inbound/edi",
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the partner's written contract>",
      "acceptance": "smtp-250-queued",
      "receipt": "signed-mdn-sha256"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`.

How the pieces fit together:

- The local part of `from` must be the name of an AS1 mail drop route. That
  route lists the partner's receipt certificate
  (`partner_receipt_certificate_reference` and its SHA-256).
- `receipt_directory` is that route's folder.
- The Message-ID is `<delivery id@from domain>`.
- When freightctl creates the delivery, it reads the file once and fixes the
  SHA-256 of the signed MIME entity. That hash is the MIC the receipt must
  quote.

Go and PostgreSQL both check every field. Both refuse:

- display names or lists in an address;
- an address that is no IP address or DNS name with a port;
- relative or `..` references;
- unpinned material;
- weaker envelopes or contracts;
- receipt folders under `.freightctl`;
- any other protocol's fields mixed in.

| Step | What happens | If it fails |
|---|---|---|
| 1. Read | Rebuild the signed entity from the file. Its SHA-256 must equal the stored value. | Blocked |
| 2. Seal | Sign with our pinned key and encrypt to the partner's pinned certificate. Check the partner's receipt certificate pin. | Blocked |
| 3. Connect | Implicit TLS 1.3 that trusts only the pinned CA, then EHLO. | Retry |
| 4. Envelope | `MAIL FROM`, `RCPT TO`, `DATA`. A refusal here means nothing was handed over. | Blocked (5xx) or retry (4xx) |
| 5. Promise | After the server's 354, commit `publishing` in PostgreSQL **before** the first message byte. | — |
| 6. Hand over | Send the message and the final dot. | Ambiguous |
| 7. Wait | A 250 means queued, not received: the delivery becomes `ambiguous` (`as1_receipt_pending`). | — |

After step 5, freightctl never resends on its own.

**Reconcile** only reads. It opens
`<receipt_directory>/mail-<hash>/as1-partner-mdn.mime`. The delivery succeeds
only if all of these hold:

- the receipt is signed by the pinned partner receipt certificate;
- it names our Message-ID and the partner mailbox;
- its disposition is `processed`;
- its MIC equals the stored signed-entity hash.

Otherwise the delivery stays ambiguous, and the observation is journaled.

The mail drop also checks the receipt's signature before filing it, so a
stranger cannot occupy the folder. A receipt for a Message-ID from another
domain is refused.

**Reconcile on arrival.** Add an `as1_reconcile` block to the mail drop
configuration, naming a delivery operator's credential by reference:

```json
"as1_reconcile": {
  "tenant_id": "<tenant UUID>",
  "partner_id": "<partner UUID>",
  "credential_reference": "/etc/freightctl/as1/delivery-operator.token"
}
```

The mail drop then runs the same read-only reconcile, as that operator, as
soon as it has filed a verified receipt. It is like the post room stamping
"delivered" on the shipping record the moment the signed receipt arrives,
instead of waiting for someone to check the pigeonholes. The receipt is
already on the shelf before this happens, so a failure changes nothing: the
log says `as1_reconcile` with outcome `unavailable`, and a later reconcile
completes the delivery. The partner's reply never shows a delivery's state,
because a receipt can name any of our Message-IDs.

The success receipt records the verified MDN: report and signature hashes,
the MIC and the signer pin. It says the partner's system's durability and
business acceptance are `unknown`. PostgreSQL refuses any other success
receipt.

### Send proof

`TestAS1DeliveryIndependentApprovalLostReplyAndSignedReceiptReconcile`
(tags `integration as1peer`) runs against real PostgreSQL with independent
review for every delivery.

The partner is played by stock tools:

- its mail server is nginx terminating TLS 1.3 in front of Python's standard
  `smtpd`;
- its AS1 system is OpenSSL, which decrypts the message, verifies our
  signature with our certificate alone, and signs the receipt;
- stock curl mails the receipt to freightctl's own AS1 route.

The journey covers:

1. a sent, opened and receipted message, completed by the receipt's arrival
   with no reconcile call; a later reconcile leaves it unchanged;
2. a lost 250 after the server kept the message. It stays ambiguous, a second
   Work is refused, and no second message is sent. The partner's receipt
   completes it.
3. receipts that must not complete a delivery:
   - signed by a stranger (refused at the mail drop);
   - for a foreign Message-ID (refused at the mail drop);
   - quoting the wrong MIC (filed, but reconcile refuses it);
   - reporting an error (filed, but reconcile refuses it);
4. a swapped CA, signing key or receipt certificate, each blocked before
   contact;
5. PostgreSQL refusing twelve weaker definitions and eight invented
   receipts, and the delivery guard refusing the same forgeries on the
   ambiguous-to-succeeded path while an honest shape passes.

Twelve mutations were killed. Removing the PostgreSQL intent-code check on
its own survives, because Go always writes the right code. A mutant where Go
writes the wrong code is refused by that check.

## Limits

- freightctl does not mail our receipt for an inbound message back. The
  partner, or an operator, collects `as1-mdn.mime`.
- Sending uses implicit TLS (port 465 style) only: no STARTTLS and no SMTP
  AUTH. Files are limited to 4 MiB. Without `as1_reconcile`, an operator or
  scheduler runs reconcile.
- The send journey needs Python 3.9's `smtpd`, which newer Pythons removed,
  so it is not yet part of CI.
- One trading partner per route and one file per message.
- SHA-256 receipts only. Unsigned and SHA-1 receipt requests are refused.
- Compressed signed content (`smime-type=compressed-data`) is refused, not
  filed.
- No certificate rollover window yet. Replace the files and pins together.
- The mail drop's message size limit applies, and the whole message is held
  in memory while it is checked.
