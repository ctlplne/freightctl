# AS1 receiving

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
| 4 | The body is one base64 `application/pkcs7-mime` whose `smime-type` matches the agreed envelope | `550 5.6.0` |
| 5 | Decrypt with the pinned recipient key. Verify the signature with the pinned partner certificate, over the exact signed MIME bytes | `554 5.7.5` |
| 6 | The signed content is one non-multipart file part, within the custody file limit | `550 5.6.0` / `552` |
| 7 | Store the file, the record and (if requested) the signed receipt, then `ready.json` | `451` / `452` |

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

## Limits

- Receive only. freightctl does not yet mail the receipt back. The partner,
  or an operator, collects `as1-mdn.mime`. Sending AS1 is not implemented.
- One trading partner per route and one file per message.
- SHA-256 receipts only. Unsigned and SHA-1 receipt requests are refused.
- No certificate rollover window yet. Replace the files and pins together.
- The mail drop's message size limit applies, and the whole message is held
  in memory while it is checked.
