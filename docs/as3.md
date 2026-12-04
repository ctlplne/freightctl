# AS3 receiving

AS3 (RFC 4823) is EDI over FTP. It is the same sealed courier pouch as
[AS1](as1.md) and AS2: the trading partner signs a file, encrypts it to our
certificate, and uploads it to our FTP server. We may owe them a signed
receipt (MDN) that names the exact bytes we got.

freightctl receives AS3 on its [FTPS server](ftps.md). An AS3 route turns
one folder into a receiving point for one agreed partner. Think of a locked
night-deposit slot: the partner can drop sealed pouches through it, and can
pick up the stamped receipts we leave in their pigeonhole. Nothing else
goes in or out of that slot.

## Configuration

Start the server with a route file:

```bash
freightctl serve-ftps --request-file /etc/freightctl/as3.json
```

The file holds file references and SHA-256 pins, never key or certificate
values.

```json
{
  "schema_version": 1,
  "as3_routes": [
    {
      "name": "acme",
      "directory": "/inbound/acme",
      "sender": "ACME-EDI",
      "recipient": "freightctl-files",
      "sender_certificate_reference": "/etc/freightctl/as3/acme-signer.der",
      "sender_certificate_sha256": "<sha256 of that DER file>",
      "recipient_certificate_reference": "/etc/freightctl/as3/our-decrypt.der",
      "recipient_certificate_sha256": "<sha256 of that DER file>",
      "recipient_key_reference": "/etc/freightctl/as3/our-decrypt.pkcs8",
      "receipt_signer_certificate_reference": "/etc/freightctl/as3/our-receipt.der",
      "receipt_signer_certificate_sha256": "<sha256 of that DER file>",
      "receipt_signer_key_reference": "/etc/freightctl/as3/our-receipt.pkcs8"
    }
  ]
}
```

- `sender` and `recipient` are the AS3 names: the partner's `AS3-From` and
  our `AS3-To`. They are compared exactly, including letter case. freightctl
  accepts the unquoted form only: 1 to 128 printable characters with no
  spaces or quotes.
- Certificates are DER, and keys are unencrypted PKCS#8 DER. Each file must
  be owner-only (`0600`).
- `envelope_profile` defaults to AES-256-GCM (AuthEnvelopedData). Set it to
  `cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1` only if the partner can
  send nothing but AES-256-CBC (EnvelopedData).
- Route folders must not contain one another. Create the folder before
  starting the server.
- Give the partner an account confined to the route folder. It then sees
  that folder as `/`.

## What one upload goes through

The partner uploads one message per `STOR`, directly into the route folder,
in binary mode. freightctl holds the upload in memory (at most about 8 MiB)
and checks it while the upload is closing. Only a message that passes every
step is stored.

| Step | Check | Refusal |
|---|---|---|
| 1 | The session used AUTH TLS (RFC 4823 requires it). The upload is a fresh `STOR`: no `APPE` and no `REST` offset | `550` (permission) |
| 2 | Exactly one valid `Message-ID` | `550 … (as3_message_id)` |
| 3 | `AS3-From` and `AS3-To` match the route exactly. `AS3-Version`, if present, is `1.0` or `1.1` | `550 … (as3_sender)` / `(as3_recipient)` / `(as3_version)` |
| 4 | One valid `Date` | `550 … (as3_date)` |
| 5 | A receipt request has an `ftp://` or `ftps://` `Disposition-Notification-To` and asks only for a `pkcs7-signature` receipt over SHA-256 | `550 … (as3_receipt_request)` |
| 6 | The body is binary `application/pkcs7-mime` whose `smime-type` matches the agreed envelope (no base64) | `550 … (as3_format)` |
| 7 | Decrypt with the pinned recipient key. Verify the signature with the pinned partner certificate, over the exact signed MIME bytes | `550 … (as3_security)` |
| 8 | The signed content is one non-multipart file part, within the custody file limit | `550 … (as3_payload)` / `(as3_file_too_big)` |
| 9 | File the payload, the record and (if requested) the signed receipt, then `ready.json` | `451 … (as3_acceptance_unavailable)` |

Only after step 9 does the partner get `226`. Unreadable certificate or key
files answer `451 … (as3_material_unavailable)`, so the partner's system
retries later. Every refusal leaves nothing behind.

The route folder is protected on the FTPS interface. A partner cannot
overwrite or add a file next to a receipt, and cannot create, rename or
remove anything there. That prevents a forged record or receipt from sitting
beside real ones.

## What lands in custody

One folder per message, `as3-<first 24 hex of sha256(route + "\n" +
Message-ID)>`, inside the route folder:

- the file, under the name from `Content-Disposition` or `Content-Type`
  (`as3-payload.bin` if that name is unsafe);
- `as3-receipt.json`, the verification record;
- `as3-mdn.mime`, the signed receipt (only when the partner asked for one);
- `ready.json`, the manifest with every file's size and SHA-256.

The name the partner uploaded under is not kept. The message folder is what
counts.

The record binds:

- the route, the Message-ID and both AS3 names;
- the receipt address the partner gave;
- the SHA-256 of the envelope, of the signed MIME entity and of the payload;
- both certificate pins;
- the receipt's SHA-256.

It also says `receipt_transmission: "fetched by the partner from the route
folder"` and `business_acceptance: "unknown"`.

## The receipt

RFC 4823 lets the original sender collect the MDN. freightctl pins that
pull mapping: the receipt stays in the message folder, and the partner
downloads `as3-<hash>/as3-mdn.mime` over the same FTPS account. freightctl
records the partner's `ftp://` receipt address but never dials it.

The receipt is an AS3 message:

- `AS3-From` is our name and `AS3-To` is the partner's.
- Its `Date` repeats the acknowledged message's date.
- It carries a standard signed `multipart/report` whose
  `Received-Content-MIC` is the SHA-256 of the exact signed MIME entity, with
  disposition `processed`.

It means only that freightctl holds the verified bytes. It does not mean the
EDI was translated or accepted by the business.

## Resends

A partner resends when it loses the `226`, possibly under another file name.
The receipt is built deterministically: its MIME boundaries and Message-ID
come from the message identity, and its signature carries no signing time.
A resend of the same message therefore rebuilds the same file, record and
receipt bytes, and replays the stored revisions. A different message that
reuses the Message-ID is refused with `550 … (as3_message_id_conflict)`.

## Proof

`TestNativeAS3FTPSReceive` (tags `integration cmspeer`) starts the real
`freightctl serve-ftps` process against real PostgreSQL and custody storage:

- OpenSSL plays the partner's AS3 system: it signs the file part and
  encrypts it as binary DER.
- The partner's FTP client logs in over AUTH TLS with an account confined
  to the route folder.
- OpenSSL then verifies the receipt the partner downloaded, using only our
  receipt certificate, and refuses it under a stranger's certificate.

The FTP client is stock curl built on OpenSSL. On Linux CI the step sets
`FREIGHTCTL_AS3_REQUIRE_STOCK_CURL=1`, so nothing else can stand in. The
curl shipped with macOS cannot resume the TLS session on data connections,
which freightctl requires. To use stock curl on a Mac, put Homebrew's curl
first on `PATH`:

```bash
PATH=/opt/homebrew/opt/curl/bin:$PATH FREIGHTCTL_AS3_REQUIRE_STOCK_CURL=1 sh scripts/go.sh test -race -tags 'integration cmspeer' -run TestNativeAS3FTPSReceive ./cmd/freightctl/
```

Without the variable and an OpenSSL curl, the test falls back to Python's
standard `ftplib` with only that session reuse added, and logs that it is a
stand-in.

The journey covers:

1. an accepted message with a receipt, the exact payload and record;
2. the partner fetching the receipt, and OpenSSL verifying it;
3. a byte-identical replayed receipt on resend under another name, and
   refusal of a different message that reuses the Message-ID;
4. a message without a receipt request;
5. twelve refusals that leave nothing behind, each naming its reason;
6. seven writes into the route folder that are refused: append, overwrite,
   added file, folder creation, rename, delete and folder removal;
7. unreadable key material answering `451`, then the same upload succeeding.

## Limits

- Receiving only. freightctl does not send AS3 yet: that needs an
  independent stock FTP server as the partner, which this machine lacks.
- The receipt is collected by the partner (pull). freightctl does not
  upload it to the partner's `ftp://` address.
- One trading partner per route. One file per message, and the whole
  message (at most about 8 MiB) is held in memory while it is checked.
- SHA-256 receipts only. Unsigned, SHA-1 and MD5 receipt requests are
  refused, although RFC 4823 lists SHA-1 and MD5.
- Compressed AS3 1.1 content is refused as a payload error.
- The route folder is protected on FTPS only. Do not give the partner's
  account SFTP, WebDAV or API access to the same folder.
- A session's view of the route is fixed at login. Change account roots
  between sessions, not during one.
- No certificate rollover window yet. Replace the files and pins together.
