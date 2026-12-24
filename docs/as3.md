# AS3 receiving and sending

AS3 (RFC 4823) is EDI over FTP. It is the same sealed courier pouch as
[AS1](as1.md) and AS2: the trading partner signs a file, encrypts it to our
certificate, and uploads it to our FTP server. We may owe them a signed
receipt (MDN) that names the exact bytes we got.

freightctl receives AS3 on its [FTPS server](ftps.md) and [sends](#sending)
AS3 to a partner's FTPS server. An AS3 route turns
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
| 6 | The body is binary `application/pkcs7-mime` (no base64). Its `smime-type`, if present, matches the agreed envelope; it is optional, and step 7 opens only the agreed kind either way | `550 … (as3_format)` |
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

## Sending

A delivery with an `as3` block sends one accepted file to the partner as one
AS3 message. It is the same sealed pouch going the other way: we seal it with
our key, lock it with the partner's key, and drop it through the partner's
night-deposit slot with one FTPS upload. The server's `226` only says the
pouch landed in the slot. The delivery completes when the partner's signed
receipt, waiting in their pigeonhole, quotes the exact seal fingerprint.

```json
{
  "file_id": "<accepted file>",
  "filename": "invoice-850.x12",
  "as3": {
    "destination": {
      "address": "127.0.0.1:2121",
      "server_name": "ftp.partner.example",
      "mode": "explicit",
      "user": "freightctl-edi",
      "ca_reference": "/etc/freightctl/as3/partner-ftp-ca.pem",
      "ca_sha256": "<sha256 of that CA file>",
      "password_reference": "/etc/freightctl/as3/partner-ftp.password",
      "password_sha256": "<sha256 of that password file>"
    },
    "directory": "/inbox",
    "partner_route": "freightctl",
    "from": "freightctl-files",
    "to": "ACME-EDI",
    "signer_certificate_reference": "/etc/freightctl/as3/our-signer.der",
    "signer_certificate_sha256": "<sha256>",
    "signer_key_reference": "/etc/freightctl/as3/our-signer.pkcs8",
    "recipient_certificate_reference": "/etc/freightctl/as3/acme-decrypt.der",
    "recipient_certificate_sha256": "<sha256>",
    "receipt_signer_certificate_reference": "/etc/freightctl/as3/acme-receipt.der",
    "receipt_signer_certificate_sha256": "<sha256>",
    "envelope_profile": "",
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the partner's written contract>",
      "acceptance": "ftp-226-stored",
      "receipt": "signed-mdn-sha256-pull"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`. It is a
schema 7 delivery with the profile `freightctl-as3-ftps-signed-mdn-pull-v1`.

How the pieces fit together:

- `destination` is the same pinned FTPS destination as an ordinary
  [FTPS delivery](ftps.md): TLS 1.3, only the pinned CA, a password read
  from an owner-only file whose SHA-256 is pinned. The password file must
  hold the password alone, with no trailing newline. The address must be a
  loopback IP, like every FTPS destination today.
- `directory` is the partner's AS3 folder, as the partner's account sees it.
  `/` is allowed: an account confined to a freightctl AS3 route folder sees
  that folder as `/`.
- `from` is our AS3 name and `to` is the partner's. They are 1 to 128
  printable characters with no spaces or quotes, compared exactly.
- `partner_route` is the name the partner's system files our message
  under. With a freightctl partner it is the name of their AS3 route.
- The Message-ID is `<delivery id@freightctl.as3>`.
- When freightctl creates the delivery, it reads the file once and fixes the
  SHA-256 of the signed MIME entity. That hash is the MIC the receipt must
  quote.
- The file is at most 4 MiB: the file, its signed entity and the envelope
  are held in memory while one message is built.

Go and PostgreSQL both check every field. Both refuse non-loopback or
host-name addresses, relative or `..` references, unpinned material, names
outside the AS3 alphabet, folders under `.freightctl`, a weaker envelope or
contract, a pushed receipt, and any other protocol's fields mixed in.

The message is RFC 4823 shaped: `AS3-From`, `AS3-To`, `AS3-Version: 1.0`,
`Message-ID`, `Date`, a `Disposition-Notification-To` of the form
`ftp://<server_name>:<port><directory>` (or `ftps://` for implicit mode), a
request for a signed SHA-256 receipt, and the binary S/MIME envelope with no
base64.

| Step | What happens | If it fails |
|---|---|---|
| 1. Read | Rebuild the signed entity from the file. Its SHA-256 must equal the stored value. | Blocked |
| 2. Seal | Sign with our pinned key and encrypt to the partner's pinned certificate. Check the partner's receipt certificate pin. | Blocked |
| 3. Log in | Explicit or implicit TLS 1.3 that trusts only the pinned CA, then the pinned password. | Retry (`as3_receiver_unavailable`) |
| 4. Promise | Commit `publishing` (`as3_store_intent_committed`) in PostgreSQL **before** `STOR`. | — |
| 5. Upload | `STOR <directory>/<delivery id>.as3` from byte zero, in binary. | Ambiguous |
| 6. Look | After `226`, read `<directory>/as3-<hash>/as3-mdn.mime`. | Ambiguous (`as3_receipt_pending`) |

The receipt folder `as3-<hash>` is the first 24 hex characters of
`sha256(partner_route + "\n" + Message-ID)`, exactly the folder a freightctl
AS3 route files the message in. A freightctl partner writes its receipt
before it answers `226`, so step 6 usually completes the delivery at once.

After step 4, freightctl never resends on its own. A cut connection is
`as3_store_outcome_uncertain`, and a refusal from the server after the bytes
left (a full disk, a read-only folder) is `as3_message_refused_by_receiver`.
Both stay ambiguous for an operator, because the partner may already hold a
copy.

**Reconcile** only reads: it logs in again and fetches the receipt. The
delivery succeeds only if all of these hold:

- the receipt is signed by the pinned partner receipt certificate;
- its `AS3-From` is the partner's name and its `AS3-To` is ours;
- it names our Message-ID and the partner's AS3 name as final recipient;
- its disposition is `processed` with no error;
- its MIC equals the stored signed-entity hash.

Otherwise the delivery stays ambiguous. A missing receipt is not a failure:
the partner may not have processed the message yet.

The success receipt records the verified MDN (report and signature hashes,
the MIC, the signer pin), the receipt path and the SHA-256 of the exact
receipt bytes. It says the partner's durability and business acceptance are
`unknown`. When the receipt is read in the same session that stored the
message, it also records `receiver_certificate_not_after`: when the
partner's FTPS certificate stops being valid, a UTC time to the second, for
the [partner certificate warning](receiver-certificates.md#warning-before-a-certificate-expires).
A receipt collected by a later reconcile has none. PostgreSQL re-derives the
receipt path and refuses any other success receipt.

The browser review shows the exact upload path, the receipt path, the
Message-ID, both AS3 names, every pin and the never-resent rule before
anyone approves the delivery.

### Send proof

`TestAS3DeliveryStockPureFTPDPartnerPulledSignedReceipt` (tags
`integration as3peer`) runs against real PostgreSQL with independent review
for every delivery.

The partner is played by stock tools:

- its FTP server is stock pure-ftpd 1.0.54 with TLS 1.3, run as an ordinary
  user (`scripts/install-pureftpd-nonroot.sh` builds it from the pinned
  upstream release);
- its AS3 system is OpenSSL, which decrypts the uploaded message, verifies
  our signature with our certificate alone, and signs the receipt.

The journey covers:

1. a sent, opened and receipted message: reconcile without the receipt
   stays ambiguous, with it succeeds, and a repeat leaves it unchanged;
2. receipts that must not complete a delivery: signed by a stranger, a
   wrong MIC, an error disposition, the AS3 names not reversed, and another
   partner's name; then the genuine receipt completes it;
3. an upload cut by the server mid-`STOR`: ambiguous, a second Work is
   refused, and nothing more is written;
4. a read-only folder: the refusal is ambiguous and never retried;
5. a swapped signing key or receipt certificate, each blocked before
   contact, and a swapped CA, retried without upload;
6. PostgreSQL refusing weaker definitions and invented receipts, and the
   delivery guard refusing a forged success;
7. freightctl sending to freightctl: an in-process AS3 route receives the
   message, files it and its receipt in custody, and the sender completes
   on its first Work;
8. the FTP password never appearing in the partner's logs.

## Limits

- Receipts move by pull in both directions. freightctl never uploads a
  receipt to the partner's `ftp://` address, and does not accept a partner
  pushing one to ours. A partner that only pushes receipts cannot complete
  a sent delivery.
- Sending is to loopback FTPS destinations only, like every FTPS delivery
  today, and at most 4 MiB per file.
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
