# S3-compatible delivery

Many partners take files into object storage instead of a folder: Amazon S3,
or S3-compatible services such as MinIO or Ceph. An S3 delivery uploads one
accepted file as one object into a bucket that the receiver's operator runs,
under the part of the bucket (the prefix) the operator granted to freightctl.

Think of a self-storage locker that you fill box by box. The boxes stay in
the back room, invisible to everyone, until you sign the "move in" form. The
form is accepted only if the locker is still empty. If you are interrupted,
you come back later and keep every box the warehouse already has, after
checking each one by its fingerprint. If you never got the stamped form back,
you do not fill a second locker. You go and look inside the one you named.

To send every file of a kind there, or one every night, put the same `s3`
object under `send` of a registered connection. A [workflow](workflows.md) uses it
in steps of the kind `s3.deliver`, by hand or from a
[schedule](scheduled-workflows.md).

## The definition

A delivery request names the service, how to trust it, which access key to
use, the bucket and prefix, and the receiver's written promise. It never
contains the secret key itself.

```json
{
  "file_id": "<accepted file>",
  "filename": "invoices.csv",
  "s3": {
    "destination": {
      "address": "s3.partner.example:9000",
      "server_name": "s3.partner.example",
      "ca_reference": "/etc/freightctl/partner-s3-ca.pem",
      "ca_sha256": "<sha256 of that CA file>",
      "region": "us-east-1",
      "bucket": "partner-inbound",
      "access_key_id": "freightctl-acme",
      "secret_key_reference": "/etc/freightctl/partner-s3.secret",
      "secret_key_sha256": "<sha256 of that secret file>"
    },
    "prefix": "acme/invoices",
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the receiver's written contract>",
      "visibility": "complete-multipart-upload",
      "overwrite": "if-none-match",
      "duplicates": "key-names-delivery-id",
      "receipt": "metadata-and-full-readback"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`.

The object key is `<prefix>/<delivery id>-<filename>`, for example
`acme/invoices/<delivery id>-invoices.csv`. Each delivery therefore names a
key of its own. The definition is checked twice, in Go and again in
PostgreSQL. Both refuse:

- an address that is no IP address or DNS name with a port (`server_name` is
  what the certificate must name);
- bucket names that are not plain lower-case DNS labels, or look like an IP
  address;
- prefixes with empty, `.` or `..` segments, a leading `/`, or characters
  outside `A-Z a-z 0-9 . _ -`;
- relative or unclean references, and an unpinned CA or secret key;
- any weaker receiver contract;
- a directory, SSH, FTPS, WebDAV, AS2, JetStream, AS1, AS3, workflow or
  encryption field mixed in.

## How freightctl talks to the service

- **Requests.** Path-style requests (`/<bucket>/<key>`) to `address`, for
  example `s3.eu-west-1.amazonaws.com:443`, with `server_name` sent as SNI. The
  operator's [network rules](networks.md) decide whether it may be reached.
- **TLS.** TLS 1.3 only, trusting only the CA file whose SHA-256 is pinned,
  never the system roots.
- **Connections.** HTTP/1.1 with one request per connection, so a broken
  connection never carries a second request.
- **Signing.** AWS Signature Version 4. Every request signs the SHA-256 of its
  body (`x-amz-content-sha256`), so a changed body is refused by the service.
  The signer is checked against AWS's published examples.
- **Parts.** Files are uploaded in 8 MiB parts, at most 10,000. Each part
  carries `x-amz-checksum-sha256`, and the service must echo exactly that
  value back. The echo is the service's proof that it hashed what it stored.
  A missing or different echo fails the part.
- **Errors.** An `<Error>` document fails the request even under status 200.
  Error codes are what tell "access denied" apart from "wrong secret".

## What one send does

| Step | What happens | If it fails |
|---|---|---|
| 1. Trust | Read the CA and secret files and compare each to its pin. | Blocked: `s3_trust_reference_changed` |
| 2. Look first | Read one byte of the key (a ranged GET). If an object is already there, read it back in full: one carrying this delivery's own metadata and exactly its bytes was completed by an earlier attempt whose record was lost (a database restored from a backup taken before the completion). Anything else was put by someone else. | Own object: succeeded, `reconciled: true`, nothing uploaded; anything else: blocked `s3_object_occupied`; refused rights: blocked `s3_access_denied` or `s3_credentials_refused`; otherwise retry `s3_receiver_unavailable` |
| 3. Parts | List unfinished uploads for exactly this key. If there is one, list its parts, and reuse a part only if its number, size and SHA-256 match the accepted file. Otherwise abort every unfinished upload for the key and start a new one, carrying `freightctl-delivery`, `freightctl-sha256` and `freightctl-size` metadata. Upload the missing parts. | Retry: `s3_parts_incomplete`. Parts are invisible, so nothing has been published yet. |
| 4. Promise | Commit `publishing` in PostgreSQL **before** the completion request. | — |
| 5. Complete | `CompleteMultipartUpload` with every part's ETag and SHA-256, and `If-None-Match: *`. The service refuses the completion if anything appeared at the key in the meantime. | Ambiguous: `s3_complete_refused_key_exists` or `s3_complete_outcome_uncertain` |
| 6. Confirm | `HEAD` the key: the ETag, length and metadata must name this delivery and the accepted SHA-256. Then `GET` it with `If-Match: <that ETag>`, check the metadata again, and hash every byte. | Ambiguous: `s3_readback_uncertain` |

Once step 4 has committed, every failure is **ambiguous**. freightctl never
completes or uploads again on its own, because the object may already exist.

Two details matter in step 6:

- An ETag is a fingerprint of the bytes and the part layout. It is not a name
  for one stored object: the same bytes uploaded again the same way get the
  same ETag. So the read-back also requires this delivery's metadata on the
  `GET` reply itself. The journey found this: an identical object swapped in
  between the `HEAD` and the `GET` passed `If-Match` and was briefly claimed,
  until the `GET` metadata check was added.
- The ETag returned by the completion must equal the one read back.

## Recovering a lost completion

`Reconcile` only reads: `HEAD` and `GET` of the exact key, with the same
checks as step 6. No upload, completion or abort can be reached from it.

- If the object carries this delivery's metadata and exactly the accepted
  bytes, the delivery becomes `succeeded`. The receipt records
  `reconciled: true`, `complete_acknowledged: false` and `parts_reused: 0`,
  because a read cannot know those.
- Otherwise the delivery stays `ambiguous` and the observation is journaled.
  This includes an object with the same bytes that does not name this
  delivery.

## What the receipt claims

```json
{"code": "s3_object_integrity_observed", "protocol": "s3",
 "bucket": "partner-inbound", "key": "acme/invoices/<id>-invoices.csv",
 "etag": "\"<etag>-3\"", "version_id": "", "size_bytes": 20971520,
 "sha256": "<accepted sha256>", "parts": 3, "parts_reused": 1,
 "complete_acknowledged": true, "readback_matched": true,
 "reconciled": false, "business_acceptance": "unknown",
 "receiver_certificate_not_after": "2027-03-01T12:00:00Z"}
```

`receiver_certificate_not_after` is when the TLS certificate the endpoint
presented to the upload stops being valid, a UTC time to the second. It
feeds the
[partner certificate warning](receiver-certificates.md#warning-before-a-certificate-expires).
A receipt reconciled by reading the object back has none.

The receipt means the service stored exactly these bytes at this key. It does
not mean anyone processed them or the business accepted them. PostgreSQL
refuses a success receipt that:

- names another bucket, key, size or set of bytes, or the wrong part count;
- has no read-back;
- claims business acceptance;
- claims a completion acknowledgement or reused parts on a reconciled result.

## Review

When outbound dispatch needs an independent reviewer, the preview shows:

- the exact key, bucket, prefix and region;
- the server name and CA pin;
- hashes of the CA and secret key references.

It never shows a secret or a reference path. The browser view shows the same
and states that a lost completion stops automatic resend. PostgreSQL
recomputes the expected effect and refuses a review that differs from the
delivery.

## Receiver setup

Give freightctl its own access key, with a policy limited to the prefix:

- `s3:PutObject`, `s3:GetObject`, `s3:AbortMultipartUpload` and
  `s3:ListMultipartUploadParts` on `arn:aws:s3:::<bucket>/<prefix>/*`;
- `s3:ListBucketMultipartUploads` on the bucket;
- optionally `s3:ListBucket` on the bucket, conditioned on the prefix.

No delete permission is needed. The service must support conditional
completion (`If-None-Match: *` on `CompleteMultipartUpload`) and
`x-amz-checksum-sha256` on parts. Amazon S3 documents both; only MinIO is
exercised here.

## Proof

`TestS3DeliveryStockMinIOPrefixPolicyMultipartResumeAndLostCompletion` (tags
`integration s3peer`) runs against real PostgreSQL and a task-owned stock
MinIO server with TLS from an OpenSSL CA. The receiver operator's own `mc`
creates the bucket, the prefix-limited policy and the users, and reads back
what arrived. The journey covers:

1. a small delivery the operator reads back byte for byte;
2. a 20 MiB, three-part upload cut mid-part by a fault proxy, retried, and
   resumed with one part reused;
3. an unfinished upload with same-sized but different parts left at the
   key by someone else (aborted, none reused);
4. a lost completion reply, kept ambiguous, then reconciled read-only without
   any write;
5. an occupied key, and an object that appears between the probe and the
   completion (`If-None-Match` keeps it untouched);
6. the same bytes put at the key by someone else (never claimed, even by
   Reconcile), and the object swapped after completion or between `HEAD` and
   `GET` (ambiguous);
7. a prefix outside the policy (`s3_access_denied`), a wrong secret and an
   unknown access key (`s3_credentials_refused`);
8. a server certificate from another CA (retry) and a changed CA file
   (blocked);
9. unsafe definitions and invented receipts refused by PostgreSQL, forged
   success receipts refused on the ambiguous-to-succeeded path (an honest
   shape passes), and substituted bytes keeping the delivery ambiguous,
   including same-length bytes that copy this delivery's metadata.

Fourteen mutations were killed, one for each guard.

Unit tests cover the AWS signature examples, key and destination validation,
the checksum echo, the receipt and the definition refusals.

## Limits

- Delivery only. This is not an S3 storage backend for user folders and not
  an inbound collector from S3.
- Access key and secret key only: no session tokens, IAM roles or web
  identity.
- Path-style requests only: no virtual-hosted buckets, and no proxy.
- No server-side encryption settings (SSE-S3, SSE-KMS, SSE-C), object lock,
  tags or storage classes. A version id is recorded when the service returns
  one, but versioned buckets are not exercised.
- No recipient encryption with OpenPGP.
- Proven against stock MinIO only, not Amazon S3, Ceph or another service.
