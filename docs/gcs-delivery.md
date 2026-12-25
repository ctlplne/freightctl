# Google Cloud Storage delivery

Some partners take files into a Google Cloud Storage bucket instead of a
folder. A Cloud Storage delivery uploads one accepted file as one object
into a bucket that the receiver's operator runs, under the name prefix the
operator agreed with you.

Think of a numbered claim ticket at a parcel desk. You ask for a ticket
and write on it: the parcel's name, its fingerprint (MD5 and CRC32C), and
"only if this shelf slot is empty". You hand over the parcel in pieces
against the ticket; the pieces wait in the back room where nobody sees
them. When the last piece arrives, the desk checks the whole parcel against
the fingerprint on the ticket and checks that the slot is still empty. Only
then does the parcel go on the shelf. Nobody else holds your ticket number,
so nobody else can slip a piece into your parcel. Afterwards you look at the
shelf and check every byte of exactly the parcel you placed.

To send every file of a kind there, or one every night, put the same `gcs`
object under `send` of a registered connection. A [workflow](workflows.md) uses it
in steps of the kind `gcs.deliver`, by hand or from a
[schedule](scheduled-workflows.md).

## The definition

A delivery request names the service, how to trust it, which service
account to sign as, the bucket and prefix, and the receiver's written
promise. It never contains the key itself.

```json
{
  "file_id": "<accepted file>",
  "filename": "invoices.csv",
  "gcs": {
    "destination": {
      "address": "storage.googleapis.com:443",
      "server_name": "storage.googleapis.com",
      "ca_reference": "/etc/freightctl/gcs-ca.pem",
      "ca_sha256": "<sha256 of that CA file>",
      "bucket": "acme-partner-inbound",
      "service_account": "freightctl-sender@partner-project.iam.gserviceaccount.com",
      "key_reference": "/etc/freightctl/partner-gcs-key.json",
      "key_sha256": "<sha256 of that key file>"
    },
    "prefix": "acme/invoices",
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the receiver's written contract>",
      "visibility": "resumable-finalize",
      "overwrite": "if-generation-match-0",
      "duplicates": "object-names-delivery-id",
      "receipt": "generation-and-full-readback"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`.

The key file is the JSON key Google issues for a service account
(`"type": "service_account"`). Its `client_email` must be exactly
`service_account`, its `private_key_id` 40 hex characters, and its key RSA
with at least 2048 bits. Any other key file is refused before connecting.

The object name is `<prefix>/<delivery id>-<filename>`, so each delivery
names an object of its own. The definition is checked twice, in Go and again
in PostgreSQL. Both refuse:

- an address that is no IP address or DNS name with a port, and an IP address
  as `server_name`;
- bucket names outside Cloud Storage's rules (3–63 characters of lower-case
  letters, digits, `.`, `_` and `-`, no `..`), names shaped like an IP
  address, and names that start with `goog` or contain `google`;
- an account that is not `<name>@<project>.iam.gserviceaccount.com`;
- prefixes with empty, `.` or `..` segments, a leading `/`, or characters
  outside `A-Z a-z 0-9 . _ -`;
- relative or unclean references, and an unpinned CA or key;
- any weaker receiver contract;
- any directory, SSH, FTPS, WebDAV, AS2, JetStream, AS1, AS3, S3, Azure Blob,
  workflow or encryption field.

## How freightctl talks to the service

- **Requests.** The JSON API (`/storage/v1/...` and
  `/upload/storage/v1/...`) sent to `address`, usually
  `storage.googleapis.com:443`, with `server_name` as SNI and `Host`. The
  operator's [network rules](networks.md) decide whether it may be reached.
- **TLS.** TLS 1.3 only, trusting only the CA file whose SHA-256 is pinned,
  never the system roots.
- **Connections.** HTTP/1.1 with one request per connection, so a broken
  connection never carries a second request.
- **Authority.** Every request carries a fresh self-signed JWT: RS256,
  signed with the service account key, `iss` and `sub` the account, `aud`
  `https://storage.googleapis.com/`, valid for one hour. This is Google's
  documented self-signed JWT for service accounts; no token endpoint is
  called and the key never leaves the host. The key is read from its
  reference for each attempt and dropped when the attempt ends.
- **The upload session.** Opening a resumable upload returns a session URL.
  Whoever holds that URL can add bytes to the upload, so it is a
  capability. freightctl accepts it only for the pinned service and this
  bucket, with one `upload_id` and no other parameters. Requests to it
  still go to the pinned address. It is never stored, logged or put in an
  error.
- **Chunks.** Chunks are 8 MiB (a multiple of the 256 KiB the service
  requires). After each chunk but the last, the service must answer `308`
  with exactly `Range: bytes=0-<bytes sent so far - 1>`. Any other answer
  fails the upload.
- **Errors.** The HTTP status decides what a refusal means.

| Service answer | Meaning | Outcome |
|---|---|---|
| `401` | the JWT, the key or the account is not accepted | blocked `gcs_credentials_refused` |
| `403` | the account may not do this in this bucket | blocked `gcs_access_denied` |
| `404` when opening the upload | the bucket does not exist | blocked `gcs_bucket_missing` |
| `408`, `429`, `500`, `502`, `503`, `504` | the service is throttling or failing | retry `gcs_receiver_busy` |

## What one send does

| Step | What happens | If it fails |
|---|---|---|
| 1. Trust | Read the CA and key files, compare each to its pin, and check the key belongs to the reviewed account. Hash the custody file once for its MD5, CRC32C and SHA-256. | Blocked: `gcs_trust_reference_changed` |
| 2. Look first | `GET` the object's metadata. If a live object is already there, read it back in full: one carrying this delivery's own metadata and exactly its bytes was finalized by an earlier attempt whose record was lost (a database restored from a backup taken before the finalize). Anything else belongs to someone else. | Own object: succeeded, `reconciled: true`, nothing uploaded; anything else: blocked `gcs_object_occupied`; refusals as in the table above; otherwise retry `gcs_receiver_unavailable` |
| 3. Open and send | `POST` a resumable upload with the object's name, its MD5 and CRC32C, this delivery's `freightctl_delivery`, `freightctl_sha256` and `freightctl_size` metadata, and `ifGenerationMatch=0`. Then send every chunk but the last. | Retry: `gcs_upload_incomplete`. Nothing is visible yet. |
| 4. Promise | Commit `publishing` in PostgreSQL **before** the finalizing request. | — |
| 5. Finalize | Send the last chunk (an empty file sends `bytes */0`). The service creates the object only if the whole file matches the declared MD5 and CRC32C and no live object has the name. Its answer must describe this delivery's object. | Ambiguous: `gcs_finalize_refused_object_exists` or `gcs_finalize_outcome_uncertain` |
| 6. Confirm | `GET` the live metadata: this bucket, name, size, generation, the declared MD5 and CRC32C, and the delivery's metadata, at the generation the finalization reported. Then `GET` the media of exactly that generation and hash every byte. | Ambiguous: `gcs_readback_uncertain` |

Once step 4 has committed, every failure is **ambiguous**. freightctl never
uploads or finalizes again on its own, because the object may already exist.

What differs from [S3](s3-delivery.md) and [Azure Blob](azure-blob-delivery.md)
delivery:

- **No reuse across attempts.** The session URL is a capability, so it is not
  stored. A broken attempt opens a new session and sends every chunk again.
  The abandoned session never becomes an object; the service discards it.
- **The service checks the bytes, not just names.** The MD5 and CRC32C are
  declared when the session opens and checked against the whole file at
  finalization, together with `ifGenerationMatch=0`, in one step. No one
  can add to the upload without the session URL, so Azure's restaged-block
  problem does not arise here.
- **Generations do not change.** Each write of a name makes a new
  generation, and a generation's bytes never change. The read-back reads
  the media of exactly the generation it checked, and the receipt names
  that generation. An object swapped in after the metadata read is a new
  generation and never enters the receipt. In a versioned bucket the
  checked generation is still readable and the read-back succeeds for it;
  in an unversioned bucket the service answers `404` and the delivery
  stays ambiguous.

## Recovering a lost finalization

`Reconcile` only reads: the metadata and the media of the live object, with
the same checks as step 6. Reconcile does not have the declared hashes, so
it relies on the metadata and the full SHA-256. No upload or finalization
can be reached from it.

- If the live object carries this delivery's metadata and exactly the
  accepted bytes, the delivery becomes `succeeded`. The receipt records
  `reconciled: true` and `finalize_acknowledged: false`, because a read
  cannot know whether the finalize answer arrived.
- Otherwise the delivery stays `ambiguous` and the observation is journaled.
  This includes an object with the same bytes that does not name this
  delivery.

## What the receipt claims

```json
{"code": "gcs_object_integrity_observed", "protocol": "gcs",
 "bucket": "acme-partner-inbound", "object": "acme/invoices/<id>-invoices.csv",
 "generation": "1733312345678901", "size_bytes": 20971520,
 "sha256": "<accepted sha256>", "chunks": 3,
 "finalize_acknowledged": true, "readback_matched": true,
 "reconciled": false, "business_acceptance": "unknown",
 "receiver_certificate_not_after": "2027-03-01T12:00:00Z"}
```

`receiver_certificate_not_after` is when the TLS certificate the endpoint
presented to the upload stops being valid, a UTC time to the second. It
feeds the
[partner certificate warning](receiver-certificates.md#warning-before-a-certificate-expires).
A receipt reconciled by reading the object back has none.

The receipt means the service stored exactly these bytes at this name as
this generation. It does not mean anyone processed them or the business
accepted them. `chunks` counts upload requests: full 8 MiB chunks, with the
last one finalizing (one for an empty file). PostgreSQL refuses a success
receipt that:

- names another bucket, object, size or set of bytes, or the wrong chunk
  count;
- has a generation that is not a positive decimal number in a string;
- has no read-back;
- claims business acceptance;
- claims a finalize acknowledgement on a reconciled result.

## Review

When outbound dispatch needs an independent reviewer, the preview shows:

- the exact object name, bucket, prefix and service account;
- the server name and CA pin;
- hashes of the CA and key references.

It never shows the key or a reference path. The browser view shows the same.
It states that the service checks the declared MD5 and CRC32C at
finalization, that success needs the full bytes of exactly that generation,
and that a lost finalize reply stops automatic resend. PostgreSQL recomputes
the expected effect and refuses a review that differs from the delivery.

## Receiver setup

Give freightctl a service account and one key for it:

- grant the account `storage.objects.create` and `storage.objects.get` on
  the bucket (for example a custom role, or Storage Object Creator plus
  Storage Object Viewer). Probing, read-back and reconciliation need get;
  the upload needs create;
- do not grant delete, list or bucket administration; nothing here deletes
  or lists. Replacing an existing object needs delete permission, so without
  it the service refuses to overwrite on its own, a second barrier besides
  `ifGenerationMatch=0`;
- rotate the key before it is due. The key file's pin changes with every new
  key, so a rotation is a reviewed definition change.

Bucket permissions cannot be limited to a name prefix without IAM
Conditions. The prefix is the agreed naming, enforced by freightctl's own
checks. To make it a Google-enforced limit, use a dedicated bucket or an IAM
Condition on `resource.name`.

## Proof

`TestGCSDeliveryStockTestbenchResumableConditionalFinalizeAndLostAnswer`
(tags `integration gcspeer`) runs against real PostgreSQL and a task-owned
copy of Google's own `storage-testbench`, the Cloud Storage emulator Google's
client libraries test against. It is pinned at commit
`356ffe68e4b96a0955a6ac85d4710db41fe3981e` (tag `v0.67.0`), served by
gunicorn with TLS from an OpenSSL CA. Its dependencies are installed from a
hash-locked file. freightctl signs with a service account key OpenSSL
generates.

The receiver operator uses Google's own `google-cloud-storage` client,
installed apart from the testbench, through
`internal/api/testdata/gcs-operator.py`, to:

- create buckets;
- put competing objects, with and without copied metadata;
- read back what arrived.

The journey covers:

1. a small delivery the operator reads back byte for byte, with its metadata
   and the receipt's generation, and an empty file;
2. a 20 MiB, three-request upload cut mid-chunk by a fault proxy (nothing
   visible), then a retry that opens a new session and succeeds;
3. a lost finalize reply, kept ambiguous, then reconciled read-only without
   any write;
4. an occupied name, and an object that appears between the probe and the
   finalization (`ifGenerationMatch=0` keeps it untouched);
5. the same bytes put at the name by someone else (never claimed, even by
   Reconcile);
6. an object swapped right after finalization (ambiguous), and one swapped
   between the metadata and media reads with the same bytes and copied
   metadata (the receipt names the generation freightctl finalized, not the
   replacement);
7. a missing bucket (blocked);
8. a stranger CA (retry), a changed CA file or key file, and a correctly
   pinned key for another service account (blocked);
9. unsafe definitions and invented receipts refused by PostgreSQL, forged
   success receipts refused on the ambiguous-to-succeeded path (an honest
   shape passes), and substituted bytes keeping the delivery ambiguous,
   including same-length bytes that copy this delivery's metadata, and a
   genuine newer generation that appears after Reconcile checked a forged
   one (the forged generation's bytes are the ones hashed).

Unit tests cover:

- destination and service account key validation;
- that the JWT verifies with the account's public key, for the storage
  audience, within the hour, and fails with another key;
- upload session URL validation;
- the mapping of every status, including `401` and `403`;
- exact `308` range acknowledgements and finalize answers;
- a dropped connection whose error carries no session URL or credential;
- the MD5 and CRC32C computed from the accepted file.

The testbench does not check credentials or permissions. The JWT, a refused
credential (`gcs_credentials_refused`) and a refused permission
(`gcs_access_denied`) are therefore proven by unit tests only. The
testbench also keeps every generation, like a versioned bucket, and omits
`size` for an empty object, which freightctl reads as zero only when it
expects zero.

## Limits

- Delivery only. This is not a storage backend for user folders and not an
  inbound collector from Cloud Storage.
- Authority is a service account key only: no workload identity federation,
  metadata-server credentials, OAuth user credentials, HMAC keys or signed
  URLs.
- Production-style requests only, and no proxy. A Private Service Connect
  endpoint works by its name or address if the [network rules](networks.md)
  allow it.
- Objects only. No storage classes, customer-managed or customer-supplied
  encryption keys, retention policies, holds or object contexts.
- No recipient encryption with OpenPGP.
- Proven against Google's storage-testbench only, not Cloud Storage itself.
