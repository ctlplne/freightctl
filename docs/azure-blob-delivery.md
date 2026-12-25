# Azure Blob delivery

Some partners take files into Azure Blob Storage instead of a folder. An Azure
Blob delivery uploads one accepted file as one block blob into a container
that the receiver's operator runs, under the name prefix the operator agreed
with you.

Think of a jigsaw puzzle posted to a shared table. You lay the pieces face
down on the table, each with a label on its back. Nobody sees the picture
until you hand over the list of labels in order; then the table glues those
pieces together and turns the picture face up. The table refuses your list
if a picture already hangs in that frame. One catch: the table checks the
labels, not the pieces. Anyone allowed at the same table could swap a
face-down piece that carries your label. So after the picture turns face up,
you check every piece of it against your own copy.

To send every file of a kind there, or one every night, put the same `azure_blob`
object under `send` of a registered connection. A [workflow](workflows.md) uses it
in steps of the kind `azure-blob.deliver`, by hand or from a
[schedule](scheduled-workflows.md).

## The definition

A delivery request names the account, how to trust it, which shared access
signature (SAS) to use, the container and prefix, and the receiver's written
promise. It never contains the SAS itself.

```json
{
  "file_id": "<accepted file>",
  "filename": "invoices.csv",
  "azure_blob": {
    "destination": {
      "address": "partnerinbound.blob.core.windows.net:443",
      "server_name": "partnerinbound.blob.core.windows.net",
      "ca_reference": "/etc/freightctl/azure-ca.pem",
      "ca_sha256": "<sha256 of that CA file>",
      "account": "partnerinbound",
      "container": "acme-invoices",
      "sas_reference": "/etc/freightctl/partner-blob.sas",
      "sas_sha256": "<sha256 of that SAS file>"
    },
    "prefix": "acme/invoices",
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the receiver's written contract>",
      "visibility": "put-block-list",
      "overwrite": "if-none-match",
      "duplicates": "blob-names-delivery-id",
      "receipt": "metadata-and-full-readback"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`.

The SAS file holds one query string, for example
`sv=2025-11-05&sr=c&sp=rw&se=...&spr=https&sig=...`. It must carry exactly
one `sig`, no spaces, `?` or `#`. It must not carry a parameter freightctl
sets itself (`comp`, `blockid`, `blocklisttype`, `restype`, `snapshot`,
`versionid`, `timeout`, `prefix`).

The blob name is `<prefix>/<delivery id>-<filename>`, so each delivery names
a blob of its own. The definition is checked twice, in Go and again in
PostgreSQL. Both refuse:

- an address that is no IP address or DNS name with a port;
- a `server_name` that is not `<account>.blob.<domain>`, so the TLS identity
  always names the account;
- account names other than 3–24 lower-case letters and digits, and container
  names outside Azure's rules (lower case, single hyphens);
- prefixes with empty, `.` or `..` segments, a leading `/`, or characters
  outside `A-Z a-z 0-9 . _ -`;
- relative or unclean references, and an unpinned CA or SAS;
- any weaker receiver contract;
- any directory, SSH, FTPS, WebDAV, AS2, JetStream, AS1, AS3, S3, workflow
  or encryption field.

## How freightctl talks to the service

- **Requests.** Production-style requests: `/<container>/<blob>` sent to
  `address`, usually the account's own `<account>.blob.core.windows.net:443`,
  with `server_name` as SNI and `Host`. The service reads the account from the
  host name. The operator's [network rules](networks.md) decide whether the
  address may be reached.
- **TLS.** TLS 1.3 only, trusting only the CA file whose SHA-256 is pinned,
  never the system roots.
- **Connections.** HTTP/1.1 with one request per connection, so a broken
  connection never carries a second request.
- **Authority.** The SAS is appended to each request's query string. It is a
  bearer token, so no URL built from it reaches an error, log, observation,
  review or receipt. A transport error drops the URL before anything sees it.
- **Blocks.** Blocks are 8 MiB (at most 50,000 per blob). Each carries
  `Content-MD5`, and the service must echo exactly that value. The echo is
  the service's proof that it hashed what it staged; a missing or different
  echo fails the block.
- **Errors.** The `x-ms-error-code` header, not just the status, decides
  what a refusal means.

| Service answer | Meaning | Outcome |
|---|---|---|
| `AuthenticationFailed` | the SAS signature or its expiry is wrong | blocked `azure_credentials_refused` |
| `AuthorizationFailure`, `AuthorizationPermissionMismatch` and other `Authorization*` codes | the SAS does not allow this | blocked `azure_access_denied` |
| `ContainerNotFound` | the container does not exist | blocked `azure_container_missing` |
| `ServerBusy`, `OperationTimedOut`, `InternalError` | the service is throttling or failing | retry `azure_receiver_busy` |

## What one send does

| Step | What happens | If it fails |
|---|---|---|
| 1. Trust | Read the CA and SAS files and compare each to its pin. | Blocked: `azure_trust_reference_changed` |
| 2. Look first | `HEAD` the blob. If a committed blob is already there, read it back in full: one carrying this delivery's own metadata and exactly its bytes was committed by an earlier attempt whose record was lost (a database restored from a backup taken before the commit). Anything else belongs to someone else. | Own blob: succeeded, `reconciled: true`, nothing uploaded; anything else: blocked `azure_blob_occupied`; refusals as in the table above; otherwise retry `azure_receiver_unavailable` |
| 3. Blocks | Stage every block under a new ID: 16 random bytes for this attempt plus the block's index. | Retry: `azure_blocks_incomplete`. Staged blocks are invisible, so nothing is published. |
| 4. Promise | Commit `publishing` in PostgreSQL **before** the commit request. | — |
| 5. Commit | `Put Block List` names this attempt's blocks in order, with `If-None-Match: *` and the `freightctl_delivery`, `freightctl_sha256` and `freightctl_size` metadata. | Ambiguous: `azure_commit_refused_blob_exists` or `azure_commit_outcome_uncertain` |
| 6. Confirm | `HEAD` the blob: a block blob whose length and metadata name this delivery and the accepted SHA-256. Then `GET` it with `If-Match: <that ETag>`, check the metadata again, and hash every byte. | Ambiguous: `azure_readback_uncertain` |

Once step 4 has committed, every failure is **ambiguous**. freightctl never
commits or stages again on its own, because the blob may already exist.

Three things differ from [S3 delivery](s3-delivery.md):

- **No reuse across attempts.** Azure can list staged blocks by name and
  size, but cannot say what they hold. A broken attempt therefore stages
  every block again. The commit names only the new attempt's IDs, and the
  service discards every other uncommitted block of that name, including
  blocks someone else staged.
- **The commit checks names, not contents.** S3's completion carries every
  part's checksum and the service checks it. Azure's `Put Block List` carries
  only block IDs. A writer with rights to the same container can list
  freightctl's staged IDs and restage them with other bytes of the same size
  before the commit. Azure then commits those bytes under this delivery's
  metadata. freightctl cannot prevent that; it detects it. The full
  read-back fails, the delivery stays ambiguous, and it is never recorded as
  delivered. The journey proves this. Give freightctl's SAS a container no
  one else writes to.
- **ETags change on every write.** An Azure ETag names one write of one blob,
  not its bytes. A blob swapped in between the `HEAD` and the `GET`, even
  with the same bytes and copied metadata, fails `If-Match`.

## Recovering a lost commit

`Reconcile` only reads: `HEAD` and `GET` of the exact blob, with the same
checks as step 6. No staging or commit can be reached from it.

- If the blob carries this delivery's metadata and exactly the accepted
  bytes, the delivery becomes `succeeded`. The receipt records
  `reconciled: true` and `commit_acknowledged: false`, because a read cannot
  know whether the commit's answer arrived.
- Otherwise the delivery stays `ambiguous` and the observation is journaled.
  This includes a blob with the same bytes that does not name this delivery.

## What the receipt claims

```json
{"code": "azure_blob_integrity_observed", "protocol": "azure-blob",
 "account": "partnerinbound", "container": "acme-invoices",
 "blob": "acme/invoices/<id>-invoices.csv", "etag": "\"0x8DD...\"",
 "version_id": "", "size_bytes": 20971520, "sha256": "<accepted sha256>",
 "blocks": 3, "commit_acknowledged": true, "readback_matched": true,
 "reconciled": false, "business_acceptance": "unknown",
 "receiver_certificate_not_after": "2027-03-01T12:00:00Z"}
```

`receiver_certificate_not_after` is when the TLS certificate the endpoint
presented to the upload stops being valid, a UTC time to the second. It
feeds the
[partner certificate warning](receiver-certificates.md#warning-before-a-certificate-expires).
A receipt reconciled by reading the object back has none.

The receipt means the service stored exactly these bytes at this name. It
does not mean anyone processed them or the business accepted them.
PostgreSQL refuses a success receipt that:

- names another account, container, blob, size or set of bytes, or the
  wrong block count;
- has no read-back;
- claims business acceptance;
- claims a commit acknowledgement on a reconciled result.

## Review

When outbound dispatch needs an independent reviewer, the preview shows:

- the exact blob name, container, prefix and account;
- the server name and CA pin;
- hashes of the CA and SAS references.

It never shows the SAS or a reference path. The browser view shows the same.
It states that a restaged block is caught by the read-back, not prevented,
and that a lost commit stops automatic resend. PostgreSQL recomputes the
expected effect and refuses a review that differs from the delivery.

## Receiver setup

Give freightctl a service SAS for one container:

- permissions `r` and `w` (read and write): the probe and read-back need
  read, staging and commit need write;
- no `d` (delete), `l` (list) or account-wide scope; nothing here deletes or
  lists;
- HTTPS only (`spr=https`) and an expiry you rotate before it lapses. The SAS
  file's pin changes with every new SAS, so a rotation is a reviewed
  definition change.

A service SAS cannot be limited to a name prefix. The prefix is the agreed
naming, enforced by freightctl's own checks, not by Azure. To make it an
Azure-enforced limit, use a dedicated container. That also keeps other
writers away from staged blocks.

The service must support `Content-MD5` on `Put Block` (echoed back) and
`If-None-Match: *` on `Put Block List`. Azure documents both; only Azurite
is exercised here.

## Proof

`TestAzureBlobDeliveryStockAzuriteBlocksConditionalCommitAndLostAnswer`
(tags `integration azurepeer`) runs against real PostgreSQL and a
task-owned stock Azurite server. Azurite has TLS from an OpenSSL CA and a
storage account whose key the test generates. The receiver operator uses
Microsoft's own `@azure/storage-blob` client with that account key, through
`internal/api/testdata/azure-blob-operator.cjs`, to:

- create containers;
- issue freightctl's SAS;
- put competing blobs and restage blocks;
- read back what arrived.

freightctl only ever holds the SAS. The journey covers:

1. a small delivery the operator reads back byte for byte, with its metadata
   and ETag;
2. a 20 MiB, three-block upload cut mid-block by a fault proxy (nothing
   visible, one staged block left), then a retry that stages all three again
   and whose commit discards the stale block;
3. blocks of other bytes staged at the name by someone else (discarded by
   the commit);
4. a lost commit reply, kept ambiguous, then reconciled read-only without
   any write;
5. an occupied name, and a blob that appears between the probe and the
   commit (`If-None-Match` keeps it untouched);
6. the same bytes put at the name by someone else (never claimed, even by
   Reconcile);
7. a blob swapped after the commit, or between `HEAD` and `GET` with the
   same bytes and copied metadata (ambiguous);
8. freightctl's staged block restaged with other bytes just before the
   commit: the service commits them, the read-back fails, and the delivery
   stays ambiguous, also on Reconcile;
9. a read-only SAS, a SAS for another container, a tampered SAS and a
   missing container (blocked);
10. a stranger CA (retry), and a changed CA file or SAS file (blocked);
11. unsafe definitions and invented receipts refused by PostgreSQL, forged
    success receipts refused on the ambiguous-to-succeeded path (an honest
    shape passes), and substituted bytes keeping the delivery ambiguous,
    including same-length bytes that copy this delivery's metadata.

Unit tests cover:

- destination, account-to-host and SAS validation;
- the MD5 echo;
- the mapping of every `x-ms-error-code`;
- a transport error that carries no SAS.

Fourteen mutations were killed.

Azurite reports a wrong SAS signature as `AuthorizationFailure`, so the
journey observes `azure_access_denied` for it. Azure reports it as
`AuthenticationFailed`, which maps to `azure_credentials_refused`. Only the
unit test covers that mapping.

## Limits

- Delivery only. This is not a storage backend for user folders and not an
  inbound collector from Azure.
- Authority is a service SAS only: no account key, Microsoft Entra ID,
  managed identity or user delegation SAS.
- Production-style requests only, and no proxy. A private endpoint works by
  its name or address if the [network rules](networks.md) allow it.
- Block blobs only. No access tiers, encryption scopes, customer-provided
  keys, immutability policies, legal holds or tags. A version id is recorded
  when the service returns one, but versioned accounts are not exercised.
- No recipient encryption with OpenPGP.
- Proven against stock Azurite only, not Azure Storage itself.
