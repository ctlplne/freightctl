# OneDrive and SharePoint delivery (Microsoft Graph)

Some partners take files into a SharePoint document library or a OneDrive
for Business folder instead of a server. A Microsoft Graph drive delivery
writes one accepted file into one such library ("drive"), inside the folder
the partner's administrator granted, through Microsoft Graph.

Think of posting pages into a sealed envelope and then dropping it in the
post box. You can fill the envelope as often as you like; nobody sees it.
Dropping it in the box is the one moment that counts, and the box refuses
the envelope if the address already has a letter. Afterwards you ask the
recipient to read the whole letter back to you.

To send every file of a kind there, or one every night, put the same `graph_drive`
object under `send` of a registered connection. A [workflow](workflows.md) uses it
in steps of the kind `msgraph-drive.deliver`, by hand or from a
[schedule](scheduled-workflows.md).

## Three Microsoft services

A delivery talks to three services. Each is reached at its own address, an
IP address or a DNS name with a port that the operator's
[network rules](networks.md) allow, with TLS 1.3, under its own server name,
trusting only the CA bundle pinned by SHA-256:

| Service | Typical server name | What freightctl does there |
| --- | --- | --- |
| Microsoft Entra ID token service | `login.microsoftonline.com` | Proves the registered application with a certificate and receives a short-lived access token |
| Microsoft Graph | `graph.microsoft.com` | Checks the drive and the name, opens the upload session, reads the item's metadata |
| The drive's own host | `contoso.sharepoint.com` (or `contoso-my.sharepoint.com` for OneDrive) | Takes the session's bytes, the commit and the read-back |

The application signs in with a **certificate credential**: freightctl signs
a short client assertion (a PS256 JWT naming the certificate by its SHA-256 thumbprint, ten minutes, a fresh `jti`) with the
application's private key. No shared secret ever travels, and the key never
leaves freightctl. The credential file is a protected PEM file holding one
PKCS #8 RSA private key (2048 bits or more) and the one certificate for it;
upload that certificate to the app registration in Entra ID.

Grant the application the least authority that works: the `Sites.Selected`
application permission, then write access to the one site (or drive) by the
site's administrator. freightctl only names the one drive and folder in the
definition, but Microsoft enforces what the application may touch.

## The definition

```json
{
  "file_id": "<accepted file>",
  "filename": "invoices.csv",
  "graph_drive": {
    "destination": {
      "address": "graph.microsoft.com:443",
      "server_name": "graph.microsoft.com",
      "token_address": "login.microsoftonline.com:443",
      "token_server_name": "login.microsoftonline.com",
      "content_address": "contoso.sharepoint.com:443",
      "content_server_name": "contoso.sharepoint.com",
      "ca_reference": "/etc/freightctl/microsoft-ca.pem",
      "ca_sha256": "<sha256 of that CA bundle>",
      "tenant_id": "<directory (tenant) ID>",
      "client_id": "<application (client) ID>",
      "credential_reference": "/etc/freightctl/graph-app.pem",
      "credential_sha256": "<sha256 of that credential file>",
      "drive_id": "<drive ID, b!...>"
    },
    "folder": "Shared-Documents/inbound",
    "receiver_contract": {
      "schema_version": 1,
      "document_sha256": "<sha256 of the partner's written contract>",
      "visibility": "deferred-commit-session",
      "overwrite": "conflict-fail",
      "duplicates": "item-names-delivery-id",
      "receipt": "quickxor-and-full-readback"
    }
  }
}
```

Create it with `freightctl delivery-create --request-file <file>`. The item
path is `<folder>/<delivery id>-<filename>`, so each delivery names a file
of its own. The definition is checked in Go and again in PostgreSQL
(migration 145); the independent dispatch review shows the tenant, the
application, the exact credential's SHA-256, the three services, the drive
and the item path, never the credential itself.

## What happens

1. **Name check.** freightctl gets a token, checks that the drive answers,
   and checks that nothing has the item path yet. If the path already holds
   exactly this delivery's bytes, an earlier attempt committed them and the
   record lost that fact (a database restored from a backup taken before
   the commit): freightctl records a reconciled success and uploads
   nothing. Anything else there blocks the delivery
   (`graph_item_occupied`); freightctl never replaces a file.
2. **Upload.** freightctl opens an upload session with
   `deferCommit: true` and `conflictBehavior: fail`, then sends the file in
   10 MiB chunks (a multiple of the 320 KiB Graph requires). The session URL
   is itself a credential, so it is never logged, stored or returned, and no
   access token is ever sent to it. The drive must expect exactly the next
   byte after each chunk.

   **An interrupted chunk is resumed, not restarted.** Like a courier who
   drops a box on the stairs and phones the desk to ask which page arrived
   last. freightctl handles a cut connection, a lost answer, throttling
   (429) and a busy or failing service (408, 416, 500, 502, 503, 504) the
   same way:
   - it waits as long as `Retry-After` asks (seconds or an HTTP date),
     otherwise 1 s, 2 s, 4 s … up to 15 s;
   - it reads the session's status (a GET of the session URL, still with
     no token);
   - it carries on from the byte the session names.

   That byte must be exactly the start of the interrupted chunk (send it
   again) or exactly its end (it landed, so it is not sent twice). Any
   other answer is a protocol failure. Some cases end the attempt instead,
   and the delivery is retried later with a new session, because an
   uncommitted session is invisible:
   - a `Retry-After` over 60 s (`graph_receiver_busy`), rather than
     holding a worker;
   - six interruptions in one attempt;
   - a session that is gone (404), which means `graph_upload_incomplete`,
     never `graph_drive_missing`.

   Graph API calls (the name check, opening the session, metadata reads,
   and collection's reads) wait out `Retry-After` the same way: up to three
   tries on 429, and on 503 for reads.
3. **Commit.** freightctl records the commit intent in PostgreSQL, rechecks
   its authority, and sends the one empty POST that makes the file appear.
   The drive refuses it if the name was taken meanwhile. An empty file has
   no session: its single `PUT .../content?@microsoft.graph.conflictBehavior=fail`
   is the commit.
4. **Read-back.** freightctl reads the item's metadata from Graph (name,
   size, QuickXorHash) and its full content from the drive's own host
   through the download URL Graph gives, accepted only on the pinned host.
   Success needs the exact size, the QuickXorHash freightctl computed from
   custody, and the SHA-256 of every byte. The receipt also records when
   the Graph API host's certificate expires
   (`receiver_certificate_not_after`), so Attention and the shipped alerts
   can warn before it lapses ([receiver certificates](receiver-certificates.md)).
   A reconciled success records none: it saw that certificate on no upload.

QuickXorHash is Microsoft's file checksum. It is not cryptographic (anyone
can make two files with one value), so freightctl uses it only to recognise
its bytes in Microsoft's terms; the full read-back's SHA-256 is the proof.
freightctl's implementation matches stock rclone's independent one on files
of 22 lengths around the hash's 160-bit ring edges.

## When something goes wrong

| Observation | Meaning | Next action |
| --- | --- | --- |
| `graph_trust_reference_changed` | The CA bundle or credential file no longer matches its pin, or the credential is unusable | Fix the file or review a new definition |
| `graph_credentials_refused` | Entra ID refused the application (wrong certificate, expired, removed) | Check the app registration's certificate |
| `graph_access_denied` | Graph refused the operation (403) | Ask the partner to grant the application write access to the site or drive |
| `graph_drive_missing` | The drive is absent or not shared with the application | Check the drive ID and the site grant |
| `graph_receiver_busy` | Throttling (429/503) that outlasted the waits above, or asked for more than 60 s | Retried later automatically |
| `graph_upload_incomplete` | The upload broke more than six times, the session expired, or the drive named an unexpected next byte | Retried later automatically with a new session |
| `graph_item_occupied` | Something other than this delivery's exact bytes already has its item path (exactly its bytes there, as after a database restore, are recorded as a reconciled success with no upload) | Investigate; freightctl never replaces it |
| `graph_commit_outcome_uncertain` | The commit's answer was lost | `delivery-reconcile` reads the item back; nothing is resent |
| `graph_commit_refused_item_exists` | A file appeared at the name between upload and commit | Investigate; reconcile only succeeds if the item holds exactly these bytes |

`delivery-reconcile` only reads: it never opens a session or commits. The
receipt claims the exact item, its QuickXorHash and the read-back, never
that the partner processed the file (`business_acceptance` is `unknown`).

## Collecting from a OneDrive or SharePoint folder

The same three services and certificate credential can register a
**read-only collection source**: one folder of one drive that a workflow
reads files from, like a library card for one shelf. Register it with
`freightctl connection-register` and a request such as:

```json
{
  "directory": "/Shared-Documents/outbound",
  "graph_drive": {
    "schema_version": 1,
    "destination": { "...": "the same destination object as above" }
  }
}
```

A workflow names it with source kind `msgraph.collect`, a ready manifest
(`batch.ready.json`) and the immutable-files SHA-256 manifest contract.
When the partner publishes the manifest, freightctl asks Graph for each
named file in that folder (exact name, a file not a folder, its size and
QuickXorHash), reads the bytes from the drive's pinned content host, and
accepts them into custody only if they match the manifest's length and
SHA-256 and, at the end of each file, Microsoft's QuickXorHash. It never
lists, uploads, moves or deletes anything there, and the connection can
never be used to deliver. Migration 146 checks the connection shape, its
review view and the kind in PostgreSQL.

### On a calendar

The folder can also be a [scheduled source](scheduled-collections.md): the
workflow uses the scheduled contract and a manifest name with `{due_utc}`
(`ledger-{due_utc}.ready.json`), and each due time knocks on the folder
every poll interval until its own ready note appears. Graph answers 404
both for "no such file yet" and for "this application cannot see that
folder", which need very different responses (patience versus a person
fixing sharing). So after a 404 for the note, freightctl asks for the
folder itself: if Graph returns it as a folder of this drive, the note is
simply not there yet and the arrival keeps waiting; anything else (404,
403, a file where the folder should be) is said in Attention, and looked at
again at the next poll. Like a courier
who first checks the mailbox exists before deciding the letter is just
late. Migration 147 admits the scheduled contract for this kind.

## What is and is not proven

The client's requests, the upload session sequence, the conflict refusals,
the lost-commit recovery and every PostgreSQL guard run against a contract
fake of the three services on real PostgreSQL
([F773](qualification/evidence/F773-msgraph-drive-delivery-contract.json)),
and so does collection from a folder
([F774](qualification/evidence/F774-msgraph-drive-collection-contract.json)),
and so does a calendar slot that goes from attention to waiting to ready
and then collects
([F776](qualification/evidence/F776-remote-collection-calendars.json)),
and so does resuming a session after a cut chunk, a lost answer or
throttling ([F777](qualification/evidence/F777-msgraph-upload-resume.json)).
A fake tests freightctl's side of the contract; it does not qualify
Microsoft's live service. The live journey needs an owner-provided
Microsoft 365 tenant with a SharePoint site and a OneDrive, and an app
registration with a certificate and `Sites.Selected` write access to them.
