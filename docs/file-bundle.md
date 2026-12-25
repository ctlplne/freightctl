# Export and verify selected file revisions

Use `freightctl bundle-export` to take exact file revisions out of a
workspace. The command uses the same read permissions, namespace checks,
and intake release checks as an ordinary download. Select immutable
revision IDs, which identify particular bytes even if a path changes.
A protected request file has this shape:

```json
{"file_ids":["33333333-3333-4333-8333-333333333333"]}
```

```sh
umask 077
freightctl bundle-export --tenant "$TENANT" --partner "$PARTNER" \
  --request-file .private/file-revisions.json \
  --output .private/file-revisions.tar
freightctl bundle-verify --input .private/file-revisions.tar
```

Use the ordinary `--dsn-file`, `--token-file` and `--storage` selectors
for a workspace outside the local defaults. Choose a new archive name in
a private directory. One export can hold 1–64 unique revisions and up to
1 GiB of payload. If any selection is unavailable, the entire export fails.
The command stages the archive privately, checks current authority again
and records the prepared manifest and archive hashes in PostgreSQL. It
seals and syncs the file before linking it to the output name without
overwriting. The event records preparation. A local file or directory-sync
error can leave a verified file whose durable publication still needs
inspection.

## Inspect and recover with ordinary tools

The uncompressed USTAR archive starts with `manifest.json`. Its
`freightctl-portable-files-v1` manifest records the source tenant and
partner, followed by ordered revision IDs, byte lengths, and SHA-256
hashes. Each payload is a regular `files/<revision-id>` member. Use the
archive hash from the original export receipt to identify an expected
copy independently. Offline verification checks the format and every
payload, including the archive framing.

```sh
umask 077
mkdir -m 700 .private/recovered-revisions
tar -tf .private/file-revisions.tar
tar -xf .private/file-revisions.tar -C .private/recovered-revisions
```

Extract into a fresh private directory after verification. Upload recovered
bytes using ordinary destination credentials and intake policy. The
destination issues its own file revision IDs. Keep the source manifest
and the destination acceptance receipts together to trace the move.

## See a file's earlier revisions

Uploading to a path that already holds a file publishes a new revision;
the earlier ones are not overwritten. Think of a shelf label: each upload
puts a new box on the shelf and moves the old one to the back room, and
the label's history lists every box it has pointed at. `namespace-revisions`
(or `GET .../namespace/revisions?path=`) lists them for one file, newest
first:

```sh
freightctl namespace-revisions --tenant "$TENANT" --partner "$PARTNER" \
  --path /reports/q.csv
```

In the browser, select one file in **Files** and choose **Revisions…**: a
table lists each revision with its publication time (UTC), state
(`Current`, `Earlier`, or `Earlier; bytes deleted under retention`), size,
SHA-256 and publishing account. Each revision whose bytes still exist has
its own **Download** link, which fetches exactly that revision under your
session.

Each revision shows its revision ID, size, SHA-256, when it was published
and by which account, and whether it is the current one. Revisions whose
bytes retention deleted stay listed with `bytes_deleted: true`, so the
history keeps their size and digest as evidence. Any other revision's ID can
go to `bundle-export` (described above) to recover exactly those bytes. Listing
needs what reading the file needs: the read permission, the path inside the
account's root, every folder above it, and the file's own read bit. An
account confined to another folder is told there is nothing there, and a
folder answers `operation_state_conflict` (folders have no revisions). At
most 100 are listed, newest first; `truncated: true` says older ones exist.

## Move a whole folder's files

`bundle-export` takes up to 64 chosen revisions. To move every current
file under a folder, as part of leaving or moving a workspace, use
`estate-files-export` and `estate-files-restore`. Think of moving house
with numbered boxes and one inventory sheet: the boxes are ordinary file
bundles, and the sheet says where each item goes.

```sh
umask 077
mkdir -m 700 .private/estate-files
freightctl estate-files-export --tenant "$TENANT" --partner "$PARTNER" \
  --root / --output-dir .private/estate-files
ls .private/estate-files            # files-0001.tar … and estate-files.json
tar -tf .private/estate-files/files-0001.tar
freightctl estate-files-restore --tenant "$DEST_TENANT" --partner "$DEST_PARTNER" \
  --input-dir .private/estate-files --destination-root /
```

The export walks the folder a page at a time, keeps the current revision
of every file (at most 65,536, none over 1 GiB) and packs them in path order
into as many bundles as the bundle bounds need, each at most 64 revisions or
1 GiB. Each bundle is staged privately and published without overwriting,
exactly as `bundle-export` does. Last comes `estate-files.json`
(`freightctl-estate-files-v1`), which names every file's path, revision,
length and SHA-256 and the bundle that holds it, with each bundle's archive
SHA-256.

With `--progress`, the export prints on standard error, after each bundle,
how many files and bytes are packed (`estate-files-export: 64 of 69 files
packed in 1 bundles, … bytes`), and the restore prints, at most every two
seconds and when done, how many files are done and how many were refused
(`estate-files-restore: 47 of 69 files done, 0 refused`). The JSON on
standard output is unchanged.

### Carry each file's history

`estate-files-export --history` moves a file's past along with it. Think
of moving a filing cabinet with every old version kept in the folder,
oldest at the back. Each file's earlier revisions (the ones
[`namespace-revisions`](#see-a-files-earlier-revisions) lists) are packed
into the same bundles, oldest first, and each revision is packed once
however many paths name it. The sheet becomes `freightctl-estate-files-v4`.
For every earlier revision it records the size, SHA-256, when it was
published and by which account, and the bundle that holds it. For each
file it also records the owner, mode and account group, and it lists
every folder below the root with its owner, mode and group, empty
folders included. Each revision also lists the case references of its
active legal holds, and the sheet says `legal_holds: "included"`; an
account that may not read holds (root `admin`, `inspect` or `audit_read`)
writes `legal_holds: "not_read"` and lists none, so a missing hold is never
mistaken for none. `estate-files-restore` places each hold on the
restored revision with the ordinary hold command (root `admin` and
`audit_read`), reports `legal_holds: "placed"` or why it was refused, and
fails the run if any hold could not be placed: a held file must not land
unheld. (A `freightctl-estate-files-v2` or `-v3` sheet, written before
groups or holds were recorded, restores too.) Account and group IDs are the source's:
they are provenance, never identities in the destination, until you say
which destination account stands in for one
([below](#bring-owners-and-modes-back)). A revision
whose bytes retention deleted stays in the history with its digest,
`bytes_deleted: true` and no bundle. At most 100 revisions per file are
read (`history_truncated: true` if there were more), and at most 65,536
revisions in one export.

The restore replays each file's history in order. The oldest revision
goes in as an ordinary restore. Each later one replaces exactly the
revision the step before put there, through the same intake and with its
own audit link to its source revision, and the current revision comes
last. So the destination's `namespace-revisions` lists the same bytes in
the same order, newest current. The report gives each earlier revision's
outcome (`restored`, `replayed` or `bytes_deleted_at_source`). If the path
already holds another file, the first step is refused and nothing there
changes. If something else replaces the path between steps, the next step
is refused (`resource revision changed`) rather than overwriting it.
Running the restore again replays every step that already happened, so a
run cut short finishes by running it again. The restored revisions are
published by the restoring account, at the time of the restore; the
sheet keeps the original publisher and time.

The restore reads that sheet and, file by file, checks the whole bundle
against its recorded SHA-256 and the file against the sheet. It makes any
missing folder, then puts the bytes at the same path below
`--destination-root` through ordinary intake, under the same bounds as
`bundle-restore`. Each file's command key comes from the sheet's SHA-256
and its destination path, so a run cut short finishes by running it again,
and repeated files answer `replayed`. A bundle whose bytes changed is
refused for every file it holds, and none of them lands; the others still
restore. The command prints every file's outcome and fails if any was
refused. The destination's intake policy may hold restored files for
checks, as for any upload.

`TestEstateFilesMoveAWholeFolderWithOrdinaryTools` moves 69 files in
nested folders as two bundles, lists them with stock `tar`, restores them
byte for byte into a fresh workspace, replays a second run, and shows a
one-byte change refusing exactly the five files of its bundle.

### Bring owners and modes back

A v3 sheet records each file's mode, owner and account group, and the
restore puts them back once the file's last revision is in place, the way a mover labels
each box for the room it belongs in after unpacking it. The mode always
comes back, as `tar` restores permission bits. The owner comes back only
when you say who the old account is now: give `--accounts` the report
`estate-restore` wrote, which pairs each account and account group it
restored (by source ID) with the destination account or group it made.

The account group matters as much as the mode. With a group, an entry's
group bits are for the group's members and everyone else gets its other
bits; without one, its group bits are for every other account. So the
restore never drops a group and keeps its mode: a 0770 Finance folder
would open to every account. An entry whose group the report restored
names that group again. An entry whose group cannot be mapped (the group
was not brought, or there is no `--accounts`) names no group, and its
group bits are narrowed to its other bits: 0770 becomes 0700, like
changing the lock on a team room nobody has a new key for. Former members
lose that access until an administrator names a group; nobody gains any.
A v2 sheet does not say which entries had a group, so every entry is
treated that way.

```sh
freightctl estate-restore --tenant "$DEST_TENANT" --partner "$DEST_PARTNER" \
  --input .private/estate.tar --bindings-file .private/bindings.json \
  > .private/estate-restore-report.json
freightctl estate-files-restore --tenant "$DEST_TENANT" --partner "$DEST_PARTNER" \
  --input-dir .private/estate-files --accounts .private/estate-restore-report.json
```

Giving a file to another account works like `chown`: only an
administrator may, and only to an account of the same partner that may
sign in now. Any administrator can do it directly with the namespace
command `{"operation":"setstat","path":"/team/a.csv","owner_id":"<account>","expected_revision":N}`
(HTTPS `POST …/namespace/commands`, or the CLI's `namespace` command).
The owner's bits then apply to the new owner, and the old owner gets
whatever the mode gives every other account. The change is a
`PathAttrsChanged` event naming the new owner and who made it, and
PostgreSQL refuses it from anyone but a current administrator, to a
revoked or unknown account, or as any change but an attribute change
(migration 177).

Each file's report gains `attributes`. `outcome` is `applied`,
`unchanged` (it already matched, as on a rerun) or `refused` with the
reason. `owner` is `restored` (the destination account the report names
owns the file now), `kept` (that change was refused, so the restoring
account keeps the file), `not_mapped` (the report names no destination
account for that source account, so the restoring account keeps the
file, and nobody gets more access than its mode gives) or `not_requested`
(no `--accounts`). `group` is `restored`, `kept` (that change was
refused), `none` (the source named no group, nor does the entry),
`not_mapped` or `unknown` (a v2 sheet), the last two narrowed as above.
`mode`, `owner_id` and `group_id` are what the destination entry has
afterwards. A path that now holds another revision
is left alone. The command fails if any file kept the restorer's owner or
mode because the change was refused, for example when the restoring
account is not an administrator. `--accounts` needs a v2 or v3 sheet,
because a v1 sheet records no owners.

Folders get the same treatment after every file is in place: each folder
the sheet lists is made if it is missing (an empty folder comes back
too), then given its recorded mode, group (or the narrowed mode) and,
when `--accounts` maps it, its owner, deepest folders first. That order is like a mover who locks each
room only once its boxes are inside: a folder's own access never gets in
the way of restoring what is in it. The report lists each folder under
`folders` with the same `attributes`. A v1 sheet carries no folders: the
restore makes the ones its files need with the default mode (0750).

`TestEstateFilesBringOwnersAndModesBack` runs the whole sequence on real
PostgreSQL: `estate-export` and `estate-restore` bring alice's account
and the Team group over, the files and folders follow with their modes,
alice's owner-only file and private folder are hers again and another
account cannot read them, the Finance folder names the restored Team
group so alice reads its ledger and an outsider does not, the Audit
folder of a group that was not brought comes back 0700 with no group,
carol's file (her account was not brought) stays with the restorer, a
v2 copy of the same sheet narrows every group, a rerun changes nothing,
and a non-administrator's restore cannot give files away.

## Recover a revision with an audit link

`bundle-restore` uses the same destination intake as an ordinary upload.
Its protected request file supplies `archive_sha256` from the original
export receipt, `source_revision_id` from the manifest, and a new
`destination_path` chosen by the destination operator. The command
checks the whole archive against the trusted digest before taking the
selected member to intake.

```sh
freightctl bundle-restore --tenant "$DEST_TENANT" --partner "$DEST_PARTNER" \
  --input .private/file-revisions.tar \
  --request-file .private/recovery-selection.json \
  --idempotency-key recover-selected-revision
```

The receipt gives the new revision ID, the original revision and archive
references, and the destination acceptance status. PostgreSQL commits the
source link in the same transaction as receipt and acceptance. Use the
same key and selection after a lost reply. Reusing that key with different
source evidence or a different destination path is a conflict. A new key
still requires a new path. Destination policies can hold restored bytes
for checks and separate release. Whole-workspace configuration, partner
policies, full receipt history and complete exit remain open.

## Export an exact workflow revision

Record the workflow ID, version and definition hash from ordinary workflow
status. Export under the same account that can read that revision.

```sh
umask 077
freightctl workflow-export --tenant "$TENANT" --partner "$PARTNER" \
  --workflow-id "$WORKFLOW_ID" --version "$VERSION" \
  --definition-hash "$DEFINITION_SHA256" \
  --output .private/portable-workflow.json
jq '.draft' .private/portable-workflow.json > .private/workflow-draft.json
```

The `freightctl-portable-workflow-v1` file contains the source reference,
observed state, an ordinary new draft request, and exact dependency
references. These can include connection revisions, public encryption
keys and processing policies. Inspect the new draft and rebind its
references to authorized destination revisions when moving between
workspaces. Then submit it through ordinary `workflow-draft`. The
destination creates a separate draft that needs its own approval. The
export checksum appears in the CLI receipt and the scoped preparation
event. Export each referenced connection, intake policy and
producer-bound output policy revision separately.

For a processing workflow, compare the restored intake definition hash
with the workflow's source policy hash. Set the draft's output policy
reference to the newly registered producer policy. Run a known sample
after destination approval. Check that the output is held, release it
through the destination's ordinary controls, and compare the released
bytes to the original output.

## Export a schedule and compare its clock rules

```sh
umask 077
freightctl workflow-schedule-export --tenant "$TENANT" --partner "$PARTNER" \
  --schedule-id "$SCHEDULE_ID" --version "$VERSION" \
  --definition-hash "$DEFINITION_SHA256" \
  --output .private/portable-schedule.json
jq '.destination_preview_selection' .private/portable-schedule.json \
  > .private/schedule-selection.json
```

Use the exact schedule ID, version and definition hash from ordinary
schedule status. The `freightctl-portable-schedule-v1` file preserves
the source's frozen calendar, including the UTC offset intervals that
determined its run times. The destination selection carries the
calendar rules and workflow reference with an unset authority revision.
Supply the intended destination workflow, source selection and current
authority revision. Run ordinary schedule preview and compare its
calendar to `source_frozen_calendar`, especially across clock changes.
The destination assigns a new schedule identity on draft, with its own
approval and activation lifecycle.

## Export a connection and enroll its destination credentials

Use the connection ID, version and definition hash from the source
registry. Keep those values when recording workflow dependencies so
you can export the saved revision even after a source key is retired.

```sh
umask 077
freightctl connection-export --tenant "$TENANT" --partner "$PARTNER" \
  --connection-id "$CONNECTION_ID" --version "$VERSION" \
  --definition-hash "$DEFINITION_SHA256" \
  --output .private/portable-connection.json
jq '.destination_registration' .private/portable-connection.json \
  > .private/connection-registration.json
```

The `freightctl-portable-connection-v1` file includes the source revision,
observed state, peer settings and the fields the destination operator
must fill in. SFTP carries the public host and client fingerprints for
comparison. FTPS, WebDAV, S3, Azure Blob Storage, Google Cloud Storage,
SharePoint and JetStream keep the public CA pin. The template omits
source credential paths and the hashes of passwords, tokens and keys.

Confirm the intended peer, fill in `required_bindings` with destination
credentials or approved root references, and use ordinary
`connection-register` under destination administrator authority.
Compare the recorded source trust pin with the newly registered peer
pin. Use the resulting connection ID, version and definition hash when
rebinding a workflow. The new registration has its own credential and
revocation lifecycle.

## Export a producer-bound output policy

Use the exact ID, version and definition hash from
`processing-output-policy-status`. Run the export as a workspace
administrator with intake management permission.

```sh
umask 077
freightctl processing-output-policy-export --tenant "$TENANT" --partner "$PARTNER" \
  --output-policy-id "$POLICY_ID" --version "$VERSION" \
  --definition-hash "$DEFINITION_SHA256" \
  --output .private/portable-output-policy.json
jq '.destination_registration' .private/portable-output-policy.json \
  > .private/output-policy-registration.json
```

The `freightctl-portable-output-policy-v1` file records the exact checks,
the observed source state and the source producer binding. Review a
historical or revoked source under the destination's current policy.
Set `producer_id` to an authorized destination account. Preserve any
signature and scanner requirements and rebind their exact references
to authorized destination revisions. Use ordinary
`processing-output-policy-register` with the reviewed request. The
destination registry checks the producer and those dependencies and
returns a new policy reference you can use when rebinding a workflow.
An output policy governs that producer's workflow output. The partner
has a separate intake policy for uploads.

## Export a partner's intake policy revision

Record the ID, version and definition hash returned by
`intake-policy-status` or an earlier registration receipt. A workspace
administrator with intake management permission can export that exact
revision after a replacement or revocation.

```sh
umask 077
freightctl intake-policy-export --tenant "$TENANT" --partner "$PARTNER" \
  --intake-policy-id "$POLICY_ID" --version "$VERSION" \
  --definition-hash "$DEFINITION_SHA256" \
  --output .private/portable-intake-policy.json
jq '.destination_registration' .private/portable-intake-policy.json \
  > .private/intake-policy-registration.json
```

The `freightctl-portable-intake-policy-v1` file preserves the reviewable
checks and source state. In the template, `expected_version` starts at
`-1` so ordinary registration refuses it. Check the destination's
current intake policy. Set the field to its observed version, or to
`0` after confirming there is no policy. Rebind any required signature
key and scanner to approved destination revisions and review the effect
on new uploads. Apply the reviewed request with `intake-policy-register`.
New uploads use the resulting destination policy and remain held until
they pass its checks and an authorized operator releases them.

## Export an enrolled tenant partner mapping

A tenant directory administrator can export one registered partner.
Get the partner ID and original registration event ID from
`partner-list`. Use the operator's control partner in `--partner`
and the selected entry in `--target-partner-id`.

```sh
umask 077
freightctl partner-export --tenant "$TENANT" --partner "$CONTROL_PARTNER" \
  --target-partner-id "$TARGET_PARTNER" --partner-registration-event-id "$EVENT_ID" \
  --output .private/portable-partner.json
jq '.destination_registration' .private/portable-partner.json \
  > .private/partner-registration.json
```

The `freightctl-portable-partner-v1` file records the original registration
and initial permissions for review. Its template carries the two display
labels. Pick destination partner and administrator IDs, review the
initial permissions, and fill in both current authority revisions from
the destination's `partner-list`. Run ordinary `partner-create` with the
reviewed request and a freshly generated protected `--new-token-file`.
Keep the source event and new registration receipt together for mapping
later workflow and connection references. Bootstrap entries without an
ordinary registration event and later account changes need separate
recovery. `estate-export` from the control partner carries every
registered partner this way at once, and `estate-restore` registers the
ones you bind (see below).

## Preserve an original namespace command receipt

Keep the original protected request file and its idempotency key. The
same participant can export the historical result with its current
receipt permissions, even after a later move or deletion.

```sh
umask 077
freightctl namespace-receipt-export --tenant "$TENANT" --partner "$PARTNER" \
  --request-file .private/original-command.json --idempotency-key "$ORIGINAL_KEY" \
  --output .private/portable-namespace-receipt.json
shasum -a 256 .private/portable-namespace-receipt.json
jq '.receipt' .private/portable-namespace-receipt.json
```

Compare the file's SHA-256 to the original export response. The
`freightctl-portable-namespace-receipt-v1` file identifies the source
workspace, actor and completion event, and records the original command
result. Keep the event reference with the relevant signed audit export
for independent verification. A reader can inspect the JSON offline.
The historical receipt describes what committed at that time. Consult
ordinary status for current paths or availability.

## Preserve a delivery's recorded receiver observation

Take the delivery ID, definition hash and exact completed revision from
`delivery-status`. Use the original participant with current permission
to read the delivery and its source file.

```sh
umask 077
freightctl delivery-receipt-export --tenant "$TENANT" --partner "$PARTNER" \
  --delivery-id "$DELIVERY_ID" --definition-hash "$DEFINITION_SHA256" \
  --expected-revision "$REVISION" --output .private/delivery-receipt.json
shasum -a 256 .private/delivery-receipt.json
jq '.observation' .private/delivery-receipt.json
```

Compare the SHA-256 with the export response. The
`freightctl-portable-delivery-receipt-v1` record links the exact local
file revision, completed delivery event and receiver readback
observation. The export reads PostgreSQL and works after a receiver
goes offline. It keeps the protocol's original integrity and durability
fields, including any unknown business acceptance. Preserve the source
completion event with its signed audit export. Confirm business
acceptance separately with the receiver's business system.

## Export a workflow run's committed history

Take the run ID, workflow hash and run revision from
`workflow-run-status`. Put those values in a protected request file.
The first page starts after revision zero.

```json
{
  "run_id": "33333333-3333-4333-8333-333333333333",
  "workflow_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "through_revision": 5,
  "after_revision": 0,
  "limit": 64
}
```

```sh
umask 077
freightctl workflow-run-history-export --tenant "$TENANT" --partner "$PARTNER" \
  --request-file .private/run-history-request.json --output .private/run-history-page-1.json
shasum -a 256 .private/run-history-page-1.json
jq '.transitions' .private/run-history-page-1.json
```

The `freightctl-portable-workflow-run-history-v1` page contains committed
transitions in increasing revision order. Keep the source identifiers
and `through_revision` fixed. When a page includes `next_after_revision`,
set `after_revision` to that value and choose a new output file. Keep
each page's export checksum and event IDs. A request with a gap,
different workflow hash or uncommitted upper revision fails. Use the
ordinary status command for live observations. For processing runs,
use the same source custody root required by status.

## Export an OpenPGP verification or encryption public key

A workspace administrator with OpenPGP management permission can export
an exact public key revision. Get the key ID, version and definition hash
from `pgp-key-status`.

```sh
umask 077
freightctl pgp-key-export --tenant "$TENANT" --partner "$PARTNER" \
  --pgp-key-id "$KEY_ID" --version "$VERSION" \
  --definition-hash "$DEFINITION_SHA256" --output .private/public-key.json
jq -r '.destination_registration.public_key' .private/public-key.json |
  openssl base64 -d -A > .private/public-key.gpg
shasum -a 256 .private/public-key.gpg
```

Compare the packet checksum with `public_key_sha256` and verify the
fingerprint independently. The archive records the key purpose,
expiration and source lifecycle state. Review whether the destination
should trust it, including any source retirement or revocation. Extract
`destination_registration` into a protected request, set its
`expected_version` explicitly, and submit it through `pgp-key-register`.
Use zero for a new key family. Registration checks the key's current
validity and purpose. Rebind intake policies and encryption workflows
to the new key ID, version and definition hash. Private key custody stays
with the signing or receiving system.

## Compare an encrypted workflow before cutover

For a test delivery, use different source and destination receiving
directories so each run has its own observable effect. Bundle the exact
source file revision. Export its workflow, connection, and OpenPGP
recipient. On the destination, restore the file against the bundle's
pinned checksum, enroll a fresh SFTP client key, and review the
recipient public key. Rebind the workflow to the newly registered
connection and recipient before approving it.

Retrieve each test ciphertext with stock SFTP. Use the receiving
system's own GnuPG keyring to authenticate and decrypt the ciphertexts
into a private directory, then compare both plaintexts to the selected
source bytes. Keep the destination delivery observation and a signed
audit export. Their event IDs connect the restored revision and its
lineage to the workflow, the recorded receiver readback, and the
protected delivery receipt.

## Export an account's namespace and permission policy

An account manager can export an account revision using its ID and the
revision from `account-status` or a saved command receipt. Use the original
manager for historical revisions. A current account can also be exported
from its ordinary status projection.

```sh
umask 077
freightctl account-export --tenant "$TENANT" --partner "$PARTNER" \
  --account-id "$ACCOUNT_ID" --expected-revision "$REVISION" \
  --output .private/account-policy.json
jq '.destination_registration' .private/account-policy.json \
  > .private/account-registration.json
```

The export records the source namespace, permissions, expiration, and
revocation at that revision. Review the destination namespace and
permission list explicitly. Fill in those fields and the new account
ID. Keep or review the original expiration, and use a freshly generated
token with `account-create --new-token-file`. Verify the new account
can access its intended path and fails outside that scope. Credential
values and their hashes stay with the source.

## Export everything one account may read at once

Each export above takes one resource you name. `estate-export` takes
them all, each written exactly as its own export command writes it,
into one tar archive: for a tenant directory administrator, every other
registered partner (exactly what `partner-export` writes for it) and
what each partner may store, then
every account, each active account group (its
label and its members as the source's account IDs), the newest active
revision of each connection, the partner's intake policy if one is in force, each
active output policy and OpenPGP public key, the newest approved revision
of each workflow (the one in use, whatever its source) and the newest
revision of each schedule. A retired or revoked intake policy is left
out, so a restore never brings back rules the source stopped.
Unapproved workflow drafts are left out; export one with
`workflow-export` if you want it. Think of a moving box with a packing
list taped on top: `manifest.json` comes first and names each member's
kind, source ID and version, size and SHA-256, then the members follow
in that order. Kinds come in dependency order (partners, their storage
limits, accounts, account groups, connections, intake policies, output policies, OpenPGP
keys, workflows, schedules), so whoever unpacks meets each account
before the groups it belongs to, and each connection, policy and key
before the workflows that use it. Partners come first because each is
a whole other workspace of the tenant and needs nothing else in the
archive.

```sh
umask 077
freightctl estate-export --tenant "$TENANT" --partner "$PARTNER" \
  --output .private/estate.tar
freightctl estate-verify -input .private/estate.tar
tar -tf .private/estate.tar
tar -xOf .private/estate.tar manifest.json | jq '.members[] | {name, sha256}'
tar -xOf .private/estate.tar "accounts/$ACCOUNT_ID.json" | shasum -a 256
```

The export prints the archive's SHA-256, the manifest's SHA-256 and a
count per kind; compare the first with `shasum -a 256 .private/estate.tar`.
`estate-verify` needs no database. It re-encodes the archive from its
manifest and refuses anything the manifest does not account for: a
changed byte, an extra or reordered entry, other tar metadata or an
unknown manifest field. Each member is the same JSON the single export
writes, so you can restore any one of them by hand through the sections
above, or the whole archive with `estate-restore` below. Every member is
recorded as a preparation event, as a single export is.

The archive holds only what the calling account could read when it ran.
A kind the account may not list appears under `skipped` with reason
`forbidden` rather than failing the export: partners and their storage
limits need a tenant directory administrator, accounts an account
manager, policies a partner administrator who manages intake, keys one
who manages OpenPGP keys, and
connections, workflows and schedules need a workflow permission (manage,
approve or execute) and are only the calling account's own. If authority
changes part way through a kind, the export fails instead of handing over
half of it. File bytes are not in the archive; export them as file
bundles above. Credential values and their
hashes stay with the source, as in each single export.

The partner directory belongs to the tenant, like the list of tenants in
a building's lobby, so only a tenant directory administrator's estate
(the control partner's) holds it. The exporting partner is not a
member: it is the estate's own workspace, named by `source_partner_id`,
and the rest of the archive is its contents. A partner made at
installation or by deployment maintenance has no registration record to
carry, so it appears under `skipped` with reason `no_registration` and
its `id`, never silently dropped. Each other partner's own accounts,
connections and workflows are in that partner's own estate, exported by
its own administrator.

What a partner may store ([storage limits](storage-full.md#a-limit-for-a-single-partner))
travels as `partner-storage-limits/<partner>-v<revision>.json`, one for
each partner that has a limit now: the exporting partner's own too, and
that of a partner without a registration. The rule for every partner without
a limit of its own travels as
`partner-storage-rules/<source tenant>-v<revision>.json`. Older limits and
rules stay in the audit history. What the tenant as a whole may store is not in the archive: that
is the decision of whoever runs the server, and the destination has its
own operator.

Artifact exchange endpoints, the registrations that say who may offer
artifacts to whom, travel as `exchange-endpoints/<endpoint>.json`, right
after the accounts. Each names its recipient and senders by the source's
account IDs, like an address book copied to a new office that still
lists people by their old staff numbers: provenance, never identities in
the destination. An account manager's estate holds every active
endpoint; any other account's only those it takes part in, and an
account that may not list them sees the kind skipped as `forbidden`.

## Export delivery receipts with the estate

A delivery receipt is the record of what a receiver said when a file
arrived. `estate-receipts-export` files the receipt of every succeeded
direct delivery you can read into estate archives, like delivery slips
filed in order into boxes, one box per run. Each archive holds at most
`--receipts-limit` receipts (1000 by default, at most 5000) in delivery
ID order, each exactly what `delivery-receipt-export` writes for that
delivery. A delivery that has not succeeded has no receipt and is passed
over.

```sh
umask 077
freightctl estate-receipts-export --tenant "$TENANT" --partner "$PARTNER" \
  --output .private/receipts-1.tar
# if it printed "next", continue after that delivery:
freightctl estate-receipts-export --tenant "$TENANT" --partner "$PARTNER" \
  --delivery-after "$NEXT" --output .private/receipts-2.tar
freightctl estate-verify -input .private/receipts-1.tar
tar -tf .private/receipts-1.tar
tar -xOf .private/receipts-1.tar "delivery-receipts/$DELIVERY_ID.json" | jq .observation
```

Each run prints the archive's SHA-256, how many receipts it holds and,
when more follow, `next`: pass it as `--delivery-after` for the next
archive. An archive that exactly fits the remaining receipts prints no
`next`. `blocked_by_access_change` is true when an unfinished delivery
is hidden by a change to your grant, as `delivery-list` says. The
archives use the estate format, so `estate-verify`, stock `tar` and
SHA-256 check them like any estate, and every receipt is recorded as a
preparation event, as a single export is. Receipts are history:
`estate-restore` reports each one `kept` and makes nothing from it. Keep
the archives with the signed audit export that names each receipt's
completion event.

An AS2 receiver signs its own receipt, the MDN, and that signature is
the part a partner cannot later deny, like a recorded-delivery card
signed at the door. Give `estate-receipts-export` the custody storage
with `--storage` and each AS2 delivery whose receiver signed an MDN,
positive or negative, also files it as `as2-mdns/DELIVERY_ID.mime`: the
exact MIME `as2-mdn-export` writes, beside that delivery's receipt (a
delivery whose MDN said it failed has no receipt, only the MDN). Its
manifest source names the delivery, the receiver certificate's SHA-256
pin, the signed report's SHA-256 and the disposition, so stock OpenSSL
checks it straight from the archive with the receiver's certificate:

```sh
tar -xOf .private/receipts-1.tar "as2-mdns/$DELIVERY_ID.mime" > mdn.mime
openssl cms -verify -binary -crlfeol -inform SMIME -in mdn.mime -nointern \
  -certfile receiver.pem -CAfile receiver.pem -out report.mime
shasum -a 256 report.mime   # the member source's report_sha256
```

Without `--storage` the manifest names each such MDN as skipped with
reason `no_storage`, and one larger than an estate member (64 KiB) as
`too_large`: `as2-mdn-export` still writes it on its own. With MDNs,
`--receipts-limit` counts members, at least 2, and a delivery's receipt
and MDN always share an archive. `estate-restore` keeps each MDN after
checking that its source names its own delivery and that it is a signed
S/MIME message; the signature itself needs the receiver's certificate.

## Export workflow run histories with the estate

A run's history is every state change it went through, like the stamps
on a job ticket. `estate-run-histories-export` files the committed
history of each workflow run you started under your current grant into
estate archives, in run ID order. Each run's history is one member per
page of at most 64 transitions (`workflow-run-histories/<run>-v1.json`,
then `-v2` and so on), each exactly what `workflow-run-history-export`
writes for that page, through the run's revision when it was listed. A
run is never split across archives: each holds at most
`--histories-limit` pages (1000 by default, at most 5000), and the next
archive starts with the run that did not fit.

```sh
umask 077
freightctl estate-run-histories-export --tenant "$TENANT" --partner "$PARTNER" \
  --output .private/run-histories-1.tar
# if it printed "next", continue after that run:
freightctl estate-run-histories-export --tenant "$TENANT" --partner "$PARTNER" \
  --run-after "$NEXT" --output .private/run-histories-2.tar
freightctl estate-verify -input .private/run-histories-1.tar
tar -xOf .private/run-histories-1.tar "workflow-run-histories/$RUN_ID-v1.json" | jq .transitions
```

Pass the same `--storage` as `workflow-run-history-export`: reading a
processing run's history observes its task, which checks the custody
storage the run was bound to. A run whose history cannot be read under
your current grant stops the export with its ID rather than being left
out silently; continue after it with `--run-after`. As with receipts,
`estate-verify`, stock `tar` and SHA-256 check the archives, every page
is recorded as a preparation event, and `estate-restore` reports each
page `kept` and makes nothing from it.

## Export artifact exchange evidence with the estate

Like the counterfoils of every parcel you sent, a sender keeps the
evidence of each artifact exchange it offered after the recipient's view
closes. `estate-exchange-evidence-export` files that evidence for every
exchange the account offered into estate archives, in exchange ID order,
at most `--evidence-limit` (1000 by default, at most 5000) per archive,
continuing with `--evidence-after` while it prints `next`. Each member,
`exchange-evidence/<exchange>.json`, is what `exchange-trace-export`
writes for that exchange's outgoing view with the
`authorized-exchange-evidence-v4` profile: the custody acceptance, the
offer, any closure, lineage and the recipient's integrity report when one
was recorded. Two exports differ only in `checked_at`, the time the current
metadata was read. It takes the same exchange settings as the other
exchange commands and needs the sender's own permissions: an account that
may only read and list is refused.

A recipient's evidence is the delivery note of a parcel still waiting at
its door: it lasts only while the view is live. `--evidence-direction
incoming --exchange-endpoint-id <endpoint>` files it for each live view of
that receiving endpoint, each member exactly what `exchange-trace-export`
writes for the incoming view with the `authorized-exchange-evidence-v3`
profile (the offer, custody acceptance and the integrity report when one
was recorded). A view whose bytes are withheld is opaque, so the manifest
names it as skipped with reason `held`; one that closes during the export
is named `closed`. Run it once per receiving endpoint, while the views
are open; another account's export of that endpoint answers `not_found`.
As with receipts, `estate-verify`, stock `tar` and SHA-256 check the
archives, and `estate-restore` reports each member `kept`.

## Restore an estate in another workspace

`estate-restore` rebuilds an estate archive in the destination through
the same commands you would run by hand, in the archive's order:
`partner-create` for partners, `partner-storage-limit` for what they may
store, `account-create` for accounts, `exchange-endpoint-command` for exchange
endpoints, `connection-register` for connections, the retention policy
change for the partner's retention policy,
`intake-policy-register` and `processing-output-policy-register` for
policies, `pgp-key-register` for OpenPGP keys, `workflow-draft` for
workflows and `workflow-schedule-draft` for schedules. It never approves or activates anything. Every workflow and
schedule arrives as a draft that the destination reviews and approves
itself, like furniture delivered to the right rooms but not plugged in
until someone checks it.

The archive cannot hold the destination's own decisions: new account
IDs and tokens, connection credentials, and the destination revisions
that replace references the estate does not carry, such as an output
policy or an OpenPGP key. A protected bindings file holds them:

```json
{
  "schema_version": 1,
  "estate_sha256": "<the archive's SHA-256>",
  "members": {
    "partners/<source partner ID>.json": {
      "partner_id": "<new partner ID>", "admin_id": "<new administrator ID>",
      "--new-token-file": ".private/payroll-admin.token",
      "permissions": ["accounts_manage", "admin", "list", "read", "write"],
      "expected_authority_revision": 1, "expected_tenant_revision": 1
    },
    "partner-storage-limits/<source partner ID>-v<revision>.json": {"expected_revision": 0},
    "partner-storage-rules/<source tenant ID>-v<revision>.json": {"expected_revision": 0},
    "accounts/<source account ID>.json": {
      "account_id": "<new account ID>",
      "policy.namespace_root": "/",
      "policy.permissions": ["list", "read"],
      "--new-token-file": ".private/clerk.token"
    },
    "account-groups/<source group ID>.json": {"id": "<new group ID>"},
    "exchange-endpoints/<source endpoint ID>.json": {"endpoint_id": "<new endpoint ID>"},
    "connections/<source connection ID>-v<version>.json": {
      "host_public_file": "<path>", "key_file": "<path>", "key_public_file": "<path>"
    },
    "intake-policies/<source policy ID>-v<version>.json": {"expected_version": 0},
    "retention-policies/<source partner ID>-v<revision>.json": {"expected_revision": 0},
    "output-policies/<source policy ID>-v<version>.json": {"producer_id": "<destination account ID>"},
    "openpgp-keys/<source key ID>-v<version>.json": {"expected_version": 0}
  },
  "references": {
    "<source output policy ID>": {"id": "<destination ID>", "version": 1, "hash": "<definition hash>"}
  }
}
```

A member's bindings fill exactly the names its `required_bindings`
lists (`tar -xOf .private/estate.tar "$MEMBER" | jq .required_bindings`):
all of them and nothing else, so a bindings file cannot move a peer or
widen a permission the source recorded. A member with no entry is left
out and reported `unbound`. Workflows take no member entry.
A partner asks for what `partner-create` asks for: the new partner's
ID, its first administrator's account ID and token file, that
administrator's permissions, and the two revisions the destination's
`partner-list` reports (`authority_revision` and
`tenant_administration_revision`), which prove you reviewed the
directory as it is now. Its labels come from the source. The
permissions may be fewer than the source registration's
(`source_registration.permissions` in the member), never one more: a
wider list refuses the whole run before anything is made. Only a tenant
directory administrator can restore a partner; anyone else's run reports
it `refused`. The report's `partner_id` and `account_id` name the new
partner and its administrator, who then restores that partner's own
estate into it with the new token. A connection
restored in the same run replaces the exact source revision it came
from automatically, and `references`, keyed by source ID, covers the
rest. A token file holds a fresh 64-byte token, as
for `account-create`. An account group asks only for its new `id`. Its
members are the accounts this run restored, each as its new destination
account, like a team list where everyone who moved keeps their place;
the source accounts it could not map (not bound, so not brought) are
listed in the group's `members_left_out` and get nothing, and its new ID
is in `group_id`. The group's label must be free among the destination's
active groups. The partner's retention policy (how long files are kept at
least and when they become due for the sweep, `retention-policies/`) asks
for `expected_revision`, the destination's current policy revision (0 when
it never set one), because saving it replaces the destination's own rule,
as `set-retention-policy` would; leave it out and the destination keeps its
own. Its minimum and expiry come from the source, and the report's
`retention_revision` names the revision saved.
A partner's storage limit is like the shelf space written into a
roommate's contract: it follows that roommate to the new flat. The limit
of the exporting partner goes to the partner that runs the restore, and
any other to the partner that this run restored in its place. It asks for
`expected_revision`, the revision of the limit it replaces there: 0 for a
partner that never had one, as every newly made partner; otherwise
`partner-storage` shows it. The numbers come from the source, only a
tenant administrator can apply them, and the report names the partner
(`partner_id`) and the new revision (`limit_revision`). If the partner was
not restored yet, its limit waits (`waiting`). If the archive does not
carry the partner at all, because it had no registration, the limit stays
`unbound`: nobody can tell which partner took its place, so set it there
with `partner-storage-limit`. The rule for every partner needs no partner. It
asks for `expected_revision` too, the revision of the rule it replaces, 0 if
the destination has none. If a partner already stores more than its
limit in the source, leave its limit and the rule out until its files are restored,
because the destination would refuse the files beyond it. Legal holds are not in the
estate archive: they name files, so they travel with the files in
`estate-files-export --history` bundles and are placed again by
`estate-files-restore` ([carry each file's history](#carry-each-files-history)).
An exchange endpoint asks only for its new `endpoint_id`.
Its recipient and senders become the accounts this run restored, each
with its grant in the destination (its authority revision and root, as
the endpoint records them); senders the run could not map are listed in
`members_left_out`, and an endpoint whose recipient was not restored
waits (`waiting`) until a run restores that account. It is registered
under the same exchange settings the exchange commands take
(`--exchange-max-senders` and the rest, or `--exchange-enabled=false`,
which refuses it); its new ID is in `endpoint_id`. An intake policy asks for `expected_version`, the
destination's current intake version (0 when it has none), because
registering it changes what the whole destination partner accepts; leave
it out and the destination keeps its own. An output policy asks for the
destination account that produces its records, and a workflow whose
processing names that exact source policy is pointed at the restored one
automatically, as for connections. A processing step whose output is
checked against a revision of the partner's intake policy instead (the
older way to name an output check) is pointed at the intake policy
restored from exactly that revision. An OpenPGP key asks for
`expected_version` too (0 makes a new key in the destination), and a
workflow step that encrypts to that exact source key is pointed at the
restored one.
For an SFTP connection, bind the same receiver's host public key and a
new client key, then compare the restored connection's host fingerprint
(`connection-status`) with the member's `source_ssh_host_fingerprint`.
For a local folder, profile the destination's folder with
`connection-local-profile` and bind the three values it reports.
A connection that sends to S3, Azure Blob Storage, Google Cloud Storage,
SharePoint, SMB, JetStream or WebDAV asks for the destination's own files:
`send.s3.destination.ca_reference`, `send.s3.destination.secret_key_reference`
and `send.s3.destination.secret_key_sha256` for S3, and likewise for the
others. Server, bucket and folder come back as they were.

```sh
umask 077
freightctl estate-restore --tenant "$TENANT" --partner "$PARTNER" \
  --input .private/estate.tar --bindings-file .private/estate-bindings.json \
  > .private/estate-restore.json
jq '.counts, (.members[] | select(.outcome != "replayed") | {name, outcome, detail})' \
  .private/estate-restore.json
```

Before anything changes, the command verifies the whole archive, checks
that the bindings name that archive's SHA-256, and checks that every
binding fits its member. Any problem refuses the run with nothing made.
Then each member reports one outcome:

- `restored`: made now; `destination` names the new revision,
  `account_id` the new account, or `partner_id` and `account_id` a new
  partner and its first administrator.
- `replayed`: made by an earlier run with the same archive and
  bindings, and returned again unchanged. Each member's command uses an
  idempotency key made from the archive's SHA-256 and the member's name,
  so running again is safe.
- `unbound`: bindings or references are missing; `detail` names them.
- `waiting`: a schedule whose restored workflow is not yet approved in
  the destination, or whose recorded directory the destination does not
  have yet; `detail` says which.
- `kept`: a delivery receipt or a page of a run's history. It stays in
  the archive as evidence of what happened in the source; nothing is
  recreated from it, and it takes no bindings.
- `refused`: the destination said no, and `detail` says why. The command
  prints the whole report, then exits with an error.

The usual sequence is: run it, review and approve each restored workflow
with `workflow-approve`, make any directory it asks for, and run it
again so the schedules come back. Then review, approve and activate the
schedules as usual. Another run with the same files changes nothing. To
change something already made, use that resource's own commands:
editing its binding and running again refuses that member as a conflict
rather than making a second copy.

The restore runs under the destination account's own authority.
Accounts need an account manager, and connections need the right to
register them. Workflows and schedules become that account's own
drafts.

A restore is only finished when the restored work actually runs. The
encrypted-delivery proof (`TestEstateRestoreRebindsEncryptionKeys`) goes
end to end with a stock OpenSSH server standing in for the partner. That
server trusts only the destination's new client key, never the source's.
The restore binds that key and the server's host key, rebinds the
workflow to the restored connection and the restored OpenPGP key, and is
then approved with `workflow-approve`. `workflow-run` and `workflow-work`
then send a file. The server receives one file, named
`<delivery ID>-settlement.pgp` like every SFTP delivery, in one session
logged with the destination key's fingerprint. The partner's stock GnuPG
opens it to the exact bytes with its integrity check (`GOODMDC`) intact.
Before the approval the same run is refused. The processing proof
(`TestProcessingWorkflowCLIUsesApprovedTaskAndSeparateOutputRelease`)
does the same for a records workflow. Once approved, the estate-restored
workflow processes a destination input that the destination's intake
rules passed. Its output is held, checked against the destination's own
active output policy and released separately, and it ends byte-equal to
the source's output. There the output policy came from a `references`
entry, because the source had already revoked its own.
`TestEstateRestorePointsAProcessingWorkflowAtItsEstateOutputPolicy`
moves the whole setup with nothing but the estate: the source's intake
policy, its active producer-bound output policy and the approved
workflow between them. The bindings file names only the intake version
it replaces (0) and the destination producer; it has no `references`.
The restore registers both policies and drafts the workflow already
pointing at the new output policy, like a mover re-labelling each box
for the new address. A second run replays all three. After
`workflow-approve` the workflow turns a destination upload into held
records, which are checked against the restored output policy, released
separately and byte-equal to the source's.
`TestEstateRestorePointsAProcessingWorkflowAtItsEstateIntakeRevision`
does the same for a workflow checked against intake revision 2 of the
source. The destination checks its CSV upload under its own revision 1
first, then the restore registers the estate's revision 2 in its place
(`expected_version` 1) and points the workflow at it.

## Leave one installation for another, end to end

Moving house in one go: pack everything, check every box against its
label, unpack in the new place, and only then plug the appliances back in.
The commands are the ones above, in this order.

1. In the source, as a tenant directory administrator in the control
   partner: `estate-export` (accounts, groups, the tenant's other
   partners and what each may store, connections, policies, keys, workflows, schedules),
   `estate-files-export --history` (file bytes with their revisions,
   owners, modes and groups), `estate-receipts-export` and
   `estate-run-histories-export` (delivery receipts and run histories,
   continuing with `--delivery-after` or `--run-after` while they print
   `next`) and `audit-export-segments` (the signed audit records).
2. Check each with ordinary tools before relying on it: `estate-verify`,
   `tar -tf` and SHA-256 against each manifest, and
   `scripts/verify-audit-segments.py` with stock OpenSSL and the audit
   public key you kept separately.
3. In the destination (its own `init`, `setup-plan` and `setup`), write the
   bindings file: new IDs and tokens for each partner and account you
   bring, the same receivers' host keys with the destination's own new
   client keys for each connection. Run `estate-restore`, keep its report,
   and run `estate-files-restore --accounts <report>`. Restoring the
   receipt and run-history archives reports every member `kept`: they stay
   as evidence.
4. Review and approve each restored workflow with `workflow-approve`, run
   `estate-restore` again for the schedules, and approve and activate
   those as usual. Then the restored workflows run with the destination's
   own credentials.

`TestExitJourneyMovesAWorkspaceToACleanInstallation` walks exactly this
on real PostgreSQL: two clean installations (new databases, `init`, the
first-run plan and setup), a source that delivered a file to a task-owned
stock OpenSSH receiver by workflow and directly, every exit artifact
checked with stock tools, and a destination whose restored workflow,
approved there, delivers the restored file's exact bytes to the same
receiver signed in with the destination's own new key. The source's
active schedule comes back waiting for that approval; running the same
`estate-restore` again restores it, and activated in the destination only
after its time has passed, it still runs that occurrence (missed runs are
caught up within its deadline) and delivers the bytes once more with the
destination's key. It records each step's time. It is an assisted, automated run on one machine, not an
independent operator's adoption.

## Preserve evidence of an artifact exchange

Get the exchange ID and request hash from the ordinary authorized
`exchange-trace` result. Use `incoming` for the recipient view or
`outgoing` for the sender view. Put those exact values in a protected
request file with fields `exchange_id`, `direction`, and `request_hash`.

```sh
umask 077
freightctl exchange-trace-export --tenant "$TENANT" --partner "$PARTNER" \
  --request-file .private/exchange-evidence-request.json \
  --output .private/exchange-evidence.json
shasum -a 256 .private/exchange-evidence.json
jq '.evidence' .private/exchange-evidence.json
```

Compare the checksum with the export response. The
`freightctl-portable-exchange-evidence-v1` document preserves the
actor's authorized event references and the metadata state observed at
`checked_at`. A sender can retain its cancellation evidence after
recipient retrieval closes. Use a signed audit export to verify the
event IDs. Retrieval, receiver persistence and business processing
stay unknown in this availability evidence.
