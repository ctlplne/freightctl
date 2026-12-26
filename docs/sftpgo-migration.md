# Plan a migration from SFTPGo Community

Use an authorized SFTPGo Community format-17 provider dump. The interface was
exercised with SFTPGo Community 2.7.6. Start with the original backup under its
existing protections and place a private copy in an owner-controlled directory.
The export may contain password hashes, provider credentials, private paths and
command arguments. Keep the export and the generated report in protected storage.
The [SFTPGo dump API](https://github.com/drakkan/sftpgo/blob/v2.7.6/openapi/openapi.yaml#L3644)
can write the dump into SFTPGo's private backups directory.

```sh
umask 077
freightctl migration-plan-sftpgo --source-file .private/sftpgo-dump.json \
  > .private/sftpgo-migration-plan.json
```

The command reads a private regular file without following a final symlink. It
checks JSON structure, unique keys, and the dump format before writing the report.
This profile accepts up to 8 MiB, 32 nested levels and 300,000 JSON tokens. If an
export exceeds those bounds, ask the source administrator for separately scoped
exports. Include action definitions and rules in the same export so the planner
can join them. The command runs offline and writes only the report to standard
output.

The report binds each location to the exact export through `source_sha256`.
A JSON pointer such as `/event_rules/0/actions/1` means the second action entry
in the first rule. Review the corresponding location in the protected source.
Names, conditions, endpoint URLs and action option values stay out of the report.
Inventory rows distinguish fields that are absent, null, or present with a
record count. Counts cover the supplied bytes. Review source-level configuration
and the export's scope when reconciling the estate inventory.

- Rules retain their enabled or disabled source state and trigger type. An
  action edge records the source's order, failure behavior and synchronous flag.
  If the definition is missing, invalid or ambiguous, the link stays blocked.
- With unrestricted month and day-of-month fields, the planner expands the
  hours and weekdays into a finite UTC calendar. It supports single values,
  lists, ranges, wildcards and steps, and accepts weekday names like `Mon`.
  A row can contain up to 24 hours and seven weekdays, with each input field
  bounded to 128 bytes. Each source schedule gets its own row. Month or
  day-of-month restrictions and other trigger types remain visible for review.
  [SFTPGo schedule semantics](https://docs.sftpgo.com/latest/eventmanager/)
- The planner marks fragments `needs_input`. Review all rule filters and
  action effects. Choose the destination source, exact workflow revision,
  effective dates, missed-run policy and execution bounds. Check for overlapping
  rows before ordinary schedule review.
- In `access_records`, follow the references from users and administrators to
  roles and groups, and from users and groups to virtual folders. Primary,
  secondary and membership-only groups stay distinct. A managed group for an
  administrator is its own dependency type. Missing and duplicate definitions
  leave blocked rows. Review effective access and mount boundaries before
  choosing new accounts and re-enrolling credentials.
- API-key rows distinguish user scope from administrator scope. A key tied
  to one account has an owner dependency. An unbound key that can apply
  across the whole source scope stays `unsupported` and needs explicit
  account mapping. For shares, review the owner, read/write scope, selected
  paths, expiry, passphrase and access limits in the protected export before
  issuing replacement access.

## Prepare one schedule for ordinary review

Create a protected mapping file with `source_sha256` from the report,
`source_schedule` set to the exact schedule row's JSON pointer, and
`selection` containing the first draft of an ordinary schedule preview
request. Specify the destination workflow ID, version and hash, the source
directory and file selection, the current authority revision, the time
window, and the execution and missed-run bounds. Inside `selection.calendar`,
provide `starts_at`, `ends_at`, `gap_policy` and `fold_policy`. Leave
`time_zone`, `local_times`, `weekdays` and `holidays` empty so the
source calendar determines those fields.

```sh
umask 077
freightctl migration-prepare-sftpgo-calendar \
  --source-file .private/sftpgo-dump.json \
  --request-file .private/calendar-mapping.json \
  > .private/prepared-calendar.json
jq '.selection' .private/prepared-calendar.json > .private/schedule-preview.json
```

The preparer checks the exact dump fingerprint, schedule pointer and the
ordinary request shape. The result records the source rule's original state
and disposition, even when the chosen row is the supported part of a larger
rule. Use the selection through [ordinary schedule preview and approval](scheduled-workflows.md)
with the intended tenant and partner. That flow verifies the current
destination, workflow, authority, approval and custody state.

## Compare a source occurrence record

Add `--occurrences-file .private/source-occurrences.json` to the preparation
command when you have the source's full occurrence list for the selected
window. The protected record uses `schema_version: 1`, the same
`source_sha256` and `source_schedule`, matching `starts_at` and
`ends_at`, and an `occurrences` array of sorted, unique UTC timestamps at
whole-second precision. The window includes its start and excludes its end.
Use `[]` for an observed empty window. Choose a shorter window when either
calendar would exceed 512 occurrences.

The comparison reports the reference file's digest, the counts on each side,
and the exact UTC times that appear on only one side. An equal count can
hide a shifted run, so review `only_recorded` and `only_prepared` before
ordinary preview. This compares supplied timing evidence. Comparing file
selection, output bytes and downstream effects needs separate isolated
execution.

Stock export exercises cover disabled scheduled rules and their shared action,
a disabled user with a role, primary group and folder references, scoped
credentials, and a password-protected share. Effective permission and storage
translation, action conversion, and other triggers remain open. Complete
destination adoption needs isolated comparison of actual file selection,
schedules, byte outputs, failures and receipts, followed by reviewed cutover
and rollback.

## Copy an account's files and compare them

Planning explains the estate; copying moves it. Think of moving house with
an inventory: every box in the old house is opened only to be weighed and
fingerprinted, put in the same room of the new house, and written on the
list. The old house is left exactly as it was. Moving again only carries
boxes not yet on the list, and a walk-through later shows what changed,
appeared or vanished in the old house since.

Name the SFTPGo account in a protected file. The host key is pinned from a
file (for SFTPGo, `/var/lib/sftpgo/id_ed25519.pub` on its host); nothing is
trusted on first use. The account authenticates with an SSH key that you add
to it, never a password:

```json
{"schema_version": 1, "address": "127.0.0.1:2022", "user": "acme",
 "host_public_reference": "/etc/freightctl/sftpgo-host.pub",
 "key_reference": "/etc/freightctl/migration.key",
 "key_fingerprint": "SHA256:...", "root": "/"}
```

```sh
freightctl migration-copy-sftp --tenant "$tenant_id" --partner "$partner_id" \
  --token-file .private/migrator.token --source-file .private/acme-source.json \
  --wave "$(uuidgen | tr A-Z a-z)" --target /migrated/acme --out .private/acme-wave-1.json
freightctl migration-compare-sftp --tenant "$tenant_id" --partner "$partner_id" \
  --token-file .private/migrator.token --source-file .private/acme-source.json \
  --manifest .private/acme-wave-1.json --out .private/acme-compare-1.json
```

The copy walks the source read-only without following links. It creates the
target folder and its subfolders, and places each regular file at the same
relative path with its modification time and its exact SHA-256, after
checking the file did not change while it was read. Links, devices and files
over `--max-file-bytes` are listed as refused, never followed or truncated.
`--max-files` and `--max-bytes` bound a wave. Each file's acceptance is keyed
by the wave, its path, size and time, and a path that already holds a file
counts as copied only when that file has exactly the source's bytes.
Anything else is `refused_target_occupied` and is never overwritten. So
running the same wave again copies nothing twice, and a later wave (a new
wave UUID) copies only what is new. With `--progress`, a long wave reports on
standard error, at most every two seconds and once when it is done, how many
source entries are done and how many bytes this run copied, such as
`migration-copy-sftp: 120 of 2400 entries, 3145728 bytes copied`; the JSON
summary on standard output is unchanged.

The manifest (owner-only, never replaced) lists every entry with its
outcome: `copied`, `already_copied` or a `refused_…`/`deferred_…` reason.
The comparison re-reads every regular source file and names each one:

| Status | Meaning | Usual next step |
| --- | --- | --- |
| identical (counted) | The source still has the copied bytes and the target path still holds that copy | Nothing |
| `source_changed` | The source now has other bytes | Decide which copy is right before cut-over |
| `target_changed` | The target path holds another file or none | Investigate the target |
| `new_at_source` | A file the manifest does not list | Copy it in a delta wave |
| `gone_from_source` | A copied file the source no longer has | Decide whether the copy should stay |
| `not_copied` | Listed but refused or deferred | Resolve the refusal |

Copying needs a write credential for the target. Each comparison is also
filed with its wave in PostgreSQL, with every file it found different, so
anyone who may read the wave sees it in the browser or over HTTPS (see
[Read each comparison](#read-each-comparison)); the command prints its
`comparison_id`.

## Cut over and roll back

A finished copy is recorded in PostgreSQL as a **wave** (migration 115),
bound to the exact manifest it wrote by its SHA-256, with the source
account, the target folder and the counts. A wave moves only forward:
copied, then cut over, then (if needed) rolled back. Each step is written
once with its exact event, and a wave's identity never changes.

```sh
freightctl migration-cutover-sftp ... --manifest .private/acme-wave-1.json --out .private/acme-cutover.json
freightctl migration-rollback-sftp ... --manifest .private/acme-wave-1.json --out .private/acme-rollback.json
freightctl migration-rollback-sftp ... --manifest .private/acme-wave-1.json --carry-deletions --out .private/acme-rollback.json
```

- **Cut over** compares once more and files that comparison with the wave
  (purpose `cut_over`). Only when the incumbent and the copy are identical
  (no differences of any kind) does the wave go into effect, recording the
  digest of that comparison. Otherwise the comparison is written, the
  command fails and the wave stays copied. PostgreSQL itself refuses a
  cut-over that does not name a filed cut-over comparison of that wave
  which found every file identical, so a wave cannot be put in effect on a
  check, a comparison with differences, or a digest nobody filed. At most
  one wave per target folder is in effect at a time.
- **Roll back** carries back to the incumbent every file that appeared under
  the target since the copy, at the same relative path, and reads each one
  back to check its SHA-256. It never replaces a file the incumbent has: a
  file already there with exactly those bytes counts as returned; a
  different one is a conflict, as is a copied file that was replaced in
  freightctl after the copy. With any conflict the report lists it, the
  command fails and the wave stays cut over until an operator settles it;
  running it again then finishes. Only with no conflicts is the wave
  recorded as rolled back, with the count and the report's digest.
- **Files deleted in freightctl during the cut-over** (a partner took a copied
  file and deleted it) would reappear at the incumbent after a rollback and
  could be taken twice. The report always lists each one
  (`deleted_in_freightctl_kept_at_source`). With `--carry-deletions` the
  rollback also removes it from the incumbent, but only while the incumbent
  still holds exactly the copied bytes. It first renames the file to a
  private name beside it, checks the SHA-256 of what it renamed, and only
  then deletes it (`deleted_at_source`, or `already_deleted_at_source` on a
  later run). A copy someone changed at the incumbent is renamed back
  untouched and counted as a conflict (`conflict_changed_at_source`), so the
  wave stays cut over until an operator decides. The report's digest,
  recorded with the wave, binds every listed file.

Like moving house room by room: the walk-through must find both rooms
identical before you start living in the new one, and moving back carries
only what you brought in since. It never throws out anything of the old
house's own, and with `--carry-deletions` it throws out only the exact
things you used up while you lived in the new one.

## Freeze cut-overs for a while

Some weeks nothing should change: month-end close, a holiday, an audit.
Think of a shop that does not move house in its busiest week: the dates go
on the calendar, and until they pass the movers will not start, however
ready the boxes are. An account manager declares a **freeze window** for the
partner, and while one is in force PostgreSQL refuses every cut-over of the
partner's waves (migration 172). Rolling back stays allowed, because it
restores the state everyone already knew. Copying and comparing go on as
usual, so the wave is ready when the window ends.

```sh
freightctl migration-freeze-declare --tenant "$tenant_id" --partner "$partner_id" \
  --token-file .private/manager.token --idempotency-key close-2026-12 \
  --starts-at 2026-12-28T00:00:00Z --ends-at 2027-01-04T00:00:00Z --reason "Year-end close"
freightctl migration-freeze-list --tenant "$tenant_id" --partner "$partner_id" --token-file .private/migrator.token
freightctl migration-freeze-cancel --tenant "$tenant_id" --partner "$partner_id" \
  --token-file .private/manager.token --window "$window_id"
```

Times are UTC, to the second. A window ends after it starts, in the future,
at most 90 days later, and carries a reason on one line (up to 500 bytes).
The same key declares the same window, so repeating the command answers
it again with `replayed: true`; the same key with other dates or reason is
refused as a conflict. A window can be cancelled until it ends; it is never
edited or deleted, and both acts are kept with their events. During a
window `migration-cutover-sftp` still compares and files its comparison,
then stops with `a migration freeze window is in force until … (reason);
cut over after it ends`, and the wave stays copied.

A freeze stops cut-overs, not the partner's other work. To stop new
automated work for the partner while you move, and to see when what is
already under way has finished, use [pause and drain](partner-automation.md).

Every account of the partner sees the windows: on the **Migration** tab
(a notice says while cut-overs are frozen) and over HTTPS. Account managers
also declare and cancel them there.

```sh
curl --cacert ca.pem -H "Authorization: Bearer $(cat manager.token)" -H "Idempotency-Key: close-2026-12" \
  -H "Content-Type: application/json" \
  --data '{"starts_at":"2026-12-28T00:00:00Z","ends_at":"2027-01-04T00:00:00Z","reason":"Year-end close"}' \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/migration-freeze-windows"
curl --cacert ca.pem -X POST -H "Authorization: Bearer $(cat manager.token)" -H "Idempotency-Key: end-close-2026-12" \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/migration-freeze-windows/$window/cancel"
```

Declaring answers `201` (or `200` with `replayed: true`); a window carries
its `state`: `upcoming`, `in_force`, `ended` or `cancelled`. A list answers
`windows`, latest start first, and `next` when there are more. Bad dates or
paging answer `400` `invalid_migration_freeze`; an account that is not an
account manager gets `403` `permission_denied`; cancelling a window that has
ended answers `409` `operation_state_conflict`.

## See where each wave stands

The account that copies sees its own waves, newest first, on the
**Migration** tab in the browser (any account that may write) and over
HTTPS. Each row names the folder, the old server account it came from
(user, address, root and host key), how many files and bytes were copied
and refused, and where it stands: copied (not in effect yet), in effect
since the cut-over, or rolled back with the number of files carried back.
**Show older waves** fetches the next 25.

```sh
curl --cacert ca.pem -H "Authorization: Bearer $(cat operator.token)" \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/migration-waves?limit=25"
curl --cacert ca.pem -H "Authorization: Bearer $(cat operator.token)" \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/migration-waves/$wave"
```

A page answers `waves` and, when there are more, `next`: pass it as
`after` for the following page. A `limit` outside 1 to 100, or an `after`
that is not one of your waves, answers 400 `invalid_migration_wave`;
another account's wave answers 404. The contract is
[api/migration-waves.openapi.json](api/migration-waves.openapi.json).
Copying, comparing, cutting over and rolling back stay the commands above,
because each signs in to the old server with credentials on the operator's
host.

## Read each comparison

Every comparison of a wave is filed with it (migration 170): each check
`migration-compare-sftp` runs and the last look each cut-over takes. Think
of the moving-house checklist being filed with the move each time someone
walks through both houses: when they looked, why, how many rooms matched,
and exactly which did not. Whoever decides whether to cut over reads it
without the operator's own copy of the report.

On the **Migration** tab, **Show comparisons** beside a wave lists its
comparisons, newest first, in plain words ("Checked on 2026-12-19 21:02
UTC: 2 identical, 3 different (1 changed at the old server, 2 new at the
old server)"). **Show differences** lists the files that one found
different, in the report's path order, 100 at a time, each with what
differs and the usual next step from the table above. A file name from the
old server is shown exactly, with control characters such as a line break
written out (`\u000a`), so a name cannot hide part of itself.

```sh
curl --cacert ca.pem -H "Authorization: Bearer $(cat operator.token)" \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/migration-waves/$wave/comparisons?limit=25"
curl --cacert ca.pem -H "Authorization: Bearer $(cat operator.token)" \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/migration-waves/$wave/comparisons/$comparison?limit=100"
```

A comparison names its `purpose` (`check` or `cut_over`), the SHA-256 of
its report as written (`report_sha256`, the same digest a cut-over records
on the wave), `checked_at`, and how many files were `identical`,
`source_changed`, `target_changed`, `new_at_source`, `gone_from_source` or
`not_copied`. A page of comparisons answers `comparisons` and, when there
are more, `next` to pass as `after`. One comparison answers itself and
`differences`, each with its `ordinal`, `path` (relative to the old
server's root, as in the report: bytes that are not UTF-8 read U+FFFD),
`status` and digests (`source_sha256` only for a file changed at the old
server; `copied_sha256` only for a file that was copied). When there are
more, `next` is the ordinal to pass as `after`. A `limit` outside 1 to 100
for comparisons or 1 to 500 for differences, or an `after` that is not one
of this wave's comparisons or lies beyond its differences, answers 400
`invalid_migration_comparison`. Another account's wave answers 404. Times
are in UTC.

A filed comparison is kept exactly as filed. Its ID comes from the wave
and the report's SHA-256, so filing the same report again returns the
first record. PostgreSQL refuses any change or removal, a comparison
without its exact event, one whose differences do not match its counts,
and a difference added to it later, even from a session that bypasses
freightctl.

## Import accounts first, then copy as each account

Import gives each selected SFTPGo user a freightctl account that opens the
same rooms its old key did, and no more:

```sh
freightctl migration-import-sftpgo-accounts --tenant "$tenant_id" --partner "$partner_id" \
  --token-file .private/manager.token \
  --source-file .private/sftpgo-dump.json --users acme,globex \
  --target-root /accounts --token-dir .private/imported --out .private/import.json
```

- Each user's root is `<target-root>/<username>`, created with mode 0770 so
  the account (which did not exist yet when its folder was made) can work in
  it and owns everything it creates there.
- Root permissions map one to one: `list` to list, `download` to read,
  `upload` and `overwrite` to write, and creating, renaming or deleting
  entries to `manage_paths`; `*` is all four. A permission with no
  equivalent (`chmod`, `chown`, `create_symlinks`, …) is listed, never
  widened into something else.
- The manager registers [SSH public keys](ssh-keys.md) under the same
  permissions as a manual enrollment. No database administrator reference
  is needed. Review each account's skipped items before cutover. These include
  unsupported keys, keys with authorization options, keys owned by another
  account and keys removed earlier. Ask affected partners to generate a new pair
  and register its public half. For accepted keys the partner keeps the same
  username because the import sets the SFTPGo username as the account's SFTP
  login alias (migration 117). Start the listener with
  `--sftp-login-alias-scope <tenant>/<partner>` and a plain username is
  resolved in that one partner only, to that account, whose registered key
  must still verify. The full login `<tenant>.<partner>.<account>`
  (`sftp_login` in the report) keeps working. An alias is set once by an
  account manager, one per account, and cannot be repointed or removed by
  the runtime role. Only the server's address changes for the partner;
  served with the old server's host keys
  ([Keep the old server's host keys](#keep-the-old-servers-host-keys)), the
  key partners pinned stays the same too.
- Each account gets a new 64-character token in `--token-dir` (a new 0700
  folder). Passwords are never migrated.
- Disabled users are skipped. Per-folder permissions below the root,
  virtual folders, groups, quotas, expiry dates and filters are listed under
  `not_imported` for review.
- Running the import again finds the same accounts (derived ids) and keys and
  changes nothing.

Then copy each user's files **with its own new token** into its own root
(`--target /`), so the account owns them, and compare, cut over and roll
back as above with that same token. freightctl has no way to give an
existing file to another account: whoever stores a file owns it.

## Keep the old server's host keys

Partners' SFTP clients remember the old server's host key, like a doorman
who knows the building's face. If the same address suddenly shows another
key, every client stops with a "host key changed" warning, and each partner
must be told to accept the new one. To move without that, freightctl can
answer with the old server's own host keys.

Copy SFTPGo's private host keys (`/var/lib/sftpgo/id_ed25519`,
`id_ecdsa` and `id_rsa` on its host) into protected files on the freightctl
host (owner-only, mode 0600), then give the Ed25519 key as the host key and
the others as transition keys:

```sh
umask 077
freightctl serve-sftp … --ssh-host-key-file .private/sftpgo-id_ed25519 \
  --ssh-transition-host-key-file .private/sftpgo-id_ecdsa \
  --ssh-transition-host-key-file .private/sftpgo-id_rsa
ssh-keyscan -p "$port" 127.0.0.1 | ssh-keygen -lf -   # compare with the old server's
```

The host key stays Ed25519. A transition key may be ECDSA P-256 or RSA of
3072 to 8192 bits, at most one of each type: an SSH server shows one key
per type, and each client picks a type it already knows for the address, so
every pinned key keeps matching. Weaker keys (RSA under 3072 bits) and a
second key of a type are refused at start. Once the address points at
freightctl, partners connect with the pins they already have. To replace the
old keys later without a host key warning, announce the next key first
([Rotate the host key without a warning](protocols/sftp.md#rotate-the-host-key-without-a-warning)).

`TestMigrationCopiesAndComparesAStockSFTPGoEstate` serves SFTPGo's own three
host keys from freightctl and connects with stock `sftp` pinned to SFTPGo's
Ed25519 key, then to its ECDSA key alone and its RSA key alone.

## Translate upload hooks into notifications

SFTPGo event rules that fire on **upload** and run an **HTTP POST** action
become [notification](notifications.md) subscription drafts, one per
imported user the rule covers:

```sh
freightctl migration-translate-sftpgo-rules --source-file .private/sftpgo-dump.json \
  --users acme,globex --target-root /accounts --out .private/notification-drafts.json
```

The command only reads the dump and writes a new private file. A draft's
`request` is the subscription:

- folder `<target-root>/<user>/<dir>`;
- file-name regex from the glob in the last segment of the rule's path
  pattern (`/invoices/*.csv` becomes folder `/accounts/acme/invoices` and
  regex `^.*\.csv$`);
- the hook's host name, port and path.

No path pattern means the user's whole folder, recursively.

`needs_input` lists what only you can supply:

- the CA of the receiver's certificate,
- a new signing secret shared with the receiver,
- the receiver's full DNS name, if the old hook used a short one that only its
  own network understands,
- a [network rule](networks.md), if the hook's address is in a private network.

Fill them in, then run `notification-subscribe` with the request.

`not_translated` lists what changes and is never approximated:

- SFTPGo's body template, custom headers, query string and HTTP sign-in
  (freightctl sends its own signed JSON, so **the receiver must accept
  that format**);
- other events in the same rule;
- protocol, size, group and role conditions;
- synchronous execution (freightctl notifies after the file is safely
  stored and never blocks the upload).

**Email** actions on the same rules become mail subscription drafts, one
per recipient address (templated recipients are listed as unsupported).
`needs_input` names the relay, its CA, the sender address and any sign-in;
`not_translated` lists subject and body templates, blind copies and
attachments: freightctl never mails file contents.

Rules it cannot translate are listed as `unsupported` with a reason:

- a glob outside the last path segment;
- inverse matches;
- a method other than POST;
- failure actions.

Disabled rules are skipped. Other action types (commands, email,
filesystem actions, …) stay in the plan from `migration-plan-sftpgo` for
review.
