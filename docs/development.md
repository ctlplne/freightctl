# Local custody development

For the one-time first tenant, partner and administrator commands, start with [first-run enrollment](first-run.md). The low-level enrollment commands below remain available to explicit deployment administrators for development and maintenance.

This is an assisted development profile, not a production installer. It needs Docker, Python 3, stock curl and Go; `scripts/go.sh` selects Go 1.27.4 and keeps downloads/build caches in ignored `.cache/`. Initial dependency acquisition needs internet access. It does not claim a disconnected installation bundle.

Run at the repository root on local main:

```sh
python3 scripts/dev-db.py
sh scripts/go.sh run ./cmd/freightctl init
sh scripts/go.sh test ./...
sh scripts/integration.sh -race
python3 scripts/qualify-https.py
```

The database helper creates or reuses only `freightctl-postgres-v1`, its named volume, and loopback port 25432. It checks the workspace label before reusing a container. Do not remove that volume or credentials to fix a test. PostgreSQL superuser and runtime passwords are separate files in mode-0700 `.private/`, with mode 0600 on each credential. Plain database transport is restricted to this loopback development fixture; production database transport and deployment qualification remain open.

`init` applies checksum-tracked schema migrations with the protected admin connection reference. Runtime service connections use `freightctl_runtime`: it cannot own tables, bypass row policies, modify the journal or administer roles. Each request selects a tenant and partner inside a transaction and authenticates a credential within that scope. Changing URL identifiers does not grant permission. Direct SQL tests deliberately try to break these boundaries.

The HTTPS qualification command builds a real binary, creates synthetic scoped identities and a short-lived loopback certificate, runs stock curl with explicit certificate trust, and compares downloaded bytes independently in Python. It tests repeat/conflicting requests, ranges, isolation, bad digests and process restart. Credentials are passed through protected header files, never command-line token strings. It stops only its own server process. It retains private fixtures and native outputs in ignored directories and writes a safe manifest of hashes, results and limits.

For an interactive development service, create credentials without printing them:

```sh
sh scripts/go.sh run ./cmd/freightctl token --token-file .private/partner.token
sh scripts/go.sh run ./cmd/freightctl enroll --tenant 11111111-1111-4111-8111-111111111111 --partner 22222222-2222-4222-8222-222222222222 --token-file .private/partner.token
sh scripts/go.sh run ./cmd/freightctl dev-cert
sh scripts/go.sh run ./cmd/freightctl serve
```

Token and certificate commands refuse to overwrite existing files. Legacy bootstrap enrollment requires an explicit administrator command; a repeated enrollment is rejected. The one-time `setup-plan`/`setup` path provides exact first-run replay and a browser workspace reference. The scoped account lifecycle below provides idempotent ordinary account commands. General partner lifecycle, invitations/providers and delegated onboarding remain required work.

An upload uses `POST /v1/tenants/{tenant}/partners/{partner}/files`, a scoped bearer token, `Idempotency-Key`, `X-File-Size`, and a lowercase hex `X-Content-SHA256`. The request contains bytes directly. The same key, length, digest and policy returns the original accepted file; changed meaning returns 409. The response means bytes and directory were synced and metadata committed on this local persistence profile. It does not mean malware scanned, independently signed, delivered to a partner, or imported by a business system.

`GET .../files/{id}` verifies the exact stored revision before streaming and supports HTTP ranges. `GET .../events` returns the most recent 100 scoped events. A download-authorized event records permission to begin retrieval; it does not prove the recipient consumed the complete file. Event pagination and whole-estate export remain open; the bounded signed export below is implemented.

Default file admission is 64 MiB, configured with `--max-file-bytes` up to the current engineering limit of 1 GiB. `--max-stored-bytes` defaults to 1 GiB across the single storage root, including retained orphans. Initial admission serializes staging using PostgreSQL and caps root entries at 10,000 to bound directory accounting. These are operational development limits, not edition limits or performance claims; scalable reservations, configurable entry quotas and tenant fairness remain open. Incomplete staging is removed on ordinary errors. A crash or uncertain SQL commit may retain bytes. They count against capacity and cannot be downloaded without accepted metadata; the read-only reconciliation tool below observes them without adopting or deleting them.

The custody root must be private (0700) before opening an existing directory. The service refuses broad permissions instead of silently changing them. Stored revisions are sealed 0400 and use generated identities, not client filesystem paths. A host administrator can still change storage; local integrity checks detect changed bytes but cannot protect against a malicious host controlling the service.

Inspect custody after an interruption through the same scoped service:

```sh
sh scripts/go.sh run ./cmd/freightctl reconcile --tenant 11111111-1111-4111-8111-111111111111 --partner 22222222-2222-4222-8222-222222222222 --token-file .private/partner.token
```

`GET .../custody/reconcile` produces the same read-only report over HTTPS. It distinguishes verified revisions, missing bytes, changed bytes, unsafe entries and bytes without an accepted SQL record. Unknown names are represented by a digest instead of echoed into diagnostics. A report never deletes or adopts data. An unreferenced object may be partial, fully staged, or the result of an uncertain commit; an operator must not treat it as a ready-to-send file.

Reconciliation authenticates before inventory, waits on the same staging lock, and rechecks authority before returning. An active staging operation therefore cannot be mistaken for an orphan. The operation has a ten-second deadline, a 10,000-entry inventory bound, a 200-entry response bound with explicit truncation, and a configured hash budget (`--reconcile-max-bytes`, default 64 MiB, bounded by custody quota). Failed integrity checks consume the attempt budget too. `not_checked_budget` means unknown, never healthy. Counts cover the bounded inventory even when detailed entries are truncated. `consistent` describes this scoped snapshot only; it is not transfer readiness or an HA/storage durability guarantee. The current global staging lock can delay uploads while a reconciliation runs; scalable reservations and separate operational capacity remain open.

The stock-curl harness also kills its own server during a rate-limited upload, observes an actual partial staging object, restarts, checks that reconciliation reports it, confirms download still returns 404, and retries the request into a new accepted revision. It preserves the old unreferenced object and its quota cost. Crashes after syncing but before committing SQL, ambiguous commit outcomes, automatic cleanup and approved recovery are separate open gates.

`python3 scripts/check-records.py` validates qualification bookkeeping. `python3 scripts/test-native-evidence.py` checks that retries cannot overwrite native evidence and that missing or changed output cannot produce a passing qualification. No test is silently skipped when integration credentials are absent. A passing foundation exercise does not close any of GOAL.md's complete journeys.

## Signed audit snapshots

Create a dedicated audit identity explicitly; this does not upload a key or publish a verification key:

```sh
sh scripts/go.sh run ./cmd/freightctl audit-keygen --audit-key-file .private/audit-signing.key --audit-public-file .private/audit-signing.pub
sh scripts/go.sh run ./cmd/freightctl audit-export --tenant 11111111-1111-4111-8111-111111111111 --partner 22222222-2222-4222-8222-222222222222 --token-file .private/partner.token --audit-key-file .private/audit-signing.key --output .private/audit-export.json
python3 scripts/verify-audit.py --export .private/audit-export.json --trusted-key .private/audit-signing.pub --tenant 11111111-1111-4111-8111-111111111111 --partner 22222222-2222-4222-8222-222222222222
```

Start the server with `--audit-key-file .private/audit-signing.key` to enable `GET .../audit/export`. Without a configured identity the export fails; ordinary journaled custody does not depend on this optional export-signing configuration. Direct cryptographic operations stay in `internal/crypto`. The format uses Ed25519, PKCS8 private-key references and a SHA-256 fingerprint of the public SubjectPublicKeyInfo DER. This is an algorithm and format choice, not a FIPS or external key-custody certification.

The signed payload is base64 encoded so JSON presentation cannot change its exact bytes. It records tenant, partner, snapshot identity and database transaction time, deterministic event count, actors, resources and original event data from one repeatable-read view. The current journal is metadata; it does not contain file contents or credential values. The verifier requires an independently trusted public key and the expected tenant/partner. An embedded key is only a hint: trusting a key supplied by an unknown artifact would let an attacker sign a replacement with their own identity.

Export rechecks live authority after capturing the snapshot and before returning it. It commits `AuditSnapshotPrepared`, bound to the exact payload digest, event count and signing identity, before releasing the artifact. A failed journal write or revoked credential returns no artifact. Preparation does not prove receipt, retrieval or business acceptance. The CLI stages and syncs a complete mode-0400 artifact, then uses an atomic hard link to publish a new output without overwriting. Unsupported filesystems fail explicitly. Key generation also refuses existing paths; an error can leave a newly created private identity that must be preserved and inspected, rather than silently replaced.

Default export budgets are 10,000 events and 8 MiB before base64 encoding. Administrator flags `--audit-max-events` and `--audit-max-bytes` can select up to 100,000 events and 16 MiB within this implementation's bounded in-memory profile. Reaching a budget fails the export; it never presents a truncated snapshot as complete. API signing has one admission slot and a ten-second deadline. Larger asynchronous/segmented exports, long-term protected retention, key rotation, external key services, native platform custody and whole-estate portability remain required work.

For a payload-free fixed count report, write the bounded UTC selectors described in [operator audit history](protocols/audit-history.md) to a protected JSON file. Run `freightctl audit-report-export --request-file <selectors.json> --audit-key-file <audit-signing.key> --output <new-report.json>` with the same tenant, partner and token flags. `python3 scripts/verify-audit.py --export <new-report.json> --trusted-key <audit-signing.pub> --tenant <tenant> --partner <partner> --report-request <selectors.json>` checks the signature using stock OpenSSL and recounts the signed event metadata against the separately supplied selectors. Keep both files and the independently trusted public key; the embedded key alone does not establish trust.

To reuse selectors, put a definition such as `{"request_key":"morning-2026","name":"Morning exchange","kinds":["FileAccepted","DeliveryTransitioned"],"window_seconds":86400}` in a protected mode-0600 JSON file. Optional `actor_id` and `resource_id` are exact UUID filters. `freightctl audit-report-definition-save --request-file <definition.json>` stores an immutable, actor-owned definition under root `audit_read`. The same request key and selectors replay the original receipt; changed selectors with that key fail. `freightctl audit-report-definition-list` and `freightctl audit-report-definition-status --report-definition-id <id>` read it. `freightctl audit-report-definition-export --report-definition-id <id> --audit-key-file <audit-signing.key> --output <new-report.json>` resolves the rolling window against current PostgreSQL time, then writes `<new-report.json>.selectors.json` and signs the exact event metadata. The browser provides the same save, list and run controls and offers both files. Supply the selector file to `verify-audit.py` as `--report-request` and a separately trusted public key as `--trusted-key`. Delivery of signed scheduled results is still open.

To run a saved definition on a fixed UTC clock, write a plan such as `{"request_key":"daily-0800","definition_id":"<definition-id>","first_due":"2026-12-04T08:00:00Z","every_seconds":86400,"late_grace_seconds":900}` to a protected mode-0600 file and run `freightctl audit-report-schedule-create --request-file <plan.json>`. Think of it as an alarm clock: each ring is one due instant, and the report covers the definition's window that ends exactly at that instant. `freightctl audit-report-schedule-work --audit-key-file <audit-signing.key>` is the unattended worker. Each poll (`--schedule-poll`, 1s to 1m) takes a short PostgreSQL lease (`--report-lease`, 2s to 2m) on a due instant, signs that window and stores the exact signed bytes. The same transaction advances the schedule, so one window never yields two results. If the worker stops, its lease expires and another worker may retry within the grace period. After grace, the window is journaled as `missed` and never backfilled or counted as a success. The worker prints one JSON line per `completed`, `missed`, `contended` or `run_failed` outcome. It stops immediately if signing is unconfigured or the token loses root `audit_read`. `--max-polls` bounds a run. `audit-report-schedule-list`, `audit-report-schedule-status --report-schedule-id <id>`, and `audit-report-schedule-pause` or `audit-report-schedule-resume --report-schedule-id <id> --expected-revision <n>` manage plans. A stale revision is refused. `freightctl audit-report-schedule-result-export --report-schedule-id <id> --report-due <UTC due> --output <new-report.json>` writes the retained signed bytes and `<new-report.json>.selectors.json`. Verify them with `verify-audit.py` as above. HTTPS offers the same controls under `/audit/activity/schedules` (see [audit history](protocols/audit-history.md)). The browser's Scheduled reports section can create, list, pause, resume and save a retained result with its selectors, but it never signs. Results are retained without an expiry policy today. Recipient delivery and a supervised service unit remain open.

The signature detects changes after signing. It does not prove a database superuser did not alter history before the snapshot, stop a compromised host from using its local key, or protect an artifact somebody deletes. Independent retention and stronger key custody are separate open gates. Secret-file reads use bounded buffers with best-effort memory locking and clearing; parsed library objects and process-dump protections still have platform limits to qualify.

Migration 3 bounds journal kind and payload sizes in SQL, while the application applies a tighter append budget. Every scoped operation locks the domain relations and checks their forced row policies before authentication. A concurrent policy change waits for that transaction; a disabled policy causes the running store to fail closed. These checks protect the tested application boundary. PostgreSQL superusers and host administrators remain trusted deployment authorities.

## Virtual folders and scoped accounts

Client folder names are records in PostgreSQL. A name such as `/inbox/payroll.csv` points to an immutable custody file ID; it is never passed to the host filesystem. Create a different file revision to replace contents. Renaming a folder changes the index and appends events while leaving those bytes intact. Removal creates a tombstone; accepted bytes and publication history remain retained. Approved recovery and retention policies are still required.

Enrollment supports `--permissions read,list` and `--namespace-root /inbox`. This mounts the existing partner folder `/inbox` as the account's `/`. Existing identities retain their previous grants. New development administrators receive the twenty grants listed below; explicitly select the minimum permissions for a restricted account. The development bootstrap is still an administrator operation. Identity creation/rotation through a delegated operator UI remains open.

| Permission | Effect |
| --- | --- |
| `read` | Read an authorized immutable file revision. |
| `write` | Create folders and publish new contents at an authorized path. |
| `list` | Inspect names and metadata under the mounted root. |
| `manage_paths` | Rename, remove, or change supported mode/time attributes. |
| `inspect` | Run custody reconciliation; the current global report also requires root `/`. |
| `audit_read` | Read scoped events and signed snapshots; these global views also require root `/`. |
| `admin` | Bypass owner/group mode bits within the mounted namespace. Other operation grants and the mount still apply. |
| `scanner_manage` | Enroll/revoke exact local scanner profiles; admin and root mount also required. |
| `pgp_manage` | Register/revoke exact partner public signer versions; admin and root mount also required. |
| `connections_manage` | Review and approve the initial local outbound connection definition, together with admin authority. |
| `deliver` | Inspect and execute this actor's approved outbound intent, together with source read authority. |
| `workflow_manage` | Create and compare typed draft workflow versions using this actor's registered connection references. |
| `workflow_approve` | Approve or revoke an exact workflow definition and state revision. |
| `workflow_execute` | Create/dispatch/cancel authorized frozen runs; read and deliver grants remain separate. |
| `ai_manage` | Register/revoke exact administrator-selected assistance profiles; admin grant also required. |
| `ai_use` | Prepare/read authorized assistance contexts and request bounded generation when enabled. |
| `ai_disclose` | Approve the exact context hash/state for disclosure; does not approve workflows. |
| `intake_manage` | Register/revoke the partner intake policy; root admin authority also required. |
| `check_run` | Validate this actor’s held immutable revision under the current bound policy; read also required. |
| `check_release` | Approve exact passing bytes/policy/report for publication; read/write also required. |

Virtual modes use owner bits for the creating actor and group bits for other authorized actors in the same partner. They do not create host users or POSIX groups. Tenant/partner SQL policies still isolate a mode-0777 file. Setstat requires owner or admin authority; replacement requires write authority, parent search/write bits and the expected path revision. Current authority is checked again before commit. A changed account policy increments its authority revision, invalidating an in-flight operation that used the old policy.

`GET .../identity` and the `identity` CLI command return current grants, authority revision and the future SSH username. They return a digest of the mount policy rather than exposing a hidden parent prefix. The current SSH key lifecycle and loopback SFTP commands are described in [the SFTP profile](protocols/sftp.md).

Namespace HTTPS routes use the same bearer token and tenant/partner URL prefix as custody:

| Route | Contract |
| --- | --- |
| `POST .../namespace/commands` | Strict JSON command, `Idempotency-Key`; mkdir, publish, file copy, rename, remove, rmdir, setstat, properties,move_tree,complete remove_tree,full copy_tree and shallow copy_dir. Tree commands require exact expected_entry_id/revision. Collection replacement additionally requires replace:true,target_entry_id/target_revision,current management and complete actual target-tree authority. |
| `POST .../namespace/receipts` | Read-only original typed command plus its exact original `Idempotency-Key`;recover actor-private historical commit metadata,including after removal,without executing or needing current paths/custody. Current read/list/original operation grants and the original mount/authority meaning are required. |
| `GET .../namespace/stat?path=...` | Inspect one virtual entry and its current revision. |
| `GET .../namespace/properties?path=...` | Explicit authorized single-entry property-content snapshot; ordinary stat/list omit XML values. |
| `GET .../namespace/entries?path=...&limit=100&after=...` | Keyset page of immediate children; maximum 1,000 per page. |
| `PUT .../namespace/file?path=...` | Same size/digest/key upload contract; `If-Match-Revision` required to replace an existing file. |
| `GET .../namespace/file?path=...` | Verified immutable contents, with HTTP ranges. |

URL-encode query values. Paths are case-sensitive NFC Unicode, absolute within the mounted root, at most 1,024 bytes after combining mount and name, and at most 255 bytes per component. Traversal components, repeated/trailing separators, controls, backslashes, drive syntax, trailing dots/spaces and Windows device names are rejected. Names do not become host paths on any platform. This naming policy does not establish native Windows qualification.

A command JSON file can be submitted through `namespace --request-file .private/command.json --idempotency-key stable-operation-id` with tenant, partner and token references. For example, `{"operation":"mkdir","path":"/inbox","mode":504}` creates a mode-0770 folder. Mutations of existing entries require `expected_revision` from stat. Rename replacement additionally requires `replace` and the target's `target_revision`. A retry returns the original actor-scoped receipt; changed meaning returns 409. Independent file and folder operations may use different keys. Unicode and timestamp normalization happen before retry hashing.

For a lost response,use `namespace-receipt --request-file .private/command.json
--idempotency-key stable-operation-id` with those same references and the exact
original command meaning. This opens no custody storage and executes no command.
The [typed receipt contract](api/namespace-receipts.openapi.json) returns
`namespace-command-receipt-v1`, `original-commit-not-current-state`,the original
result and its `NamespaceCommandCompleted` event. `result.replayed` stays false:
it is the saved original result,not a new execution. The result's entry event is
the original mapping transition;the completed event identifies its command
receipt. An old created entry can be removed now;an old removed entry can have
a new replacement now. Neither receipt asserts current names,byte availability,
delivery,business acceptance,forwarding or execution authority. Read current
state separately when authorized. The read emits no events,intents,commands or
mapping transitions,and does not recreate a deleted path.

The lookup requires current read/list plus the original operation's grants:
write for mkdir/publish/copy/copy_tree/copy_dir;manage_paths for rename/remove/
rmdir/setstat/move_tree/remove_tree;both write and manage_paths for properties
or any copy overwrite. Actor RLS and the existing request hash bind tenant,
partner,identity,mount,authority revision and all normalized command options.
Unknown keys,other actors or valid changed command/mount/authority meanings yield
404 after current authorization. Malformed controls and invalid typed semantics
remain refused. Missing current grants or invalid/revoked
credentials fail normally. Keep the original command file,16KiB/key bounds and
protected credential references;duplicate/aliased fields,trailing data,root null
and ambiguous keys remain refused. Browser POST uses the ordinary session,
same-origin and CSRF checks. This adds no schema or inference requirement.

The active-entry default is 10,000 per partner (`--namespace-max-entries`); one subtree move is bounded to 1,000 entries, command JSON to 16 KiB and path-command duration to ten seconds. No sparse writes, links, mounts onto host directories, arbitrary ownership assignment, recursive unbounded mutation or automatic deletion is offered. Larger estates and configurable reservations remain open.

Direct `GET .../files/{id}` follows the same mount and current mode checks. For non-admin identities an archived revision is readable only through a live permitted namespace entry; unlisted IDs cannot escape the mount. Root admins can inspect retained custody. A root non-admin can access its own never-published raw upload; publishing it brings it under the namespace rules. Mounted identities cannot create raw unbound uploads. Global event/export/reconciliation views fail rather than leaking names outside a mount.

Migration 4 adds namespace projections/history/command receipts, actor-scoped upload keys, account policy revisions and the future SSH public-key registry. Checksummed migrations 1–3 remain unchanged. The SFTP adapter uses these same namespace rules. Its loopback server, transfer-close behavior and stock OpenSSH exercise are documented in [the SFTP profile](protocols/sftp.md); the first outbound intent profile is described separately below. Broader adapters, enterprise peers and ordinary-operator resume qualification remain open.

`python3 scripts/qualify-foundation.py` retains native module, vet, unit/race, PostgreSQL/race, bounded name/path fuzzing, stock-curl, OpenSSH SFTP/scp and independent OpenSSL outputs with exact source hashes. This is a repeatable foundation check, not a release or complete-journey qualification.

## Durable upload tickets

[Resumable upload tickets](protocols/resumable-uploads.md) describe the shared HTTPS/CLI/SFTP/FTPS flow, exact progress receipts, storage binding, completion and limits. Migrations 5–6 add immutable checkpoints, actor-private command receipts and a persistent storage reference. The namespace reserves `.freightctl` for protocol controls. Existing source, credentials and accepted bytes remain retained; no orphan is adopted automatically.

## Outbound delivery and uncertain receipts

[Approved outbound SFTP intents](protocols/outbound-sftp.md) describe local draft/approval commands, pinned receiver trust, immutable source binding, database leases/fences, no-overwrite publication and read-only reconciliation. Migration 7 adds two actor-private domain relations and outbound grants without granting them to existing accounts. The native delivery exercise is included in the foundation runner. Typed workflows, API/browser approval and full product qualification remain open.

## Versioned workflow execution

[Workflows and connections](workflows.md) document shared CLI/HTTPS typed validation, offline preview, draft/diff/approval, immutable registered connection versions, atomic run/intent creation, ordered dispatch and cancellation. Migration 8 adds five actor-private journal-backed relations and explicit workflow grants; existing account grants remain unchanged. Replays keep their selected step even after restart. The current executor has no model dependency; private AI, broader tasks, scheduling and full journeys remain open.

## Assistance without local inference

[Assistance controls](assistance.md) describe explicit context preparation/review, disclosure approval, a default-disabled bounded endpoint client, evidence validation and draft-only adoption. Migration 9 adds three actor-private journal-backed tables and three explicit grants; existing accounts keep their grants. Model runtime starts/loads/warmups/evaluations remain disallowed on this shared machine. The native contract responder is a tiny JSON fixture, not inference or an AI profile qualification.

## Held intake and exact CSV contracts

[Intake checks](intake.md) document durable held acceptance, bounded actor-private discovery, exact CSV validation and a separate release approval. Migration 10 adds four journal-backed relations and three explicit grants; old account grants stay unchanged. New accepted revisions under a configured policy cannot be downloaded, published or dispatched before release. Existing integrity-only revisions retain their original scope. Stock-client and delayed-worker evidence is separate from malware, business-receipt and complete-journey qualification.

## Detached OpenPGP verification

[The OpenPGP profile](openpgp.md) documents explicit public signer enrollment, actor-bound signature artifacts, exact verification/release and current revocation/expiry gates. Migration 11 adds two forced-RLS journal-backed relations and the explicit `pgp_manage` grant. The in-process backend is pinned behind `internal/crypto`; GnuPG is used only for independent synthetic peer qualification. Full integration/foundation checks require the locally built, labeled `freightctl-pgp-peer:2.4.9-r1` image described in that profile. Fixture execution has no network and is capped at 128 MiB/one CPU. No model runtime is started. Application-side private operations, malware scanning and full customer journeys remain open.

## Recipient-encrypted delivery

[Encrypted delivery](encrypted-delivery.md) extends the normal approved typed SFTP step with an exact enrolled recipient and explicit format. Migration 12 adds an immutable ciphertext relation and deferred source/recipient/fence/publication guards. All thirty domain relations require forced row security; the nineteen grants are unchanged. Generation has separate two-slot admission, then releases its slot before transfer. Accepted ciphertext is reused after restart and retry. The independent GnuPG peer owns only synthetic private recipient fixtures; the application receives public keys. Decryption/private signing inside freightctl, malware scanning and complete journeys remain open.

## Retention and byte deletion

[Retention, legal holds and byte deletion](retention.md) explain the versioned per-partner policy, opaque-case legal holds, in-use refusals, two-phase deletion of every stored copy (accepted object, other actors' upload checkpoints, delivery ciphertexts and AS2 envelopes) and the expiry sweep. Migration 87 adds four forced-RLS journal-backed relations (90 tables, 89 forced) and an isolated `NOLOGIN NOBYPASSRLS` reader role that lists every copy without row security hiding another actor's work and without reading credential hashes. Deleted files keep their size, SHA-256, events and receipts. Earlier backups, copy-on-write remnants and copies already delivered elsewhere are outside this promise.

## Browser workspace and short-lived sessions

[Browser exchange](browser.md) describes the embedded React/TypeScript workspace, enrolled-account sign-in, durable pause/reload/resume, checks, exact separate release and native streaming downloads. Node is needed only to build or test the client; the runtime serves reviewed embedded assets without a CDN.

Migrations 14–15 add short-lived browser sessions and immutable logout receipts. All thirty-three domain relations require forced row security. Default development administrators still receive twenty grants; existing account grants remain unchanged. Session cookies identify the exact enrolled account and parent credential revision, expire absolutely after at most ten minutes, and cannot create further sessions. Cookie mutations require same-origin requests and a separate CSRF proof. SQL stores only credential hashes. Explicit bearer requests retain their own identity.

`upload-list --upload-limit 50 --upload-after UUID` and `GET .../uploads?limit=50&after=UUID` discover the same actor-owned tickets used by the browser. Omit the cursor for the first page; use the returned cursor for the next page. The current mount and authority revision filter every page. A changed-access flag reveals only that older open work requires review, never an old hidden path. This is a read operation and does not need an idempotency key.

`python3 scripts/qualify-browser.py` exercises actual Chromium over TLS with real PostgreSQL/storage and independent stock-curl byte comparison. `python3 scripts/qualify-browser-controls.py --pgp-fixture-reference PATH` also runs the current serial foundation controls and preserves required failures. Neither command starts a model or scanner engine. The current independent signature regression remains red until a fresh bounded GnuPG peer can start; no age policy is relaxed to make it pass. Full native crypto, real malware detection, independent adoption, complete onboarding and production/release gates remain open.

## Full regression and CI

The [CI contract](qualification/ci.md) documents the actual checked-in workflow and its limits. Local `scripts/qualify-foundation.py` runs the implemented core gates serially with one Go thread and a bounded Node heap. A failure remains a failure and stops the aggregate. The optional [native macOS GnuPG profile](openpgp.md#explicit-native-macos-qualification-peer) restores fresh independent crypto fixtures when a new Docker peer cannot start; it is selected explicitly, measures its child memory separately, and changes no application signature-age policy. Neither a local pass nor workflow syntax lint proves GitHub ran or qualifies a native Linux deployment.

## Scoped account lifecycle

The Accounts screen and runtime API can now create another account in the current tenant/partner, revise its label/access/expiry, rotate its bearer credential or permanently revoke it. Management requires both `admin` and `accounts_manage`, a virtual root of `/`, and a different target actor. A manager cannot grant permissions it lacks or rotate/revoke an account with greater permissions. Existing credentials are not silently upgraded: migration 16 adds `accounts_manage` only to the default for newly bootstrapped administrators. First administrator enrollment still requires the protected administrative DSN; tenant/partner creation, invitations, SSO/MFA and delegated administration remain open.

A browser generates 32 random bytes and encodes them as a 64-character credential. Before applying creation or rotation, save the downloaded file and confirm that it is stored securely. Only the SHA-256 of those 64 ASCII bytes is sent in the account command. The UI clears its working buffer when the review closes; JavaScript strings, Blob/download copies and browser-managed memory do not have a guaranteed immediate zeroization contract. Keep the downloaded file protected and deliver it to its intended owner through your chosen protected channel. The product does not send invitations or credentials to anyone.

The same ordinary service is available locally, without the administrative DSN. Generate a new protected credential with `token`, then use a JSON command reference:

```sh
sh scripts/go.sh run ./cmd/freightctl token --token-file .private/new-partner.token
sh scripts/go.sh run ./cmd/freightctl account-create \
  --tenant 11111111-1111-4111-8111-111111111111 \
  --partner 22222222-2222-4222-8222-222222222222 \
  --token-file .private/manager.token \
  --new-token-file .private/new-partner.token \
  --request-file .private/create-account.json --idempotency-key enroll-partner-001
```

The request file contains a new client-selected account UUID, not a local OS username:

```json
{
  "operation": "create",
  "account_id": "33333333-3333-4333-8333-333333333333",
  "expected_revision": 0,
  "policy": {
    "label": "Partner reader",
    "permissions": ["list", "read"],
    "namespace_root": "/",
    "expires_at": null
  }
}
```

`account-update`, `account-rotate` and `account-revoke` take the same bounded `--request-file` with the matching `operation`, exact `account_id` and current `expected_revision`. Update includes the complete `policy`; rotate includes only the new fingerprint (or `--new-token-file`); revoke includes neither policy nor fingerprint. Create and rotate can accept `credential_sha256` directly instead of a credential reference. API clients must generate strong credentials themselves; a fingerprint cannot prove how much randomness the caller used. Unknown/duplicate JSON fields, irrelevant operation fields, duplicate/unknown grants, noncanonical roots and invalid labels are rejected. Create/update expiry must be a future timestamp or null. Non-root mounts must name an existing partner directory.

Use `account-status --account-id UUID` or `account-list --account-limit 50 --account-after UUID`, with the usual runtime DSN and manager credential references. Listing returns at most 100 entries and an optional next cursor. Current state has an `observed_at` timestamp and distinguishes `active`, `expired` and `revoked`. Bootstrap accounts can have a null account-change event until their first ordinary management command.

HTTPS exposes `POST .../accounts/commands`, `GET .../accounts/{account}` and `GET .../accounts?limit=50&after=UUID` under `/v1/tenants/{tenant}/partners/{partner}`. The POST body is the same typed command; the stable `Idempotency-Key` binds its normalized meaning. Browser cookies require the ordinary same-origin CSRF proof. A retry returns the original immutable receipt with `replayed:true`, including the original observed state; refresh GET to see later changes. Reusing a key for different meaning or submitting a stale revision refuses the command. A lost response does not justify generating a replacement credential or retry key: retry the reviewed command first.

Every command atomically appends `AccountChanged`, inserts an immutable account revision, updates the credential projection and inserts its exact receipt. Missing/false projections, results or receipts abort the transaction. The normal database runtime retains SELECT-only access to credentials. The projection trigger is owned by an isolated `NOLOGIN`, non-owner, non-BYPASSRLS role with no memberships, schema-creation rights or general runtime execution grant; it operates under forced tenant/partner RLS with a fixed search path. Startup and scoped requests check that role/function boundary. PostgreSQL's [function security rules](https://www.postgresql.org/docs/16/sql-createfunction.html) and [row-security behavior](https://www.postgresql.org/docs/16/ddl-rowsecurity.html) explain why that narrower role still obeys row policies.

Account revision increases for each update. Authority revision increases only when access, root, credential, revocation or expiry changes; relabeling preserves authority. A security change revokes all admitted unexpired browser sessions in the same transaction, with exact linked manager events. The unchanged eight-session-per-account bound limits that work. Ordinary credential and SSH authentication also checks expiry; new browser sessions cannot outlive the account. Credential rotation preserves registered SSH public keys; revocation/expiry deny those account authentications. Previously bound uploads/workflows are not silently rebound to changed access; governed rebind/recovery remains required. Revocation is terminal, and rotating an expired account does not extend its expiry.

This development profile caps ordinary account admission at 10,000 rows per partner, including revoked accounts, to bound management work. Configurable scalable admission, protected retention/history reconstruction, first-admin/partner onboarding, invitations/providers, delegated review and complete ordinary operator adoption remain open. The native browser exercise covers assisted create/rotation, CLI status/revocation and stock curl credential acceptance/refusal; it does not qualify every identity provider, SSH expiry journey, native platform or production deployment.

## Signed browser review and unconfirmed responses

The Intake checks screen shows the recorded verified primary signer and signing-key fingerprints, registered key version/hash, detached-signature SHA-256, OpenPGP format/digest and verification timestamps. The same evidence appears in the exact release review, alongside source/policy/report digests and the expected check revision. Compare the full primary fingerprint with your approved partner record. A signing subkey can be authorized by that primary key. These are recorded check results; the service still checks current permission, policy, key trust, expiry and immutable bytes before release/retrieval.

The browser decoder joins proof to the exact file, policy, stored signature object/digest and registered key reference. Missing or mismatched complete proofs are refused. PostgreSQL's initial empty report object remains a valid pre-check state. Successful CSV reports expose their row/byte counts; a failed signature does not become a CSV validation claim. V6/SHA3 shapes have frontend contract coverage only; this browser interoperability profile uses independently generated v4 Ed25519/SHA-256 signatures, and broader native crypto profiles remain open.

A lost response can occur after PostgreSQL commits. Check and release commands now retain their identity for the same observed file/revision/source/policy/report and authenticated scope. Retry recovers the original receipt. Reviewing a later revision creates a new command identity. After an unconfirmed release, the dialog keeps its exact reviewed decision and offers **Retry reviewed release**. A definitive refusal requires canceling, refreshing current state and reviewing again. A disabled button or old proof cannot grant permission; the server makes the final decision.

Run the real signed-browser exercise explicitly:

```sh
FREIGHTCTL_GNUPG_NATIVE_CONFIG="$PWD/.private/freightctl-gnupg-native.json" python3 scripts/qualify-browser.py --signed
```

This selects the already prepared, protected native GnuPG peer. Without that variable, the existing pinned Docker test peer is used. No local model or malware engine/database is started. Both profiles require their actual runtime; neither falls back silently to a fake cryptographic result.

The exercise creates fresh synthetic keys/data, registers a public signer policy, uploads and pauses, restarts the exact fixture server, resumes, attaches an armored signature and checks/releases through Chromium. It commits check/release requests over stock curl with the exact fixture CA, then drops the browser responses to test real receipt recovery. Playwright's interception client has a separate certificate store; the relay keeps hostname/certificate verification enabled and uses protected header references rather than ignoring TLS errors. All ordinary browser requests still use the explicit Chromium SPKI trust. Synthetic cookie/CSRF/header files and raw traces stay in ignored protected fixture/evidence directories.

Chromium and stock curl independently retrieve the released bytes. Independent GnuPG verifies those received bytes against the product's retrieved signature, with the exact primary/signing fingerprints. Wrong-signer and changed-content cases cannot release/download; malformed and oversized signature inputs preserve the check-attempt budget. Revoking the selected signer through the ordinary scoped CLI disables release and returns a readable refusal for native browser retrieval.

This proves assisted same-host paths and completed-operation response loss. Worker/process death before completion, expired-lease recovery through the UI, governed re-scan/rebind, full onboarding/providers, actual malware detection, broader browser/platform/algorithm coverage, independent operator adoption and downstream business acceptance remain separate required work. Frontend contract tests (`npm --prefix web test`) validate proof graph/format/time handling; they perform no cryptographic interoperability test or inference.

## Recovering a check after worker death

A check worker first commits a 70-second lease: a temporary reservation for one attempt. Killing a worker does not erase that reservation. The server admits a replacement only after the original lease expires, while keeping the same immutable bytes, storage/root/authority binding and intake policy. The three-attempt budget stays unchanged. The old worker's reservation cannot save a later result after replacement.

A running check now exposes `recovery` in `GET .../checks/{file}`. It contains the database's `observed_at` time, an `eligible` flag, a bounded reason code and the exact conditional `decision`. The browser shows the reservation end and server observation; its local clock never grants recovery permission. Refresh worker status, then select **Recover expired check** when the server marks it eligible. Review the source/policy hashes, check revision, original worker/lease and next attempt before starting the replacement. The file remains held until checks pass and a separate release is approved.

`POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/recover` and `check-recover --file-id UUID --request-file REF --idempotency-key KEY` use the same `RecoveryDecision`: `expected_revision`, `expected_worker_id`, `expected_lease_until`, `sha256` and `policy_hash`. Use the server's decision instead of guessing those selectors. Preserve the complete decision and key when a response is unconfirmed. The CLI also takes the usual tenant/partner, protected token/runtime DSN and custody references. A browser-cookie mutation requires the ordinary same-origin CSRF proof.

The service authenticates and rechecks current read/check_run authority and policy, verifies signature references where required, then compares every selector under the same PostgreSQL row lock as the replacement claim. A live reservation, changed selector, expired/changed identity or policy, or exhausted budget refuses replacement. Timestamp selectors normalize UTC offsets but reject submicrosecond rounding. The new worker claim, event and immutable idempotency receipt commit together. Parsing/scanning/signature checks reuse the ordinary bounded worker path and its two-slot pool; no recovery shortcut publishes bytes or resets counters. Replaying a completed recovery returns the original attempt. Replaying the original dead worker's run key still selects its original attempt and does not resurrect it.

If recovery is unconfirmed, the dialog keeps its frozen decision and offers **Retry reviewed recovery**. A definitive refusal requires canceling, refreshing current status and reviewing the current reservation. Authority/namespace/policy changes require governed review/rebind; this operation cannot override those changes. Re-scan/rebind, further recovery after all attempts are used, delegated approvals and full backup/restore remain separate work.

`python3 scripts/qualify-browser-recovery.py` builds a real binary, durably accepts a synthetic 900,000-row CSV, observes a committed claim, pauses and SIGKILLs only its exact task-owned CLI worker, closes Chromium while waiting out the unchanged lease, then exercises browser recovery. It covers live-lease/API refusal, changed selectors/unknown fields, exact review, a lost committed recovery response, CLI receipt replay, actor isolation, separate release and matching native/stock-curl downloads. It uses real PostgreSQL, real storage and verified loopback TLS. It does not change the host/database clock, reduce the lease or start a model/malware engine. This recovery fixture is CSV-only; broader signed/scanner recovery, independent operators and multi-host restore remain unqualified.

`python3 scripts/qualify-scanner-real.py --runtime-reference .private/EXACT_RUNTIME/state.json` is a separate explicit genuine-engine gate. It validates exact task ownership, nonroot runtime, pinned database mount, kernel memory/CPU limits and PostgreSQL namespace before real CLI/HTTPS/stock-curl cases. It stops that exact runtime on success or failure and retains databases, custody and raw evidence. It is not included in the ordinary foundation suite, which never starts an engine. Prepare only an owner-authorized resource and follow [the qualified profile](scanner-runtime-qualification.md). Local inference remains off.

Add both `--combined-peer-reference .private/FRESH_SIGNED_FIXTURE/manifest.json` and `--combined-marker-reference .private/FRESH_SIGNED_MARKER_FIXTURE/manifest.json` to the explicit real-scanner qualification to retain every original F023 assertion and run the [combined signed/scanned/encrypted exchange](signed-scanned-exchange.md). It requires separately prepared fresh digest-verified native GnuPG fixtures and the bounded opaque SSH relay in the existing task volume. It runs an actual task-runtime restart and independently verifies stock SFTP/GnuPG/OpenSSL results; all source/runtime/observer hashes and limits remain captured. Ordinary core gates still load no engine or model.

Inspect files without changing them using `namespace-stat --path /inbox/file.csv` and `namespace-list --path /inbox --path-limit 50`. Supply the same protected `--dsn-file`/`--token-file` and `--tenant`/`--partner` scope used by the other CLI commands. Continue a page with the returned `next` value in `--path-after`; limits are1–100 and each read has a ten-second context. The shared custody service enforces the virtual root, permissions and PostgreSQL isolation. The [FTPS CLI journey](qualification/evidence/F062-ftps-cli-governance.json) tests these commands while credentials and intake state change.

## Liveness and readiness

`GET /healthz` is liveness: it only says the process is running. `GET /readyz` is readiness: it asks whether the things a transfer needs answer right now. It reruns the startup gate against PostgreSQL within two seconds: reachable database, a runtime role without superuser, bypass-RLS or ownership powers, forced row security on every domain table, the exact migration ledger digests, and writer isolation. It also checks that the custody storage root still carries the identity this process opened. It does not write a probe file into custody. A `200` returns `"status":"ready"` with each check `ready`. A failure returns `503` with `"status":"not_ready"`. The failed check reads `not_ready`; checks after a failed database step read `not_checked` instead of implying they passed. Database error text is never echoed. Only one probe runs at a time; an overlapping probe gets `503 readiness_probe_busy`, so readiness polling cannot crowd out transfers. `audit_signing` reports whether a signing key is configured; it does not affect readiness. `transfer_readiness` stays `not-qualified`: a ready answer means local dependencies responded, not that a partner transfer will complete. Only a real peer and its receipt show that.

## Transfer canary

Readiness says the parts answer; a [transfer canary](transfer-canary.md) says the whole path works. `freightctl transfer-canary --url https://… --tenant … --partner … --token-file … [--ca-file …] [--metrics-file …]` uploads fresh random bytes through the real HTTPS listener, downloads them, checks size and SHA-256, then deletes them through retention deletion. It prints one JSON result naming the failed stage and the server's refusal code, and exits non-zero on failure. `--metrics-file` atomically replaces a node_exporter textfile whose last-success time survives failed runs. [deploy/prometheus/freightctl-canary.rules.yml](../deploy/prometheus/freightctl-canary.rules.yml) ships five alerts (failing, no recent success, not running, cleanup failing, metrics missing). Stock `promtool test rules` proves them against synthetic series in CI. Use a dedicated canary partner with no intake policy and retention minimum 0.

## Metrics

`GET /metrics` serves Prometheus text format (version 0.0.4) over the same HTTPS listener. It is off by default and returns `404`. Create a scrape token with `freightctl token --token-file .private/metrics.token`, then start `serve --metrics-token-file .private/metrics.token`. Point the scraper's bearer `credentials_file` at the same file. The server keeps only the token's SHA-256 and compares in constant time. A missing or wrong token gets `401` and is counted as `freightctl_http_rejected_total{reason="metrics_unauthorized"}`.

Think of it as a tally sheet on the wall: it counts which kind of door handled each request and how long it took, but never who knocked or what they carried. `freightctl_http_requests_total` and `freightctl_http_request_duration_seconds` are labelled only by the registered route pattern (for example `/v1/tenants/{tenant}/partners/{partner}/attention`, never real IDs), a fixed method vocabulary (unknown methods read `OTHER`), and the status class. At most 4096 label sets are kept; further ones increment `freightctl_metrics_series_dropped_total`. `freightctl_http_rejected_total` counts requests refused before routing (`tls_required`, `capacity_busy`). Scrape-time gauges show admission use (`freightctl_http_in_flight` against `freightctl_http_capacity`), PostgreSQL pool connections and waits (`freightctl_db_pool_waited_acquires_total` rising means the pool is the bottleneck), the last `/readyz` result, and Go runtime goroutines and memory. Scrapes have their own single slot outside the eight request slots, so a saturated server can still report it; an overlapping scrape gets `503 metrics_scrape_busy`. Dependencies and shared capacity are measured on each scrape: `freightctl_dependency_up{dependency="postgresql"}` (a ping within one second) and `{dependency="custody_storage"}` (storage identity and directory readable) read `1` or `0`. A `0` means transfers needing that dependency will fail, and the scrape itself still succeeds so the alarm can fire. `freightctl_custody_stored_bytes` against `freightctl_custody_quota_bytes` (`--max-stored-bytes`), and `freightctl_custody_objects` against `freightctl_custody_object_limit`, show how close the shared custody root is to refusing new bytes. These are server-wide operator figures (every tenant shares the custody root), which is why they live behind the scrape token rather than in any tenant's attention list. [deploy/prometheus/freightctl-alerts.rules.yml](../deploy/prometheus/freightctl-alerts.rules.yml) ships nine alert rules: a dependency down, readiness failing, custody bytes or objects past 80%, sustained `capacity_busy` refusals, more than 5% server errors, database pool waits, dropped metric series, and unauthorized scrapes. Each has a severity, a one-line summary and a description saying what to check next. The file is written in JSON flow style, which is valid YAML, so Prometheus loads it as `rule_files` and the test suite can parse it without a YAML library; that test fails if any rule names a metric the server does not export. The `Stock Prometheus and OpenTelemetry observability` CI workflow then uses the official Prometheus v3.16.0 image, pinned by digest, to run `promtool check rules` and `promtool check metrics` on a real scrape, and to start a real Prometheus server that scrapes freightctl over TLS with the bearer `credentials_file` and loads the rules. It runs only in CI, so no Prometheus process starts on a shared development machine. Whole numbers are printed without exponents. Metrics describe this process, not whether a partner transfer completes. [deploy/grafana/freightctl-overview.json](../deploy/grafana/freightctl-overview.json) is a ten-panel Grafana dashboard: dependencies, readiness, admission slots and custody fullness on the top row, then request rate by status class, 95th-percentile latency by route, refusals, database pool, span export and Go runtime. It picks its Prometheus through a `datasource` variable. The same metrics test fails if a panel queries a metric the server does not export or if panels overlap, and the CI workflow provisions it into a digest-pinned stock Grafana 13.3.2 wired to the stock Prometheus, then runs every panel query through Grafana. [deploy/alertmanager/freightctl-alertmanager.yml](../deploy/alertmanager/freightctl-alertmanager.yml) is the switchboard that turns a firing rule into a phone call or a ticket. `critical` alerts page the `freightctl-page` webhook and repeat hourly; `warning` and `info` go to `freightctl-ticket`. Alerts are grouped by alert name, scrape job and dependency, so one outage sends one page rather than one per scrape, and one tenant's attention alerts are never folded into another's. While `FreightctlDependencyDown` fires for an instance, `FreightctlNotReady` for that same instance is muted, because it is the same outage seen twice. Each receiver reads its URL (`url_file`) and bearer token (`credentials_file`) from files mounted at `/etc/alertmanager/secrets/`. It sends at most 20 alerts per message, never follows a redirect, and also reports when an alert resolves. The metrics test fails in four cases: a receiver URL or token written inline, redirects allowed, a shipped severity with no explicit route, or an inhibit rule that names an unknown alert or has no `equal` labels (which would mute every instance). In CI, the same workflow runs the file unchanged in digest-pinned stock Alertmanager v0.35.1. It first checks it with `amtool check-config`. Then it closes freightctl's custody storage and requires the real chain to deliver: the scrape reports `custody_storage` down, Prometheus fires `FreightctlDependencyDown` after its one minute, and Alertmanager pages a test-owned webhook that demands the bearer token. The page must carry no tenant, partner, scrape-token or webhook-token value.

## Request logs

`serve` writes one structured line per request to stderr: JSON by default, `--log-format text` for key=value, or `--log-format off`. Each admitted response carries a fresh `X-Request-Id`, generated by the server (an inbound ID is never trusted, so a client cannot forge or inject log entries). When a user reports a failure, ask for that ID and search the log for the same `request_id`. A line holds `request_id`, the registered `route` pattern, a fixed-vocabulary `method`, `status` and `duration_ms`; 5xx lines are logged at `ERROR`. Requests refused before routing (`tls_required`, `capacity_busy`, `metrics_unauthorized`) log `request_rejected` at `WARN` with the reason. Like metrics, logs never contain tenant, partner, account or file IDs, real paths, query strings, headers, tokens or bodies. HTTP server errors such as failed TLS handshakes go through the same handler at `WARN`. Each line also carries W3C Trace Context fields: if the caller sent a strictly valid `traceparent` (version `00`, lowercase hex, non-zero IDs), the line keeps its `trace_id`, records the caller's span as `parent_span_id`, and gets a fresh `span_id` for this hop. Anything else, including a header with extra characters, starts a new trace instead; the raw header is never logged. Think of it as a parcel tracking number: one search for the `trace_id` finds this request alongside the caller's own logs. The header is a correlation label only and never grants authority. `serve --otlp-traces-endpoint https://collector.example:4318/v1/traces` (optionally `--otlp-ca-file` for a private CA) also sends one OpenTelemetry span per request, using OTLP/HTTP JSON. Plain `http://` is accepted only for a numeric loopback address, so spans never cross a network in clear text. A span holds the trace and span IDs, `METHOD /route/{pattern}` as its name, `http.request.method`, `http.route`, `http.response.status_code`, and an error status for 5xx; nothing else. Spans go into a 2048-slot queue and leave in batches of up to 256 every two seconds with a five-second timeout. When the queue is full, new spans are dropped and counted rather than slowing a transfer. `freightctl_otlp_spans_total{outcome="exported|dropped|failed"}` shows what happened. Scrapes of `/metrics` produce no span. The CI workflow below checks this against a digest-pinned stock OpenTelemetry Collector. Propagation on outbound deliveries remains open.

## Operational attention

`GET /v1/tenants/{tenant}/partners/{partner}/attention?horizon_seconds=86400`, `freightctl attention --attention-horizon 24h`, or the browser's **Attention** tab is a to-do list computed from current rows at one database instant. It is not a log, and it never marks anything handled. `credential_expiry` lists unrevoked credentials that stop working within the horizon, or already have. A silently expired partner credential is a common cause of failed exchanges. It needs root `admin` and `accounts_manage`. `report_schedule_overdue` lists your active report schedules whose due time is past grace with no live lease, which usually means no worker is running. `report_windows_missed` lists missed windows journaled within the horizon. Both report sections need root `audit_read` and show only your own schedules. `delivery_attention` lists your deliveries that are `ambiguous` (the receiver may or may not have the file), `blocked`, or waiting to `retry`, ambiguous first. It needs root `read` and `deliver`, like delivery status. `held_files` lists files whose intake checks are `held`, `rejected` or `failed` under your root. It needs `write`, `check_run` or `check_release`, like the check list. `collection_missing` is the missing-file alarm: your partner collections whose cutoff has passed without a captured file (`missed_deadline`; such a collection is never claimed again, so without this it would sit silently as `queued`), whose cutoff falls inside the horizon (`deadline_soon`), that need a decision (`attention`), or that `expired` within the horizon. It needs `workflow_manage`, `workflow_approve` or `workflow_execute`, like the collection list. A section you cannot read says `"visible":false` with no items. That means "not shown to you", not "nothing to do". Each section returns at most 20 items and sets `truncated` when there are more. The horizon is 1 hour to 90 days.

`GET .../attention/metrics` turns the same list into counters that an alarm can watch. The to-do list is something you have to open; the counters can page you. It needs the same authority, horizon and admission as the list, and answers in the Prometheus text format. `freightctl_attention_items{kind,state}` counts the listed items by section and by the first word of each item's detail, for example `collection_missing`/`missed_deadline`, `credential_expiry`/`expired`, `delivery_attention`/`ambiguous`, `held_files`/`held` or `report_schedule_overdue`/`no_worker_claimed`. `freightctl_attention_section_items{kind}` gives each readable section's total, including zero. `freightctl_attention_visible{kind}` reads `0` for a section the credential cannot read, and that section then has no counts at all, so "hidden" can never look like "fine". `freightctl_attention_truncated{kind}` marks a count that hit the 20-item cap, so the true number may be higher. Labels never carry resource IDs, account labels, tenant or partner IDs. To use it, point a Prometheus scrape job at that path for each tenant and partner, with `authorization.credentials_file` holding a dedicated tenant credential that has exactly the section authorities you want alerts for. [deploy/prometheus/freightctl-attention.rules.yml](../deploy/prometheus/freightctl-attention.rules.yml) ships ten alerts. Critical: an expected file missing or expired, an expired credential, an ambiguous delivery. Warning: a credential expiring soon, held files, deliveries blocked or retrying for 15 minutes, an overdue report schedule, missed report windows, and any section the scrape credential cannot read. Info: an expected file due soon. The API test fails if a rule names a metric family this endpoint does not export, or a kind or state word the database never emits. In CI, stock Prometheus loads these rules through `promtool`, scrapes this endpoint with a real tenant token, and must evaluate `FreightctlCredentialExpiring` against a real expiring credential.
