# Operating freightctl: runbooks, backups and uninstall

This page is the index an operator keeps open. Think of it as the note on
the fuse box: which switch does what, what each warning light means, and
which manual to open next. Each runbook links to the page that explains the
mechanism; the commands named here are real `freightctl` commands, and a
test checks that every one exists.

## First look when something is wrong

1. **Is the process alive, and can it do its job?** `GET /healthz` only
   says the process runs. `GET /readyz` reruns the startup gate within two
   seconds and names the first failing check: `database`, `runtime_role`,
   `row_security`, `schema`, `writer_isolation` or the custody storage
   identity (see [liveness and readiness](development.md#liveness-and-readiness)).
   A check that could not run because the database stopped answering is
   `database`; `writer_isolation` means the check ran and found a credential
   writer that is not isolated. Every request runs the same check, so an
   isolation check cut short by a cancelled request or a lost connection
   reports that cause, never `database_isolation_unavailable`.
2. **Does a whole transfer work end to end?** Run
   `freightctl transfer-canary` against the real listener: it uploads fresh
   bytes, downloads them, checks size and SHA-256 and deletes them, and
   names the stage that failed ([transfer canary](transfer-canary.md)).
3. **What needs a person?** `freightctl attention` (or the **Attention**
   tab) lists expiring credentials and certificates, stuck deliveries, held
   files, missing scheduled files and waiting sign-up requests, computed
   from current records.
4. **Asking for help?** `freightctl support-bundle` writes installation
   facts and the end of your logs, with secrets and email addresses taken
   out, into one owner-only zip ([support bundle](support-bundle.md)).

## Runbooks

| You see | It means | Do this |
| --- | --- | --- |
| `/readyz` says `database` | PostgreSQL does not answer the runtime reference | Check the database service, network and the protected `-dsn-file` reference. For a primary that failed, follow [PostgreSQL failover](postgresql-failover.md). |
| `/readyz` says `schema` | this binary expects a different schema than the database holds | Run the matching `freightctl init` from the release you are starting; see [upgrading with work in flight](upgrades.md). Never start an older binary on a newer schema. |
| `/readyz` says `runtime_role` | `serve` was given a privileged role (superuser, bypass row security, owner or a member of another role), or the runtime role may create temporary tables (a new or restored database grants that to every role), schemas or objects in this database | Point `-dsn-file` at the non-owner runtime role; keep the administrator reference for `init` only. Run `freightctl init`, or `freightctl restore-hold` after a restore: either takes back `TEMPORARY` and `CREATE` on the database and `CREATE` on `public`. Revoke `CREATE` on any other schema yourself. |
| `/readyz` names the custody storage | the custody directory was replaced or unmounted under the running process | Remount the original volume; never point a running server at a different directory. See [custody on network storage](network-storage.md). |
| Uploads answer `507 storage_full` (FTP `452`) | the custody disk is full; confirmed upload positions are kept | Free or add space, then resume; see [when custody storage is full](storage-full.md). Alert on `freightctl_custody_filesystem_free_bytes` before it happens. |
| Uploads and other writes answer `507 database_storage_full` (FTP `452`) | PostgreSQL's data volume is full; nothing was recorded or acknowledged, reads still work | Free space on the PostgreSQL data volume or add storage, then retry the same request; see [when the database's storage is full](storage-full.md#when-the-databases-storage-is-full). |
| Requests answer `503 database_unavailable` (FTP `451`; SFTP and the CLI say they lost the connection to PostgreSQL) | PostgreSQL could not be reached or the connection dropped mid-request, so nothing after that point was recorded or acknowledged; a delivery worker stops writing at once and never publishes. A lost commit answers `503 commit_outcome_unknown_retry_same_key` instead | Restore the database or the network (`/readyz` says `database` until it answers), then retry the same request. A delivery attempt cut off this way resumes under the next fence once its lease passes on the database clock. |
| Deliveries in `ambiguous`, `blocked` or `retry` | the receiver may or may not hold a file, or refused it; Attention and the run's timeline name the reason code, such as `retry after 2 attempt(s): receiver_host_key_changed` | Read the delivery's receipt before acting; reconcile instead of resending. See [recovering queued work](prepublication-recovery.md) and [receipt observations](receipt-observations.md). |
| `receiver_certificate_expired`, `_untrusted`, `_name_mismatch`, `receiver_host_key_changed` or `source_host_key_changed` (an SFTP collection or arrival probe) | the partner's certificate or SSH host key is not the trusted one | Confirm with the partner by another route before changing trust; see [when a partner's certificate or host key is refused](receiver-certificates.md). |
| `network_not_allowed` (a delivery, collection, notification, scan or test) | your [network rules](networks.md) do not know the network that the partner's address or name leads to, so nothing was opened | Try it with `freightctl networks --check HOST:PORT --tenant ID` on the worker's machine; allow the network if that server is meant to be reached. Deliveries go on by themselves for about a day; [try again](delivery-worker.md#try-again-now) if you do not want to wait, or if one has given up. |
| `receiver_name_unknown`, `source_name_unknown`, `relay_name_unknown`, `scanner_name_unknown` | the DNS name of that server has no address, or this machine cannot look names up | Look the name up on the worker's machine; ask the partner whether the server moved. |
| Approved deliveries stay `queued`, due ones stay in `retry`, a schedule's time passes and nothing starts, or a collection stays `queued` | nobody carries them out: no [worker](worker.md) runs for the workspace, or it waits for a second person's approval or for the owner's next sign-in | Start `freightctl worker`, or read what the running one says; `delivery-work` sends a single delivery by hand. |
| `attempt_time_exceeded` | the line to the partner carried less than 32 KiB a second on average, or its server hardly moved ([large files](delivery-worker.md#large-files-and-partners-far-away)) | It is tried again by itself. Ask the partner about the line; send very large files when it is quiet. An attempt inside an HTTPS request has 80 seconds only: let a delivery worker send large files. |
| `attempt_budget_exhausted` | a delivery was tried sixty times, for about a day, and never got as far as publishing its file | Resolve the reason its timeline names, then [start a new round](delivery-worker.md#try-again-now). |
| `FreightctlClockSkew` fires | this server's clock differs from PostgreSQL's by more than 2 seconds; leases and deadlines follow PostgreSQL's clock, but certificate and token checks follow this server's | Fix time synchronization (NTP) on the named host or the database host; see [clocks](clocks.md). |
| `FreightctlRestoreNotAcknowledged` fires (`freightctl_restore_acknowledged` is 0) | this database was restored or copied into a new one and `restore-hold` has not run, so PostgreSQL refuses every new delivery attempt (`restore_not_acknowledged`) | Run `freightctl restore-hold --admin-dsn-file <admin reference>` before anything else: it holds what the backup listed as in flight for its owners to check with each receiver, then acknowledges the restore ([going back](upgrades.md#going-back)). |
| Attention lists `partner_certificate_expiry` or the `freightctl_tls_certificate_expiry_timestamp_seconds` alert fires | a partner's or freightctl's own certificate expires soon | Ask the partner to renew. For any TLS listener (`serve`, the AS2/AS4, FTPS, SMTPS, OFTP2 and PeSIT listeners), replace the `-cert` and `-key` files and send the process `SIGHUP`: open sessions and downloads finish and new connections get the new certificate; the log says `tls_reloaded`, or `tls_reload_refused` if the pair does not match, is not valid now or the key file is not private. See [receiver certificates](receiver-certificates.md). |
| The MFA key may have been copied, or is due for rotation | anyone with it and a database copy could make codes | Start `serve` with the new key and `-mfa-previous-key-file` for the old one, run `freightctl mfa-rekey` for each partner until `remaining` is 0, then restart with only the new key ([rotate the MFA key](mfa.md#rotate-the-mfa-key)). |
| Attention lists `credential_expiry` | an account's credential stops working soon | `freightctl account-rotate` it, or let the person renew by signing in ([sign-in renewal](sign-in-renewal.md)). |
| Every account manager of a partner is locked out (a lost second factor, an identity provider that is down, an expired credential) | nobody inside freightctl can let them back in, because every way back in needs an administrator | With the database administrator reference, open time-limited, audited access with `freightctl emergency-access`, repair ordinary access, then revoke it; see [emergency access](emergency-access.md). |
| Attention lists `arrival_missing` or `collection_missing` | an expected file did not arrive or was not collected by its deadline; once an attempt or probe failed, the entry ends with why, such as `deadline_soon after 1 attempt(s): source_host_key_changed` | Check the partner and the connection; see [scheduled collections](scheduled-collections.md). For `source_host_key_changed`, see [when a partner's certificate or host key is refused](receiver-certificates.md). |
| An agent stops checking in | the remote agent's host, network or service stopped | `freightctl agent-status`; on the host, check its service manager. See [remote agents](agents.md). |
| The canary fails | the whole path is broken even if readiness is green | Read its `failed_stage` and `refusal`; see [transfer canary](transfer-canary.md). |
| Attention lists `guest_registration_requests` | people asked for guest access and are waiting | Approve or decline them under **Guests** ([guest sign-up](guest-sign-up.md)). |
| Attention lists `accounts_stopping` | the unused-accounts rule stops these accounts soon, or already did | Ask whether each is still needed: reactivate those that are and revoke the rest under **Accounts** ([unused accounts](account-inactivity.md)). |
| Attention lists `stop_notices_failed` (alert `FreightctlStopNoticesUndelivered`) | the mailed warning before an account stops was refused (`relay_refused`) or never answered (`relay_unanswered`), so the person does not know | Tell them another way: a notice is never resent for the same stop date. Fix their notice address under **Accounts** for the next one, and check the relay with your operator if every notice fails ([unused accounts](account-inactivity.md#see-what-became-of-each-notice)). |
| Attention lists `storage_near_limit` (alerts `FreightctlPartnerStorageNearLimit`, `FreightctlPartnerStorageFull`) | a partner, or the tenant itself, has used at least 80 percent of what it may store; `full` means new files are refused already | Remove files nobody needs, or raise the partner's limit under **Partners**, **Storage per partner**; the operator raises a tenant's with `freightctl storage-limit` ([full storage](storage-full.md#a-warning-before-a-limit-is-reached)). |

## Backups and restore

- **Metadata and custody together.** Stop the writers, take a stock
  `pg_dump` and a copy of the custody directory that keeps modes and
  ownership, then start again; see [upgrading with work in flight](upgrades.md)
  for the exact order and the restore drill.
- **After any restore, hold before starting.** Run `freightctl restore-hold
  --admin-dsn-file <admin reference>` before any freightctl process starts:
  deliveries the backup lists as queued, retrying or staging wait as
  `held_after_restore` until their owner checks with the receiver and
  releases or cancels each ([going back](upgrades.md#going-back)). Until it
  runs, a dump restored into a new database refuses every new delivery
  attempt with `restore_not_acknowledged`; a physical restore is not
  detected, so run it yourself after one.
- **Exact file revisions out and back.** `freightctl bundle-export` and
  `freightctl bundle-restore` move chosen revisions with their digests
  ([file bundles](file-bundle.md)).
- **Database high availability.** [PostgreSQL failover](postgresql-failover.md)
  documents the declared failure model and the promotion drill.
- **What a restart does.** [Restarts](restarts.md) says, per surface, what
  carries on, what resumes from a recorded point and what the client sends
  again after a restart, upgrade or failover; [clocks](clocks.md) says which
  clock decides when a lease ends.

## Capacity

- [Transfer load measurement](transfer-load.md) (`freightctl transfer-load`)
  measures what one node sustains on your hardware with your settings.
- `/metrics` reports custody free bytes, request rates and durations, and
  certificate expiry for alerts. The other TLS listeners write their
  certificate's expiry to a textfile with `--metrics-file`
  ([certificates](receiver-certificates.md#warning-before-a-certificate-expires)).
- `serve` bounds every file (`-max-file-bytes`), the stored total
  (`-max-stored-bytes` and `-max-stored-objects`) and each namespace;
  refusals name the bound that was reached. How full the store is costs the
  same to ask with ten files as with a million
  ([how](development.md)). `-tenant-storage-percent` keeps one tenant from
  taking all of it
  ([how](storage-full.md#one-tenant-may-not-take-it-all)),
  `freightctl storage-limit` gives a single tenant a limit of its own, a
  tenant administrator can
  [limit a single partner](storage-full.md#a-limit-for-a-single-partner) or
  [all of them with one rule](storage-full.md#one-rule-for-every-partner), and
  `freightctl storage-tenants` lists what each holds. Where new files are held for checks,
  `-max-waiting-checks` bounds how many of one account's files may wait, and
  [`check-worker`](intake.md#files-of-other-accounts-and-checks-that-run-by-themselves)
  works through them without a person. `/metrics` shows both totals beside
  their limits, so an alarm can warn long before one is reached.

## Uninstall

Uninstalling removes the programs and leaves your data. Deleting data is a
separate, explicit step, because nobody can undo it. Think of moving out:
you take the furniture first and only then decide whether to empty the
storage unit.

**Remove the programs (keeps all data):**

1. Revoke what could still act: `freightctl agent-revoke` each remote agent
   before removing it, so a copied state directory cannot be used.
2. On each agent host, stop and disable its unit, for example
   `sudo systemctl disable --now freightctl-agent`, then remove the unit file
   and the agent's state directory (its credential is already revoked).
3. Stop and disable the server's units (`serve`, `serve-sftp`, `serve-ftps`,
   workers, `transfer-canary` timers) and remove the `freightctl` binary.

**Delete the data (destructive, only on purpose):**

1. Export what you must keep: `freightctl bundle-export` for file revisions,
   `freightctl audit-export` for the signed audit record, and a `pg_dump`
   of the database.
2. Drop the freightctl database with PostgreSQL's own tools.
3. Remove the custody directory.
4. Remove the protected references (database references, tokens, TLS keys
   and audit keys) from wherever you keep them.

freightctl's own commands never delete the database or the custody
directory; upgrades and reinstalls keep them.
