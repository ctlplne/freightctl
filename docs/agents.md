# Remote agents

A remote agent is a small freightctl process on another host (a branch
server, a factory PC, a host in a private network) that works for freightctl
over HTTPS. It is not a remote shell and it never gets database access: it
holds one account of its own, confined to one namespace folder and to file
permissions only (`list`, `read`, `write`, `manage_paths`), it can only
collect files from and deliver files into local folders its host's operator
named, it installs only releases signed by the key its operator pinned, and
it can be cut off at any moment.

Think of a courier with a badge. Head office (an account manager) writes a
one-time pass (the enrollment code) for a courier who will work in one aisle
(the namespace root). The courier shows the pass once at the door, gets a
badge with a key it cut itself (the credential is made on the agent host;
freightctl only ever sees its fingerprint), and from then on checks in at
the desk regularly (heartbeat). While checking in it also shows the
fingerprint of the next key it has already cut. When head office wants the
keys changed (rotation), it switches the lock to exactly that next key; the
courier notices its old key no longer opens the door, tries the next one,
and carries on. When head office cancels the badge (revocation), neither
key opens the door and the courier goes home and says why.

## Lifecycle

Every HTTPS route an agent or its manager uses, with its request and response bodies, is in [api/agents.openapi.json](api/agents.openapi.json), the claim route included.

1. **Enrollment code** (manager). `freightctl agent-enrollment-create`
   reads a request such as

   ```json
   {"label":"Branch 7 server","namespace_root":"/branch7","permissions":["list","read","write"],"max_jobs":2,"lifetime_seconds":3600}
   ```

   makes a 256-bit one-time code locally, and sends only its SHA-256.
   PostgreSQL records the enrollment under the manager's *current*
   credential; the code is written to a new private, read-only file
   (`--output`) for the agent host's operator, never to stdout. Before the
   request the code is staged in `<output>.pending`, so a retry with the same
   `--idempotency-key` after a lost answer sends the same code and is
   replayed. Limits: label up to 128 characters, permissions a non-empty
   subset of the four file permissions (never `admin` or account
   management), a root that exists, `max_jobs` 1–16 (default 4), lifetime 5
   minutes to 24 hours (default 1 hour). `agent-enrollment-withdraw` cancels
   an unused code.
2. **Enroll** (agent host). `freightctl agent-enroll --server https://… 
   --ca-file server-ca.pem --enrollment-file branch7.enrollment --state-dir
   /var/lib/freightctl-agent` makes the agent's own credential in the
   private state directory (mode 0700, files 0600), and sends the code and the
   credential's SHA-256 (never the credential) over TLS 1.3 to
   `POST /v1/shared/{tenant}/{partner}/agent-enrollments/{enrollment}/claim`.
   In one PostgreSQL transaction, and only while the issuing manager still
   holds the credential that issued it, the code is consumed and the
   agent's account and registry row are created with the enrollment's root
   and permissions. A code works once: a second claim with another
   credential is `410 agent_enrollment_used`; the same claim again (a retry
   that reuses the state directory) returns the same agent. Expired,
   withdrawn and orphaned codes are `410 agent_enrollment_expired`,
   `agent_enrollment_used` and `agent_enrollment_unavailable`. The CA bundle
   is copied into the state directory and trusted from then on, in addition
   to the system roots. Enrollment also installs a private copy of the
   program as release 0 behind `<state-dir>/current`.
3. **Run** (agent host). `<state-dir>/current agent --state-dir … --interval 30s`,
   normally under a service manager ([Running as a service](#running-as-a-service)),
   checks in every interval (5 seconds to 5 minutes) with its version,
   platform, interval, running jobs, last error (cut to 256 bytes) and start
   time, and the SHA-256 of its next credential (`credential.next`, made on
   first start). If the server cannot be reached it logs the failure, keeps
   running and reports the error at the next successful check-in.
   `agent-status` and `agent-list` show each agent's state and health:
   `online` (checked in within three intervals), `late`, `never_seen`,
   `revoked` or `expired`.
4. **Rotate** (manager, agent keeps running). `agent-rotate --agent-id …`
   reads the agent's latest proposal and switches its account to exactly
   that digest; if the proposal changed in between, the store refuses with
   `409 agent_proposal_mismatch`. The agent's next check-in with the old
   credential is refused; it then asks `GET …/agents/self` with the next
   credential, renames `credential.next` over `credential` in one step,
   makes a new next credential and checks in again. A crash between those
   steps is repaired on the next start the same way. Rotation also ends the
   old credential's browser sessions, as for any account.
5. **Revoke** (manager). `agent-revoke --agent-id …` revokes the agent's
   account. Its next check-in is refused with both credentials, and the
   process exits with a non-zero status and a message saying it was revoked
   or rotated elsewhere and must be enrolled again with a new code.

## What protects what

- The enrollment code is only a pass for one claim: the server stores its
  digest, the code works once, expires, and dies with the issuing manager's
  credential. A stolen code used first enrolls an agent the manager can see
  in `agent-list` and revoke; the real agent's claim then fails, which is
  the signal.
- PostgreSQL enforces the rules, not only the Go code (migration 103):
  forced row-level security per tenant and partner; managers read
  enrollments, the registry and presence; an agent reads only itself and
  writes only its own presence, one sequence step at a time, with the
  server's clock; enrollments and the registry change only together with
  their exact `AgentEnrollmentChanged` event; an enrollment's permissions
  must be a subset of the issuing manager's; a claim needs the manager's
  credential to still be current and the code unexpired.
- A rotation switches only to a digest the agent proposed while
  authenticated as itself, and the manager names it. Someone holding a
  stolen current credential could propose a next credential of their own
  and wait for a rotation; if you suspect a compromise, revoke and enroll
  again with a new code rather than rotating.
- Receiving files never gives an agent more authority: its account has no
  administrative permissions and stays inside its root.

## Jobs

A manager queues work for one agent (`agent-job-create` with a request such
as `{"agent_id":"…","kind":"collect","folder":"outbox","remote_path":"/in"}`,
or `POST …/agent-jobs`); `agent-job-list`, `agent-job-status` and
`agent-job-cancel` follow it. `remote_path` is as the agent sees it, inside
its root, and must exist when the job is queued. `folder` is only a *name*:
the agent host's operator decides what it means when starting the agent,
for example

```sh
freightctl agent --state-dir /var/lib/freightctl-agent --folder outbox=/data/outbox --folder inbox=/data/inbox
```

The agent opens each folder as an `os.Root`, so no job reaches outside it,
and a job naming a folder the host did not offer fails with
`folder_not_allowed`.

| Kind | What the agent does | Exactly once because |
| --- | --- | --- |
| `collect` | Uploads each regular file in the folder (names in order, skipping dot-files, at most `max_files`, 1–100, default 100) into the remote folder, then moves it into the folder's `.freightctl-sent` subfolder (an earlier same-named file there keeps its place; this one gets its digest appended) | The upload's idempotency key is derived from the agent, folder, remote folder, name and the file's SHA-256: a crash before the move replays the stored file instead of storing a second copy. An existing remote file of that name is never replaced (`conflict`, the local file stays); a file that changed while it was read is left for the next run (`changed`) |
| `deliver` | Downloads one remote file into the folder: a private temporary file, checked against the server's size and SHA-256, synced, then hard-linked under its name only if that name is absent | The name is created absent-only: identical bytes already there are reported `identical`; different bytes are a `conflict` and are not touched |

Each pickup of a job is a **lease** with a **fence**, like a numbered ticket
with a deadline. The agent renews the deadline every third of
`lease_seconds` (30–900, default 120). If the agent dies or loses the
network, the deadline passes and the job is picked up again with the next
number; a report carrying an older number is refused with
`409 agent_job_lease_lost`, so a slow or resurrected agent cannot overwrite
the newer attempt's result. After `max_attempts` pickups (1–10, default 3)
the job fails with `attempts_exhausted`. An agent runs at most its enrolled
`max_jobs` at once, at most 256 jobs wait per agent, and a revoked agent's
waiting and running jobs are cancelled (`agent_revoked`) in the revocation's
own transaction. Failures that may pass (server unavailable, storage full,
network) end the attempt without a report so the job is retried; refusals
(no permission, missing remote file) fail the job with the reason.

Write files into a collect folder under another name and rename them in
when complete: the agent sends what is there when it looks, and the
server's digest check refuses a file that changes during the upload. The
remote folder must let the agent's account write (namespace folders have
modes like POSIX directories).

## Recurring jobs

A recurring job is a standing order: a job template plus an interval
(60 seconds to a day), like asking the post office to "collect from this
shelf every hour". A manager creates one with `agent-schedule-create` and a
request such as
`{"agent_id":"…","kind":"collect","folder":"outbox","remote_path":"/in","interval_seconds":3600,"drain":true}`
(or `POST …/agent-job-schedules`), and follows it with `agent-schedule-list`,
`agent-schedule-status`, `agent-schedule-pause`, `agent-schedule-resume` and
`agent-schedule-cancel`. Collect and deliver can recur; updates cannot.

Nothing on the server keeps time. When the agent asks for work, the server
first looks at that agent's active recurring jobs and turns each due one into
an ordinary job (its `schedule_id` names where it came from) in a short
transaction of its own, then leases work as usual. The first run is due at
once; each later run is due one interval after the previous run was handed
out. A run never starts while the previous run is still waiting or running,
so an agent that was off for a day does one run when it comes back, not 24.

**Drain** (collect only) handles folders with more files than one run takes
(`max_files`, at most 100). When a run took a full `max_files` files and
moved at least one of them into `.freightctl-sent`, the next run starts at
the agent's next request instead of waiting the interval; a shorter run ends
the drain. Files that stay in the folder (`conflict`, `changed`, `refused`)
cannot make it spin: every immediate rerun follows a run that made the
folder smaller, and a full run that moved nothing waits the interval.

PostgreSQL enforces this too (migration 106): only managers create, pause,
resume or cancel; only the agent itself fires its own schedule, and only
while it is live, while the manager who created the schedule still has a
live credential, when the schedule is due or draining a qualifying run, and
when no earlier run is open; the fired job must carry exactly the
schedule's template and creator. A schedule of a manager whose credential
was revoked stays quiet. Revoking the agent cancels its recurring jobs
(`agent_revoked`) in the revocation's own transaction. An agent holds at
most 32 recurring jobs.

## Signed updates

An update replaces the agent's own program. Think of a sealed letter from
head office: the agent host's operator keeps a copy of head office's seal
(the release public key) from the day the courier was hired, and the courier
only follows a letter whose seal matches. The freightctl server is just the
post office: it carries the letter and the parcel, but it cannot forge the
seal, so even a compromised server can only offer releases the agent then
refuses.

1. **Release key** (release builder, kept away from the server).
   `freightctl agent-release-keygen --private-key release.key --public-key
   release.pub` makes an Ed25519 key pair; the private key never needs to
   reach the server or an agent host.
2. **Pin** (agent host). `agent-enroll … --release-key-file release.pub`
   copies the public key into the state directory as `release-key.pem`
   (mode 0600). An agent without one fails every update with
   `release_key_missing`.
3. **Sign** (release builder). `freightctl agent-release-sign --private-key
   release.key --binary build/freightctl --release 2 --version v2.0.0
   --platform linux/amd64 --output release.json` writes a manifest naming the
   release number, version, platform, file name, size and SHA-256, signed
   over its exact bytes.
4. **Publish and queue** (manager). Upload the binary and `release.json` into
   the same folder of the agent's namespace (the agent needs `read`), then
   `agent-job-create` with
   `{"agent_id":"…","kind":"update","remote_path":"/releases/2/release.json"}`.
   An update job has no local folder (its `folder` is always `self`).
5. **Install** (agent). The agent downloads the manifest (at most 4 KiB) and
   checks, in order: the signature is the pinned key's
   (`release_untrusted_key`, `release_signature_invalid`,
   `release_manifest_invalid`), the platform is its own
   (`release_platform_mismatch`), and the release number is higher than the
   installed one (`release_downgrade_refused`; the same release with the same
   bytes is reported `current`). It then downloads the binary into
   `releases/<N>/` in the private state directory, refusing a server digest
   or size other than the signed one (`release_digest_mismatch`), syncs it,
   points the `current` symlink at it in one rename, records the release in
   `release.json`, reports `installed`, lets running jobs finish, and exits
   with status **75**.
6. **Restart** (service manager). The agent never re-executes itself; it
   runs as `<state-dir>/current agent --state-dir <state-dir> …` under a
   service manager that starts it again on exit 75 (`EX_TEMPFAIL`, "try
   again"); see [Running as a service](#running-as-a-service). The new
   process checks in with its version.

A crash before the symlink flip leaves the old release current and the job
is retried; a crash between the flip and the record leaves the new release
current and the retried job installs it again. A refused release changes
nothing and the agent keeps running. Rolling back means signing the older
program as a *new, higher* release number: replaying an old manifest is
exactly what the no-downgrade rule refuses. To change the pinned key, the
operator replaces `release-key.pem` on the agent host; the server cannot.

## Running as a service

A service manager is the building's caretaker: it starts the agent at boot,
starts it again when it stopped for a reason worth retrying, and leaves it
stopped when retrying cannot help. The agent tells it which with its exit
status:

| Exit | Meaning | Caretaker |
| --- | --- | --- |
| 75 (`EX_TEMPFAIL`) | A signed release was installed; `current` points at it | Start `<state-dir>/current` again |
| 78 (`EX_CONFIG`) | The server refused the agent's credentials (revoked, or rotated to a credential it never held) | Leave it stopped; enroll again with a new code |
| other non-zero, or killed | A crash or an operator's kill | Start again after a pause |

`agent-enroll` installs a private copy of the enrolling program as release 0
(`<state-dir>/releases/0/freightctl`, mode 0700) and points `current` at it,
so the caretaker always starts `current` and a signed release takes effect
at the next start. Release 0 leaves no record, so release 1 and up are newer.

On Linux, `freightctl agent-service` writes the systemd unit:

```sh
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin freightctl-agent
sudo install -d -m 700 -o freightctl-agent /var/lib/freightctl-agent /srv/outbox
sudo -u freightctl-agent freightctl agent-enroll --server https://mft.example.com \
  --enrollment-file branch7.enrollment --state-dir /var/lib/freightctl-agent --release-key-file release.pub
sudo freightctl agent-service --manager systemd --state-dir /var/lib/freightctl-agent \
  --user freightctl-agent --folder outbox=/srv/outbox --output /etc/systemd/system/freightctl-agent.service
sudo systemctl daemon-reload && sudo systemctl enable --now freightctl-agent
```

The unit restarts on failure and on 75 (`Restart=on-failure`,
`RestartForceExitStatus=75`), never on 78 (`RestartPreventExitStatus=78`),
and stops with SIGTERM (running jobs are cancelled; their leases lapse and
they run again). Its sandbox lets the agent write only its state directory
and the folders named with `--folder` (`ProtectSystem=strict`,
`ReadWritePaths=`), see the rest of the system read-only, hold no
capabilities and gain no privileges, reach the network only over IP, and
use only the ordinary service system calls; `systemd-analyze security`
rates it 1.3, "OK". `agent-service` refuses a folder that overlaps the state
directory (credentials stay apart from exchanged files), a root `--user`,
and any path a unit would expand or split (quotes, backslashes, `%`, `$`,
`` ` ``, `;`, control characters), and refuses to write a unit for a state
directory without `current`. It writes a new file only (`--output` never
overwrites); without `--output` it prints the unit.

## Browser

Account managers (admin and `accounts_manage`) open **Remote agents** in the
browser. The list shows each agent's health (online, late, never checked in,
revoked, expired) and its last check-in with release and platform; opening an
agent shows its folder, permissions, running jobs, last reported error and
its jobs, newest first, each with what it did ("Done: 3 stored", "Failed:
release_downgrade_refused: …", "Cancelled when the agent was revoked"). From
there a manager queues collect, deliver and update jobs, cancels a waiting or
running job, rotates the agent to the next credential it proposed (the
review shows that fingerprint) and revokes it. Ticking **Repeat this job**
turns a collect or deliver into a recurring job with an interval in minutes
(and, for collect, **Drain**); the recurring jobs table shows each one's next
due time and run count with pause, resume and cancel, and each job made by
one names it. Every change goes through a
review dialog and the same API, authority checks and idempotency keys as the
CLI; the page refuses obviously invalid jobs before asking, and decodes only
the server's exact answers. Enrollment codes are issued only with the CLI,
so a code never passes through a browser.

## Not yet

- A Windows service (the agent does not yet answer the Windows service
  control manager) and a macOS launchd definition.
- Agent hosts on separate Linux and Windows machines.

## What is proven

`TestRemoteAgentEnrollsChecksInRotatesAndStopsOnRevocation` in
`cmd/freightctl` (tag `integration`) runs only real processes against real
PostgreSQL: `freightctl serve` over HTTPS, the manager CLI, and on a separate
"agent host" directory `agent-enroll` and a long-running `freightctl agent`.
It checks that the code reaches only the private output file, that a second
enrollment with the same code is refused, that the agent checks in, keeps
running through a server outage and reports it, is rotated to its own
proposal without stopping (the old credential is then refused and the new
one accepted), and exits when revoked.

`TestRemoteAgentCollectsAndDeliversWithLeasesAndFencing` runs the same
processes through jobs: a folder of three files (one empty, one with mixed
line endings) is collected byte for byte and moved aside; a changed file of
the same name is a conflict and stays; a delivery is written, then
identical, and a different local file of the same name is left alone; an
unknown folder fails; the agent is killed in the middle of uploading a
160 MiB file, and after the lease lapses the restarted agent finishes the
job with fence 2 and custody holds the exact bytes once, while a report for
fence 1 is refused; the manager then rotates the agent to its proposed
credential in the middle of another 160 MiB upload (the job is still leased
when `agent-rotate` returns), and the job finishes on its first lease with
the exact bytes once, because the agent promotes its next credential when
the old one is refused; the old credential is then refused and the new one
accepted; revocation cancels the waiting job and the agent exits.

`TestRemoteAgentInstallsSignedReleasesAndRefusesTampering` builds two
releases of the agent, signs them with a release key the agent host pinned,
and acts as the service manager. The running agent refuses a release signed
by another key, a binary whose bytes differ from the signed digest, a
release for another platform and a manifest that is not one, each failing
once without touching `current`; it installs release 2, exits 75, and the
restarted `current` checks in as release 2; release 1, though properly
signed, is then refused as a downgrade, and release 2 again is `current`.

`TestRemoteAgentDrainsAFolderThroughARecurringJob` gives the running agent
a draining recurring collect with an hour-long interval over a folder of 250
files plus one whose name custody already holds with other content. Three
runs follow each other without waiting the hour (99, 99 and 52 files stored,
the conflict left on both sides each time); every file is in custody byte
for byte and moved aside; a file written after the short third run waits
for the next due time; pause and cancel stop the schedule.

`TestRemoteAgentRunsUnderSystemd` (tags `integration systemdpeer`) boots
stock systemd 257 as PID 1 in a task-owned container and runs the real
Linux freightctl there: the server on its own account, and the agent
enrolled as its own system account under the unit `agent-service` wrote.
`systemd-analyze verify` accepts the unit; inside the sandbox the agent
collects its folder; it installs signed release 2 and exits 75, and systemd
starts `current` again as release 2; a SIGKILL is restarted; after
revocation the agent exits 78 and systemd leaves it stopped, with no further
restarts; the journal holds no credential.

`TestAgentNativeBrowserWatchesQueuesRotatesAndRevokes` in `internal/api`
(tags `integration sharebrowser`) drives the served page in a real sandboxed
Chromium-family browser as a manager: an online agent and a never-seen one,
a queued collect and update job, a page refusal and a server refusal, a
cancellation, a recurring draining collect that is paused (and later
cancelled by the revocation), a rotation whose shown fingerprint must equal the agent's
proposal, and a revocation that cancels the remaining job; the database
must then hold exactly that history.

`TestAgentEnrollmentClaimHeartbeatRotateRevoke`, `TestAgentEnrollmentRefusals`
and `TestAgentJobsLeaseFenceRenewCompleteAndRelease` in `internal/store`
cover replays, conflicts, wrong codes, cross-tenant claims, a replaced
manager credential, withdrawal, expiry, leases past `max_jobs`, renewal
with a wrong or lapsed fence, stale reports, exhaustion, cancellation,
release on revocation and forged writes against the database rules.
