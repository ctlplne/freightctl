# Remote agents

A remote agent is a small freightctl process on another host (a branch
server, a factory PC, a host in a private network) that works for freightctl
over HTTPS. It is not a remote shell and it never gets database access: it
holds one account of its own, confined to one namespace folder and to file
permissions only (`list`, `read`, `write`, `manage_paths`), and it can be
cut off at any moment.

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
   to the system roots.
3. **Run** (agent host). `freightctl agent --state-dir … --interval 30s`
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

## Not yet

- Jobs: `collect` (upload each file in a folder the agent host's operator
  allowed) and `deliver` (download into an allowed folder, publish
  absent-only), leased with fencing tokens so a lost agent's late report is
  refused, and released on revocation.
- Signed updates (an Ed25519-signed manifest with a pinned key and no
  downgrade), a browser view of agents, Windows service and Linux systemd
  packaging.

## What is proven

`TestRemoteAgentEnrollsChecksInRotatesAndStopsOnRevocation` in
`cmd/freightctl` (tag `integration`) runs only real processes against real
PostgreSQL: `freightctl serve` over HTTPS, the manager CLI, and on a separate
"agent host" directory `agent-enroll` and a long-running `freightctl agent`.
It checks that the code reaches only the private output file, that a second
enrollment with the same code is refused, that the agent checks in, keeps
running through a server outage and reports it, is rotated to its own
proposal without stopping (the old credential is then refused and the new
one accepted), and exits when revoked. `TestAgentEnrollmentClaimHeartbeatRotateRevoke`
and `TestAgentEnrollmentRefusals` in `internal/store` cover replays,
conflicts, wrong codes, cross-tenant claims, a replaced manager credential,
withdrawal, expiry and forged writes against the database rules.
