# Pause and drain

Before a cut-over or a rollback you want nothing new to start for a
partner, and you want to know when everything already started has
finished. Think of a shop closing its doors to new customers while those
inside finish their shopping: nobody new comes in, everyone inside is
served, and a count of the people still inside says when it is safe to
move the shelves.

An account manager **pauses** the partner's automation (migration 173).
While it is paused:

- no workflow schedule starts an occurrence (scheduled runs, collections
  and processing): a due schedule is not ready, and a tick records
  `partner_automation_paused` and starts nothing;
- no agent schedule queues a job when its agent asks for work;
- no scheduled activity report ([development notes](development.md)) is claimed: Attention
  lists a due one as `partner_automation_paused` rather than as having no
  worker;
- no [attention digest](attention-digests.md) run is queued.

Work already under way goes on: workflow runs, deliveries, collections,
agent jobs and digest runs already queued finish as usual. Uploads, manual
runs and reads are not paused. When automation **resumes**, due schedules
start again under their own missed-run rule (skip, latest or catch up),
agent schedules fire on the agent's next request, a report schedule counts
the windows that passed as missed, as after any outage, and a digest queues
one run for its current window. At most one pause of a partner is in force; a pause
is never edited or deleted, only resumed, each act kept with its event.

## The drain count

The count says how much is still under way across every account of the
partner, not only your own:

| Part | Counted while | Means |
| --- | --- | --- |
| `in_flight.workflow_runs` | queued or running | finishes on its own |
| `in_flight.deliveries` | queued, staging, publishing or retrying | finishes on its own |
| `in_flight.collections` | queued, reading or retrying | finishes on its own |
| `in_flight.agent_jobs` | queued or leased | finishes when its agent reports |
| `attention.workflow_runs` | waiting in attention | needs a person |
| `attention.deliveries` | ambiguous or blocked | needs a person to reconcile |
| `attention.collections` | waiting in attention | needs a person |

`drained` is true when nothing is in flight. Work waiting for a person
does not finish on its own, so settle it before you move (see
[delivery reconciliation](operations.md)). The count is for account
managers only. It is read by a dedicated PostgreSQL role that may see every
account's work in the caller's own partner, only inside one function that
returns these numbers and never rows. freightctl checks that the role is
still isolated before each count and refuses (`503`
`database_isolation_unavailable`) if it is not.

## From the CLI

```sh
freightctl partner-automation-pause --tenant "$tenant_id" --partner "$partner_id" \
  --token-file .private/manager.token --idempotency-key cutover-acme --reason "acme cut-over"
freightctl partner-automation-status --tenant "$tenant_id" --partner "$partner_id" --token-file .private/manager.token
freightctl partner-automation-resume --tenant "$tenant_id" --partner "$partner_id" \
  --token-file .private/manager.token --pause "$pause_id"
```

Run the status until `drain.drained` is true, then cut over or roll back,
then resume. The same key pauses the same pause (`replayed: true`);
another pause while one is in force is refused.

## In the browser and over HTTPS

The **Migration** tab shows whether automation is paused, with its reason.
Account managers also see the drain count (**Count again** re-reads it),
and pause and resume there.

```sh
curl --cacert ca.pem -H "Authorization: Bearer $(cat manager.token)" \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/automation"
curl --cacert ca.pem -H "Authorization: Bearer $(cat manager.token)" -H "Idempotency-Key: cutover-acme" \
  -H "Content-Type: application/json" --data '{"reason":"acme cut-over"}' \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/automation/pause"
curl --cacert ca.pem -X POST -H "Authorization: Bearer $(cat manager.token)" -H "Idempotency-Key: resume-acme" \
  "https://freightctl.example:8443/v1/tenants/$tenant/partners/$partner/automation/pauses/$pause/resume"
```

The status answers `paused`, the pause in force or else the latest
(`pause`), `observed_at`, and for account managers `drain` with
`manager_view: true`. Pausing answers `201` (or `200` with
`replayed: true`); a second pause while one is in force answers `409`
`operation_state_conflict`; a reason that is empty, padded, longer than 500
bytes or holds control characters answers `400` `invalid_automation_pause`;
an account that is not an account manager gets `403` `permission_denied`.
The contract is
[api/partner-automation.openapi.json](api/partner-automation.openapi.json).

## What it does not do

It does not stop the incumbent server, freeze configuration changes or
hold uploads. For cut-overs, also see
[freeze windows](sftpgo-migration.md#freeze-cut-overs-for-a-while).
