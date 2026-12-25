# Declarative partner configuration

A partner configuration is a floor plan for one partner: the folders it
should have (with their modes), its account templates, its retention
policy, its branding, its workflows' definitions and its schedules'
selections, written down in one reviewable file that can live in Git. freightctl
does not trust the file blindly. **Plan** walks the building and lists every
change needed to match the floor plan, naming the exact revision of each
thing it found. **Apply** makes exactly the plan you reviewed, through the
same guarded services the browser and CLI use, and refuses if anything
changed since you read the plan.

The file only adds or changes what it names. A folder, template or setting
it does not mention is left alone, and nothing is ever deleted: retiring a
template is the only removal, and it must be written down.

## The file

```json
{
  "schema": "freightctl-partner-config/v1",
  "account_groups": [
    {"id": "5b1d0c2e-8f4a-4c3b-9d6e-7a8b9c0d1e2f", "label": "EU suppliers",
     "members": ["0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"],
     "account_inactivity": {"inactive_days": 30}}
  ],
  "folders": [
    {"path": "/partners", "mode": "0750"},
    {"path": "/partners/eu", "mode": "0770", "group_id": "5b1d0c2e-8f4a-4c3b-9d6e-7a8b9c0d1e2f"}
  ],
  "account_templates": [
    {"id": "3f2c8a10-5d4e-4b7a-9c1d-2e6f7a8b9c0d", "label": "Supplier",
     "namespace_root": "/partners", "home_folders": true,
     "permissions": ["list", "read", "write"], "lifetime_days": 30},
    {"id": "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b", "retired": true}
  ],
  "retention": {"minimum_seconds": 86400, "expire_after_seconds": 2592000, "expire_refused_after_seconds": 604800},
  "account_inactivity": {"inactive_days": 90},
  "link_grace": {"grace_days": 7},
  "branding": {"display_name": "Acme Logistics", "accent": "#176249", "message": "Upload manifests here."}
}
```

| Part | Rule |
| --- | --- |
| `schema` | exactly `freightctl-partner-config/v1`; unknown fields anywhere are refused |
| `account_groups` | at most 100, by ID ([account groups](account-groups.md)): a label and member account IDs; `"retired": true` with only the ID retires one; groups are planned before folders. Optional `account_inactivity` is the group's own, [stricter unused-accounts rule](account-inactivity.md#a-stricter-rule-for-one-group) (`inactive_days` 7 to 3650, or `null` to keep it off), planned after the groups so a group the file creates exists first; leaving it out keeps the group's rule as it is |
| `folders` | at most 200; canonical paths below `/`; `mode` in octal (`"0750"`: owner, then every other account of the partner); each named once; a folder's parent must exist or be in the file (parents are made first); optional `group_id` names the folder's account group (`""` for none; omitted keeps its group), which must exist or be declared active in the file |
| `account_templates` | at most 100, by ID ([account templates](account-templates.md)); `"retired": true` with only the ID retires one; a retired template stays retired, so a new shape needs a new ID |
| `retention` | the [retention policy](retention.md): minimum 0 to 10 years, expiry at least an hour and at least the minimum; optionally a shorter expiry for files that failed their check |
| `account_inactivity` | the [unused-accounts rule](account-inactivity.md): `inactive_days` 7 to 3650, or `null` to keep the rule off; the field must be written out, so a file cannot turn the rule off by leaving it out |
| `link_grace` | [how long links outlast their creator's sign-in](link-grace.md): `grace_days` 1 to 90, or `null` to keep the rule off; written out like `inactive_days` |
| `branding` | name, accent (readable against white text) and message ([branding](branding.md)); the logo is set with `branding-set` and kept |
| `workflows` | at most 50, each an existing workflow's `id` and the `definition` its newest version should hold ([workflows](workflows.md)), read as strictly as `workflow-draft` reads one; each named once |
| `schedules` | at most 50, each an existing schedule's `id` and the `selection` its newest version should hold ([scheduled workflows](scheduled-workflows.md)), read as strictly as `workflow-schedule-draft` reads one; each named once |

The whole file is checked before anything is read from the partner, with
the same rules saving each part would apply.

### Workflows in the file

Keeping workflow definitions in the file puts them under the same review
as the rest of the floor plan, for example in Git with pull requests. A
workflow is created once with `workflow-draft`, which gives it its ID;
after that the file says what its newest version should hold:

```json
{"schema": "freightctl-partner-config/v1",
 "workflows": [{"id": "WORKFLOW_ID", "definition": {"schema_version": 1, "name": "settlement", "steps": [...]}}]}
```

Plan compares each definition with the workflow's newest version by its
canonical hash and says `draft` when they differ, naming the version, hash
and state it found. Apply then drafts exactly that new version, after the
version the plan found. That is all it does: a file never approves,
revokes or runs anything, so the new version waits for an ordinary
`workflow-approve` (after `workflow-diff`), and runs keep the versions
they were approved under. Like a new floor plan pinned to the wall, it
changes nothing until someone signs it. A workflow the partner does not
have is refused (`invalid_partner_configuration`) rather than created.

Schedules work the same way, after the workflows. Plan previews each
declared selection exactly as `workflow-schedule-draft` would (so it must
name an approved workflow version, an existing folder and your current
authority revision) and compares the hash with the schedule's newest
version; apply drafts the new version with that previewed hash. Activating
it stays an ordinary `workflow-schedule-activate`. A selection that cannot
be drafted now is refused with the reason. Schedules are bound to the
storage they read, so `config-plan` and `config-apply` need
`-storage <custody root>` when the file names schedules.

## Plan, review, apply

```bash
freightctl config-plan -tenant "$tenant" -partner "$partner" -token-file .private/admin.token -request-file partner.json > plan.json
```

The plan lists every declared resource with `create`, `update`, `retire` or
`unchanged`, what it found (`from`), what it will make (`to`) and the
`expected_revision`, plus `pending` (how many changes) and `plan_sha256`.
The digest covers the file and every change with its revision, so the same
file planned against a partner that changed in between gets a different
digest.

```bash
freightctl config-apply -tenant "$tenant" -partner "$partner" -token-file .private/admin.token -request-file partner.json -plan-sha256 "$(jq -r .plan_sha256 plan.json)"
```

Apply plans again and refuses (`plan_changed`) unless the digest is the one
you reviewed. Then it makes each change in order (folders from the top
down, then retention, branding and templates) with the revision the plan
found, so a change made by someone else in the last moment is refused by
the service itself. Request keys come from the plan digest, so retrying the
same reviewed plan after a lost answer replays instead of repeating. Apply
stops at the first refusal and reports what it made; it then plans the same
file again and reports `pending_after` (0 when everything matches).

In the browser, **Accounts > Partner configuration** takes the file pasted
or chosen, shows the plan as a table (what, name, change, the revision it
has now, from and to) and offers **Apply these N changes** for exactly that
plan. Editing the file discards the plan, a refused file shows the reason
from the server, and if the partner changed in between the page says
nothing was applied and asks for a new plan; it never re-plans by itself.

Over HTTPS (see `docs/api/partner-config.openapi.json`) the same two steps
are `POST /v1/tenants/{tenant}/partners/{partner}/configuration/plan` with
the file as the body, and `POST …/configuration/apply` with
`{"configuration": <the file>, "plan_sha256": "<reviewed digest>"}`.

## Who may do it

The plan and apply run as the account whose credential you give, with that
account's own permissions and root: making folders needs `write`, changing
their modes `manage_paths` (and ownership or `admin`), templates and
branding an account manager (`admin` and `accounts_manage` at the partner
root), the retention policy its manager permissions, workflows
`workflow_manage` (reading a workflow's newest version takes
`workflow_manage`, `workflow_approve` or `workflow_execute`), and
schedules whatever `workflow-schedule-draft` needs for that schedule
(`workflow_manage`, `list` and `read`, and authority over what it runs). A reader cannot
even plan a file that names templates.

## Refusals

| Code | HTTP | What to do |
| --- | --- | --- |
| `invalid_partner_configuration` | 400 | fix the file; `detail` names the folder, template or setting and the rule |
| `permission_denied` | 403 | use an account with the permissions above |
| `plan_changed` | 409 | the partner changed since your plan; plan again and review it |

## Evidence and limits

- `internal/partnerconfig` unit tests: strict decoding (15 refusals), plan
  order and digests, apply refusing an unreviewed digest, making each change
  once with derived keys, nothing pending afterwards, a stale review after
  a change by hand, retiring and refusing to revive templates, and stopping
  at the first refusal; the unused-accounts rule must name `inactive_days`,
  is bounded like the API, plans create, unchanged and update against the
  revision it found, and refuses a rule changed since the plan.
- `TestPartnerConfigCLIPlansAndAppliesExactlyTheReviewedChanges` (real
  PostgreSQL) and `TestPartnerConfigurationOverHTTPSAppliesOnlyTheReviewedPlan`
  (real HTTPS) prove the same through `config-plan`/`config-apply` and the
  two routes.
- `TestPartnerConfigurationNativeBrowserPlansRefusesStaleAndApplies`
  (build tag `sharebrowser`): in a real sandboxed browser a bad mode is
  refused with its reason, a plan made stale by a second browser session is
  refused, the fresh plan's four changes (folders, template, unused-accounts
  rule, branding) are applied and the next plan finds nothing to do.

- `TestWorkflowDefinitionsArePlannedAsDraftsOfNewVersions` and
  `TestScheduleSelectionsArePlannedAsDraftsOfNewVersions` (unit),
  `TestPartnerConfigCLIDraftsWorkflowDefinitionsForApproval` (real
  PostgreSQL, CLI) and `TestPartnerConfigurationOverHTTPSDraftsWorkflowDefinitions`
  (real HTTPS): a changed definition or selection is planned as a draft and
  applied as exactly that new, unapproved (or inactive) version; nothing is
  pending afterwards; a reader cannot plan workflows; an unknown workflow
  or schedule is refused.

Not yet covered by the file: connections, creating a workflow or schedule
(do that once with `workflow-draft` or `workflow-schedule-draft`),
approving or activating anything, accounts
themselves (use [account import](account-templates.md#importing-a-list-of-people)),
logos, and deleting anything. One partner per file. The browser shows a
workflow's or schedule's plan row like any other: its native walk
(`TestPartnerConfigurationNativeBrowserPlansRefusesStaleAndApplies`) carries
an approved workflow with a changed definition, plans it as **Draft a new
version for approval**, applies it with the other changes, and PostgreSQL
then holds version 2 as a draft with the changed definition's hash while
version 1 stays the approved one. No schedule is in that walk yet.
