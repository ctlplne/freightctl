# Account groups

A folder's mode is three locks, as on a Unix system: one for the account
that made it (the owner), one for "the group" and one for everyone else.
Until account groups, "the group" always meant every other account of the
partner, so a folder was either open to all of them or to its creator
alone. An **account group** is a named set of a partner's accounts. A folder
that names a group gives its group lock only to the group's members, and
every other account gets the third, "everyone else" lock.

| Folder | Owner | Members of its group | Every other account |
| --- | --- | --- | --- |
| no group (as before) | owner bits | group bits | group bits |
| names a group | owner bits | group bits | other bits |

Administrators (`admin`) pass every lock, as before. A typical shared
folder is mode `0770` with a group: the owner and the members may list, read
and add; nobody else may even look inside.

## How groups behave

- **New entries take their folder's group.** A file uploaded or a folder
  made inside a group's folder names the same group, like a setgid
  directory, so a group's work stays with the group. The database checks
  this on every new entry.
- **Moving keeps an entry's own group**, as `mv` does. Moving a group's file
  into an open folder does not open the file itself to everyone.
- **Only an attribute change names or clears a group** (`setstat` with
  `group_id`; `""` clears it). An administrator may name any active group;
  the entry's owner only a group it belongs to.
- **Membership changes apply at each member's next action.** Every
  transaction reads its account's groups afresh; nothing has to sign out.
- **A retired group opens nothing.** Its folders give their group lock to
  nobody until an administrator names another group or clears it. Groups
  are never deleted, and each revision is an `AccountGroupChanged` event.
- **What an account can see of groups:** account managers see and change
  every group; any other account sees only the groups it belongs to. The
  database answers "is this account a member?" for its own checks through
  an isolated, non-login reader that returns yes or no and never rows, so a
  recipient's check of an artifact exchange agrees with the sender's.

A group can also carry its own, stricter unused-accounts rule: its members
stop at the earliest date the partner's rule or any of their groups' rules
gives ([a stricter rule for one group](account-inactivity.md#a-stricter-rule-for-one-group)).

## Where to do it

**Browser.** **Accounts > Account groups** lists the groups with their
members, and has **New group**, **Edit** (name and members, chosen from the
partner's accounts) and **Retire**. In **Files**, select folders and use
**Access…**: an account manager may choose **Limit to a group** and one of
the access levels, worded for that group ("Members of Finance may add and
read files; other accounts may not see inside").

**HTTPS API** (see `docs/api/account-groups.openapi.json`):
`GET /v1/tenants/{tenant}/partners/{partner}/account-groups` and
`POST …/account-groups` with `{"operation":"create"|"update"|"retire","id","expected_revision","group":{"label","members"}}`.
Folders name a group through the namespace command
`{"operation":"setstat","path":"/finance","group_id":"<group>","expected_revision":N}`,
and listings and `namespace/stat` show `group_id`.

**CLI**: `account-group-list` and `account-group-save -request-file group.json`;
namespace commands carry `group_id` the same way.

## Refusals

| Code | HTTP | What to do |
| --- | --- | --- |
| `invalid_account_group` | 400 | a name of 1 to 64 characters; members must be accounts of this partner, each once |
| `permission_denied` | 403 | groups need `admin` and `accounts_manage` at the partner root; naming a group on an entry needs `admin`, or owning the entry and belonging to the group |
| `account_group_not_found` | 404 | the group does not exist (or is retired, when naming it on a folder) |
| `revision_conflict` | 409 | the group changed; refresh and review |
| `path_exists` | 409 | another active group has that name |
| `account_group_retired` | 409 | make a new group |

## How the database enforces it

Migration 153 adds `account_groups` under forced row-level security
(managers write; members read their own groups), a guard that needs the
exact `AccountGroupChanged` event, sorted distinct members that are accounts
of the partner, and never deletes. `namespace_entries.group_id` must match
each entry's journal event, a new entry must take its folder's group, and
only `PathAttrsChanged` may change it. The SQL source check used by
artifact exchanges applies the same three locks.

## Evidence and limits

- `TestAccountGroupsGiveFolderAccessOnlyToMembers` (real PostgreSQL): group
  rules and refusals; members get the group bits and others the other bits;
  new folders take the group, moves keep it, owners may clear it; naming
  rules; a new member's access at the next transaction; a retired group
  opening nothing; forged groups, forged entry groups and deletes refused;
  an account outside every group seeing no group rows.
- `TestAccountGroupsOverHTTPSLimitAGroupFolderToItsMembers`: the routes and
  refusals; a member's upload taking the folder's group; a non-member
  refused the listing and the download; the SQL source check agreeing for
  both; clearing the group opening the folder.
- `TestAccountGroupsNativeBrowserLimitAFolderToItsMembers` (sandboxed
  browser): a manager makes a group and limits a folder to it; the member
  uploads; another account is refused.

[Declarative partner configuration](partner-config.md) can declare groups
and the group each folder names.

An [account template](account-templates.md) may name a group: every account
made from it, one at a time or by importing a list, joins that group in the
same transaction (migration 154).

Not yet done: one group per folder (no lists of groups), and runs on native
Linux and Windows browsers.
