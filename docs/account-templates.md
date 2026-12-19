# Account templates

An account template is a rubber stamp for new accounts. An account manager
carves it once: which folder a new account opens (or a new folder of its own
inside one, made for each account), what it may do there, and how long it
lasts. Every account made with the stamp comes out the same, so nobody
hand-types a permission list wrong on a busy day. A stamp grants nothing by
itself: making an account from it is the ordinary account creation, reviewed
by the manager and re-checked by every account guard.

## What a template holds

| Part | Rule |
| --- | --- |
| Name | 1 to 64 characters of plain text, unique among active templates |
| Folder | a canonical folder such as `/partners`; it must exist when an account is made |
| Home folders | optional: each account gets a new folder of its own inside the folder, named from its label as lower-case letters, digits and single dashes (`Dana Supplier (EU)` becomes `/partners/dana-supplier-eu`) |
| Permissions | one or more of the account permissions |
| Lifetime | optional, 1 to 3,650 days, counted from the moment each account is made |
| Group | optional: an active [account group](account-groups.md) every account made from the template joins, in the same transaction, as the group's next revision; if the group is retired later, the template refuses to make accounts until it names another group or none |

A home folder is made in the same transaction as its account, so there is
never an account without its folder or a folder left behind by a failed
creation. It must not exist yet: two people whose labels give the same name
get `path_exists`, and the second needs a different label. The folder is
group-writable (mode `0770`) so its account, which did not create it, may
use it. Accounts whose own root covers the parent folder can reach it as
they can any shared folder, so give such accounts a narrower root. Making
home folders also needs the manager's own `write`.

## Changing and retiring

A template is created with an ID the caller chooses, so a retried create
returns the same template. Updates and retirement name the revision they
replace (`revision_conflict` otherwise). A retired template makes no more
accounts; accounts already made keep their own policy, because each account
records its own folder, permissions and expiry. Every revision is an
immutable `AccountTemplateChanged` event.

## Making an account

Name the template and the **revision you reviewed**: if someone changed the
template since, the account is refused (`revision_conflict`) instead of
quietly getting the new shape. The new account's credential is made where
you are (the browser or `freightctl token`) and only its SHA-256 reaches the
server. The same `Idempotency-Key` returns the original account, even if
the lifetime would now count from a later moment, with the template
revision it was made from, its home folder and group, and `replayed: true`.
Those come from a template receipt written in the same transaction
(migration 171), so a retry answers what was made rather than what the
retry asked for. The same key with another template, revision, account ID
or label is a different request and answers `409` `idempotency_conflict`,
as does a key first used for an ordinary account command. A retry with
another credential answers the original account, which keeps its first
credential: that is how a second run of an import learns which people an
earlier run made, and the imports then check each new file by signing in
with it.

## Where to do it

**Browser.** **Accounts** has **Account templates**: the list with **Edit**
and **Retire**, **New template** (the editor opens only when asked), and
**New account from a template**, which shows the folder, permissions and
lifetime the account will get, makes its credential, requires you to save
the credential file, and only then creates the account.

**HTTPS API** (see `docs/api/account-templates.openapi.json`):

| Route | Who |
| --- | --- |
| `GET /v1/tenants/{tenant}/partners/{partner}/account-templates` | account manager |
| `POST …/account-templates` | account manager; `{"operation":"create"|"update"|"retire","id","expected_revision","template"}` |
| `POST …/account-templates/{template}/accounts` | account manager; `Idempotency-Key`; `{"template_revision","id","label","credential_sha256"}` |

**CLI**:

```bash
freightctl account-template-save -request-file template.json
```

```bash
freightctl account-create-from-template -request-file account.json -new-token-file .private/new.token -idempotency-key a1
```

`account-template-list` lists them. Make the new credential with
`freightctl token -token-file .private/new.token` first.

## Importing a list of people

Think of a list import as running the stamp once per name. Give it one
template revision and a list of labels; every label becomes an account
made exactly as above, with its own new credential.

**The list.** One label per line, or a CSV whose header row has a `label`
column (other columns such as e-mail addresses are ignored). Quoted
fields may hold commas, doubled quotes and line breaks; blank rows are
skipped. At most 64 KiB, 1,000 people from the CLI and 200 in the
browser. Nothing is created until the whole list is clean: an invalid
label, a repeated label, or two labels that would get the same home
folder (`Acme Logistics` and `ACME logistics`) are reported with their
row numbers first. The browser and the CLI read a list identically; both
must reproduce `internal/store/testdata/account-import.json`.

**Running it again is safe.** Each account's ID and request key come from
the tenant, partner, template and label, not from chance. Running the
same list again, after a crash, a lost answer or by mistake, finds the
accounts already made instead of making new ones. A template changed
since you reviewed it stops the import (`revision_conflict`); a row whose
folder or account already exists is refused by itself and the rest
continue.

**Credentials.** In the browser, **Accounts > Account templates > Import a
list of people** checks the list, shows each person's folder, then makes
every credential in the browser and offers one download: a ZIP with a
`freightctl-<account>.token` file for each person (stored as owner-only
files) and `accounts.csv` saying who gets which. Creation stays disabled
until it is saved. Rows made by an earlier import are marked *already
created*: the file saved then opens them, not the new one.

From the CLI, each person's credential is a new file in `-token-dir` (a
private folder; existing files are kept and reused when the list runs
again):

```bash
freightctl account-import -tenant "$tenant" -partner "$partner" -token-file .private/manager.token -template "$template" -template-revision 1 -source-file .private/people.csv -token-dir .private/imported -out .private/import.json
```

The report lists each row's account, folder, file and outcome:
`created`, `replayed`, `refused_exists`, `refused_invalid`, or
`replayed_other_credential` when the account exists but the file in
`-token-dir` does not sign in as it (the CLI checks every file by signing
in with it). Files made in this run that open nothing are removed. Hand
each person only their own file.

## Refusals

| Code | HTTP | What to do |
| --- | --- | --- |
| `invalid_account_template` | 400 | fix the name, folder, permissions or lifetime; with home folders, use a label with letters or digits |
| `permission_denied` | 403 | templates need `admin` and `accounts_manage` at the partner root; home folders also need `write` |
| `account_template_not_found` | 404 | refresh the list |
| `revision_conflict` | 409 | the template changed; review it again |
| `path_exists` | 409 | another active template has that name, or the home folder already exists |
| `account_template_retired` | 409 | choose an active template |

## How the database enforces it

Migration 152 adds `account_templates` under forced row-level security: only
account managers read or write it, every change needs its exact event, a
retired template stays retired, permissions are sorted and distinct, and
rows are never deleted. The account itself passes the ordinary account
guards and command receipts.

## Evidence and limits

- `TestAccountTemplatesCreateConsistentAccountsWithHomeFolders` (real
  PostgreSQL): invalid templates, a reader refused, replayed creation, a
  duplicate name, an account with exactly the template's permissions, a
  lifetime from its making and a new `0770` home folder, a retry returning
  the same account, an existing home folder refused, a stale revision
  refused, a retired template refused, and raw SQL forgeries refused.
- `TestAccountTemplateCLISavesListsAndMakesAccounts` runs the CLI.
- `TestHomeFolderNameTable` and `web/tests/account-templates.test.mjs`
  hold the same naming table, so the browser shows the folder the server
  will make.
- The `sharebrowser` tag runs
  `TestAccountTemplateNativeBrowserMakesAPersonWithTheirOwnFolder` in a real
  sandboxed Chromium-family browser: the manager makes a home-folder
  template and an account from it, the person signs in with the
  browser-made credential, lands in their own folder and uploads there.
- `TestPlanAccountImportMatchesTheSharedFixture` and
  `web/tests/account-import.test.mjs` read the same 13 list cases and derive
  the same IDs and keys; the browser's ZIP is checked entry by entry.
- `TestAccountImportCLIMakesEachPersonOnceWithTheirOwnCredential`: a list
  with problems makes nothing, a reader and a stale revision are refused,
  three people get private credential files that sign in to their own
  folders, the same list again replays them, a taken folder is refused by
  row, a lost credential file is reported, and a retired template stops
  the import.
- `TestAccountImportNativeBrowserImportsAListOnce` (sandboxed browser): a
  folder clash is refused before anything is made, three people are
  imported from one saved ZIP whose every credential signs in as its
  account, and the same list again makes nothing new.

Not yet done: delegating account creation from templates to someone who is not
an account manager, importing from a directory service, and runs on native
Linux and Windows browsers.
