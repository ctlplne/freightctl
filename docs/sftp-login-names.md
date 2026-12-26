# SFTP login names

An SFTP login in freightctl is long on purpose: `<tenant>.<partner>.<account>`
names exactly one account of one partner on a server that may host many.
Partners moving from another server usually have a short username baked
into their scripts and jobs. An **SFTP login name** (alias) is a forwarding
note on the door: it says which account an old, short name now means. The
lock is unchanged: the account's own [registered key](ssh-keys.md) must still verify.

## The rules

- A name is 1 to 64 characters: letters, digits, `_ . @ -`, starting with a
  letter, digit or `_`, and never shaped like a tenant ID.
- Each account has at most one name, and each name belongs to one account of
  the partner. A name is **set once**: setting the same name for the same
  account again changes nothing; another account's name, or a second name
  for an account, is refused (`sftp_login_alias_taken`). Nothing in the
  product can repoint or remove a name.
- Only account managers (`accounts_manage` or `admin`) read or set names.
  Each name is an `SFTPLoginAliasSet` event, and the database refuses a name
  without its exact event.
- A name works only on an SFTP listener started for exactly one partner:

  ```bash
  freightctl serve-sftp --sftp-login-alias-scope "$tenant/$partner" …
  ```

  There, `sftp acme@host` is resolved to that partner's account named
  `acme`; anywhere else the name means nothing. The full login keeps
  working everywhere.

[Importing SFTPGo users](sftpgo-migration.md) sets each user's old username
as its name automatically. To keep the old server's host keys too, so
partners' clients see no host key change, see
[Keep the old server's host keys](sftpgo-migration.md#keep-the-old-servers-host-keys).

## Where to do it

**Browser.** **Accounts > SFTP login names** lists the names with their
accounts and shows the listener flag for this partner. **Set a login name**
offers only accounts that have none yet; a name that breaks the rules
cannot be sent.

**HTTPS API** (see `docs/api/sftp-login-aliases.openapi.json`):
`GET /v1/tenants/{tenant}/partners/{partner}/sftp-login-aliases?after=&limit=`
(names in name order, at most 200 a page, with `next`) and
`POST …/sftp-login-aliases` with `{"account_id","alias"}`.

**CLI**: `sftp-alias-list` and `sftp-alias-set -request-file name.json`.

## Refusals

| Code | HTTP | What to do |
| --- | --- | --- |
| `invalid_sftp_login_alias` | 400 | use the characters above; not a tenant-shaped name |
| `invalid_page_limit` | 400 | a page of 1 to 200 |
| `permission_denied` | 403 | names need `accounts_manage` or `admin` |
| `sftp_login_alias_taken` | 409 | the name is another account's, or this account already has one |

## Evidence and limits

- `TestSFTPLoginNamesOverHTTPSAreSetOnceByManagers` (real HTTPS and
  PostgreSQL): a reader can neither read nor set names; a name is set once;
  taken and second names, malformed and tenant-shaped names, and bad page
  sizes are refused by name; the list pages in name order.
- `TestAccountGroupCLISavesAndListsGroups` also sets and lists a name
  through the CLI and is refused a second one.
- `TestSFTPLoginNamesNativeBrowserSetsANameOnce` (sandboxed browser): a
  manager sets `acme`, sees it listed, and the account is not offered again.
- Signing in with a name against stock OpenSSH clients is proven by the
  SFTPGo migration journey (`TestMigrationCopiesAndComparesAStockSFTPGoEstate`).

Not yet done: names that can be retired or moved (by design they cannot
today), and runs on native Linux and Windows browsers.
