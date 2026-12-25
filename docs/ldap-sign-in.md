# LDAP directory sign-in

People can sign in to the freightctl browser workspace with their directory
username and password. The directory can be OpenLDAP, 389 Directory Server or
any LDAPv3 server with a groups subtree.

Think of a club door with a member list. freightctl never stores or judges
the password. It asks the directory, over TLS, which entry carries this
username. Then it asks the directory to check the password by binding as
that entry. Then it reads which groups list the entry. The person gets a
short-lived account that opens only what those groups were delegated, the
same way as with [OIDC sign-in](oidc-sign-in.md).

## In the browser

When `serve` has `--ldap-config`, the sign-in page shows a second form under
**Or sign in with your organization**: **Directory username**, **Directory
password** and **Sign in with the directory**. Like a door that lists which
keys it takes, the page first asks `GET /v1/sign-in/methods` (public, never
cached, four yes/no answers and no names or addresses) and shows the form
only when this server has a directory.

- The button stays off until the username matches the rule below and the
  password is not empty, so malformed input never leaves the page.
- The password travels only in the request body, never in an address. The
  form empties the password field after every attempt.
- A refusal is said in words on the same page, for example a wrong password
  or a directory account in no delegated group.
- Success sets the same Strict session cookie a credential file sets, so a
  reload keeps you signed in and **Sign out** ends the session.

## What happens

`POST /v1/ldap/sign-in` takes the JSON body
`{"username":"ana","password":"…"}`.

The request and response bodies are in [api/sign-in.openapi.json](api/sign-in.openapi.json).

1. **Same origin only.** The request must carry this site's `Origin`. A page
   on another site cannot log a victim into the attacker's account (login
   CSRF).
2. **Input check.** These are refused before the directory is contacted:
   - usernames that do not match `[A-Za-z0-9][A-Za-z0-9._@-]{0,127}`;
   - empty passwords. LDAP treats an empty-password bind as an anonymous
     bind that "succeeds" (RFC 4513 §5.1.2).
   - passwords over 512 bytes;
   - passwords containing NUL.
3. **Guessing limit.** After 5 wrong passwords within 15 minutes, that
   username gets 429 for the rest of the window. Other usernames are not
   affected. The directory's own lockout policy still applies.
4. **Directory checks.** freightctl opens `ldaps://` with TLS 1.3 only and
   verifies the server certificate against the system roots plus `ca_file`.
   Plain `ldap://` and StartTLS are refused. Then:
   1. It binds as the read-only service account.
   2. It searches `user_base_dn` for exactly one entry with the user object
      class and username attribute. The search filter is built as structured
      BER, never as text, so `*)(` in a name is just characters to compare.
   3. It binds as that entry with the password.
   4. It binds again as the service account and searches `group_base_dn` for
      groups whose member attribute names the entry. At most 256 groups are
      read; more is refused rather than silently cut short.
5. **Same answer for unknown names.** An unknown or ambiguous username gives
   the same 401 as a wrong password, so the form does not reveal who exists.
6. **Delegation.** Roles map exact group names to permissions under one root,
   and the manager credential runs the account commands. This is the same
   code as OIDC.
   - The account ID comes from the entry's `entryUUID`, so renaming or moving
     the entry keeps the same account.
   - Every account expires `account_lifetime_seconds` after its latest
     sign-in.
   - A later sign-in with the same groups renews the account and keeps its
     authority revision. A changed delegation rotates it. Either way,
     earlier sessions end. See
     [signing in again keeps what you approved](sign-in-renewal.md).
7. **Session.** The response sets the Strict browser session cookie and
   returns the identity and CSRF token, the same as a credential login.

## Removing access

| What happens | Effect |
|---|---|
| The person is removed from the group | Their next sign-in is refused (`ldap_no_delegated_role`). Their open session ends, because the account is rotated to a credential nobody holds. |
| An operator revokes the account | Sign-in stays refused (`account_revoked`), even after the person rejoins the group. |
| The person stops signing in | The account expires on its own. What they handed out ends with it, or some days later if the partner's [link rule](link-grace.md) says so. Revoke the account to end it at once. |

## Delegation bound

The manager credential must hold `admin` and `accounts_manage` at `/`. It
must also hold every permission that any role delegates. A role that grants
more is refused with `permission_denied`, and no account is created.

## Configuration

Pass the configuration to `serve` with `--ldap-config`. The parser is strict,
so remove the comments before use.

```json
{
  "schema_version": 1,
  "tenant": "<tenant uuid>",
  "partner": "<partner uuid>",
  "url": "ldaps://ldap.example.com:636",
  "ca_file": "/path/to/directory-ca.pem",
  "bind_dn": "cn=freightctl-reader,dc=example,dc=com",
  "bind_password_reference": "/path/to/.private/ldap-reader-password",
  "user_base_dn": "ou=people,dc=example,dc=com",
  "user_object_class": "inetOrgPerson",      // default
  "username_attribute": "uid",               // default; sAMAccountName on AD
  "id_attribute": "entryUUID",               // default; objectGUID on AD is binary and not yet supported
  "name_attribute": "mail",                  // default; used for the account label
  "group_base_dn": "ou=groups,dc=example,dc=com",
  "group_object_class": "groupOfNames",      // default
  "group_member_attribute": "member",        // default
  "group_name_attribute": "cn",              // default
  "manager_token_reference": "/path/to/.private/ldap-manager-token",
  "account_lifetime_seconds": 900,
  "roles": [
    {"group": "freightctl-operators", "permissions": ["list", "read", "write"], "namespace_root": "/"}
  ]
}
```

## Refusals

| Status | Code | Meaning and next step |
|---|---|---|
| 404 | `ldap_not_configured` | `serve` was started without `--ldap-config`. |
| 403 | `browser_origin_denied` | The request did not come from this site. |
| 400 | `invalid_ldap_sign_in_request` | The body, username or password shape is not acceptable. |
| 401 | `ldap_credentials_invalid` | Wrong password, or no single entry has this username. |
| 429 | `ldap_sign_in_throttled` | Too many wrong passwords for this username. Wait 15 minutes. |
| 503 | `ldap_sign_in_busy` | Four sign-ins are already talking to the directory. Retry. |
| 502 | `ldap_directory_unavailable` | Connection, TLS, service bind, search or ID attribute failure. Check the directory and its CA. |
| 403 | `ldap_no_delegated_role` | No role matches the person's groups, or the groups name different roots. |
| 403 | `permission_denied` | A role delegates more than the manager holds. |
| 403 | `account_revoked` | An operator revoked this person's account. |

## Proof

`TestLDAPSignInAgainstStockOpenLDAPOverTLS13` (build tags
`integration ldappeer`) runs a task-owned stock OpenLDAP `slapd`. Stock
nginx, with its stream module, serves it as LDAPS: one listener for TLS 1.3
only and one for TLS 1.2 only. The test uses real PostgreSQL, and group
changes are made with the stock `ldapmodify`. It checks:

- the TLS 1.2-only listener, an untrusted certificate and `ldap://` are all
  refused;
- a successful login carries exactly the delegated permissions;
- a wrong password, an unknown user and another user's password give
  identical 401s;
- filter characters and empty passwords are refused before the directory is
  contacted;
- missing or foreign origins are refused;
- repeated guessing gives 429;
- over-delegation is refused;
- group removal refuses sign-in and ends the open session;
- operator revocation outlasts rejoining the group;
- the account expires on its own.

`TestDirectorySignInNativeBrowserUsesTheDirectoryForm` (build tags
`integration ldappeer sharebrowser`) walks a real Chromium-family browser
through the same stock directory and the embedded page. The page shows the
directory form and no provider buttons. It keeps the button off for filter
characters. A wrong password and a person in no delegated group are refused
in words, and the password field is emptied. The right password opens the
workspace, survives a reload and ends on sign-out. No password appears in
an address, axe finds no WCAG 2.2 AA violation, and PostgreSQL records
exactly one session, opened and then revoked.

## Limits

- One directory, tenant and partner per `serve`.
- Browser and API sign-in only: SFTP, FTPS and other protocol logins still
  use account credentials, not directory passwords.
- No nested or dynamic groups.
- No paged results beyond 256 groups.
- No Active Directory `objectGUID` or `userAccountControl` handling.
- No StartTLS.
- Failure counts are kept in memory per process.
