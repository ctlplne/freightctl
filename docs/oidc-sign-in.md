# OIDC directory sign-in

People can sign in to the freightctl browser workspace through an OpenID
Connect identity provider (IdP) such as Dex, Keycloak, Entra ID or Okta.

Think of a hotel front desk that accepts a passport. The IdP (the passport
office) vouches for who the person is and which directory groups they are in.
freightctl checks that the passport is genuine, was issued for this desk and
was issued just now. Then it hands out a room key: a short-lived account
credential and browser session. The key opens only the rooms that the person's
groups were delegated.

## In the browser

When `serve` has `--oidc-config`, the sign-in page shows **Sign in with your
organization's account** under **Or sign in with your organization**. The
page first asks `GET /v1/sign-in/methods` (public, never cached, four yes/no
answers and no names or addresses) and shows the button only when this
server has an IdP. The button is a plain link to `/v1/oidc/start`: the
browser leaves for the IdP and comes back signed in, on the same Strict
session cookie a credential file gives.

## What happens

1. **Start.** `GET /v1/oidc/start` makes three random values for this one
   attempt:
   - the `state`, which ties the return trip to this browser;
   - the `nonce`, which ties the ID token to this attempt;
   - the PKCE verifier, which ties the code exchange to this server.

The request and response bodies are in [api/sign-in.openapi.json](api/sign-in.openapi.json).

   The values are sealed with AES-256-GCM into the `__Host-freightctl-oidc`
   cookie. The cookie is Secure, HttpOnly and SameSite=Lax, lives 10 minutes
   and is bound to the tenant, partner and client. Then the browser is sent to
   the IdP with the S256 code challenge. freightctl stores nothing per
   attempt.
2. **Callback.** `GET /v1/oidc/callback` clears the attempt cookie first,
   whatever the outcome, so a callback URL works at most once. Then it runs
   these checks in order:
   1. The returned `state` must equal the sealed one (constant-time compare).
   2. The code is redeemed at the token endpoint with `client_secret_basic` and
      the PKCE verifier.
   3. The ID token's signature is verified against the IdP's JWKS. Only RS256
      with keys of 2048 bits or more, and ES256, are accepted. The `none` and
      HMAC algorithms are refused, as are embedded keys and critical headers.
      An unknown `kid` triggers at most one JWKS refetch every 30 seconds.
   4. The claims are checked: an exact `iss`; this client in `aud`; an `azp`
      when there are several audiences; `exp` and `iat` within 60 seconds of
      clock skew; `nbf`; and this attempt's `nonce`.
3. **Delegation.** The token's groups claim is matched exactly against the
   configured roles.
   - Matching roles give the union of their permissions under one namespace
     root.
   - Roles with different roots are refused as ambiguous.
   - No matching role is refused.
4. **Account.** A *manager* credential runs ordinary account commands, the
   same path an administrator would use. The commands are idempotent per
   attempt, so a retried callback replays instead of repeating.
   - **Account identity.** The person's account ID is stable: a digest of the
     issuer, subject, tenant and partner.
   - **First sign-in** creates the account.
   - **Later sign-ins with the same groups** renew it: a new credential and
     expiry under the same authority revision. Approvals the person gave and
     other records bound to their authority carry over. See
     [signing in again keeps what you approved](sign-in-renewal.md).
   - **Later sign-ins whose groups changed** what the person may do update
     the policy and rotate the credential instead. Rotation moves the
     authority revision.
   - **Either way**, the person's earlier browser sessions end.
   - **Expiry.** Every account expires `account_lifetime_seconds` after its
     latest sign-in.
   - **Session.** freightctl then sets the same Strict browser session cookie
     that a credential login sets, and redirects to `/`.

## Removing access

- **Removed from the directory group.** The person's next sign-in is refused
  (`oidc_no_delegated_role`). That refusal also rotates the account to a
  credential nobody holds, so any open session ends at its next request.
- **Re-added to the group.** The next sign-in restores the same account.
- **Never signs in again.** The account expires on its own. What the person
  handed out ends with it, or some days later if the partner's [link
  rule](link-grace.md) says so. Revoke the account to end it at once.
- **Revoked by an operator.** The account stays revoked. Sign-in returns
  `account_revoked`.

## Delegation bound

The manager credential must be an account administrator: `admin` and
`accounts_manage` at `/`. It must also hold every permission that any role
delegates. A role that grants more than the manager holds is refused at
sign-in, and no account is created. IdP groups can never grant more than the
operator gave the manager.

## Configuration

Pass the configuration to `serve` with `--oidc-config`. This example is JSON
with comments. Remove the comments before use, because the parser is strict
and refuses unknown fields.

```json
{
  "schema_version": 1,
  "tenant": "<tenant uuid>",
  "partner": "<partner uuid>",
  "issuer": "https://idp.example.com/dex",          // exact; https; no trailing slash
  "client_id": "freightctl",
  "client_secret_reference": "/path/to/.private/oidc-client-secret",
  "redirect_url": "https://files.example.com/v1/oidc/callback",
  "issuer_ca_file": "/path/to/idp-ca.pem",           // optional private CA
  "manager_token_reference": "/path/to/.private/oidc-manager-token",
  "cookie_key_reference": "/path/to/.private/oidc-cookie-key",  // at least 32 bytes
  "groups_claim": "groups",                          // default "groups"
  "extra_scopes": ["email", "groups"],
  "account_lifetime_seconds": 900,                   // 10 to 86400
  "require_acr": ["gold"],                           // optional; see below
  "require_amr": ["otp"],                            // optional; see below
  "roles": [
    {"group": "freightctl-operators", "permissions": ["list", "read", "write"], "namespace_root": "/"}
  ]
}
```

Store secrets as references to protected files, never inline values. Create
the cookie key with `freightctl token`. Register only `redirect_url` with the
IdP.

## Requiring the IdP's extra step (MFA)

Two optional lists make every sign-in need an extra step at the IdP, such
as a code from an authenticator app:

- `require_acr` lists 1 to 8 authentication context classes (`acr` values,
  with no spaces and no duplicates). The ID token's `acr` must be one of
  them.
- `require_amr` lists 1 to 8 authentication methods (RFC 8176 `amr` values
  of up to 64 characters, such as `otp`, `hwk` or `mfa`). Every one of
  them must appear in the ID token's `amr`.

Set either list, or both; with both, both must hold.

**ELI5:** the front desk now also asks to see the stamp that says the
passport office checked a second document. freightctl tells the office
which stamps it accepts, then reads the stamp on the passport itself. A
passport without one of those stamps is turned away, however genuine.

- **Asking.** freightctl sends `require_acr` as `acr_values` on the
  authorization request. OpenID Connect makes that a request the IdP may
  ignore. Keycloak, for example, ignores a class it does not know and stops
  at the password. There is no standard way to ask for `amr` methods, so
  the IdP's own policy must apply them: for example Microsoft Entra ID
  Conditional Access, which reports MFA as `amr` `mfa`.
- **Checking.** After the ID token's signature and claims verify, its `acr`
  and `amr` must meet the lists, whatever the IdP did. Otherwise sign-in is
  refused with `403 oidc_mfa_required`. A malformed `acr`, or an `amr` that
  is not an array of strings, counts as none. The check comes before any
  account is created, changed or disabled, so a refused person keeps
  whatever account they had, unchanged. The `oidc_sign_in` log line records
  the `acr` and `amr` that were accepted, and `oidc_sign_in_refused` with the
  reason `oidc_mfa_required` those the token named instead.
- **Classes are the IdP's names.** Configure the IdP to name the stronger
  sign-in, then list that name. In Keycloak, the step-up browser flow with
  "Condition - Level of Authentication" sub-flows and an ACR-to-level map on
  the client (`{"silver":1,"gold":2}`) issues `acr` `gold` only after the
  level-2 sub-flow, such as **OTP Form**, has run. Keycloak's
  **Authentication Method Reference (AMR)** mapper fills `amr` from each
  executed step's **Authenticator Reference** (`default.reference.value` in
  the step's configuration): `pwd` on **Username Password Form** and `otp` on
  **OTP Form**.
- **Give each reference an age in Keycloak.** Next to it, set
  **Authenticator Reference Max Age** (`default.reference.maxAge`) to at
  least 60 seconds. Keycloak counts a reference only that long after the step
  was done, and an empty field means 0: only within the same second. The
  token is made a moment later, once the browser is back at freightctl. With
  an empty field some sign-ins would therefore be refused with
  `oidc_mfa_required` and others not, depending on when the second ended.

Without either list, freightctl accepts any `acr` and `amr`, and an MFA
step is whatever the IdP itself enforces.

## Refusals

| Status | Code | Meaning and next step |
|---|---|---|
| 404 | `oidc_not_configured` | `serve` was started without `--oidc-config`. |
| 400 | `oidc_state_invalid` | The attempt cookie is missing, expired, replayed or belongs to another browser. Start again. |
| 502 | `oidc_provider_unavailable` | The IdP refused the request or could not be reached, or a code was already redeemed. Check the IdP and its CA. |
| 401 | `oidc_token_rejected` | The ID token's signature or claims failed verification. Check the issuer, client and clocks. |
| 403 | `oidc_mfa_required` | `require_acr` or `require_amr` is set and the ID token's `acr` is not listed, or its `amr` lacks a listed method: the IdP did not confirm the extra step. Complete it at the IdP, or fix the IdP's flow or the lists. If Keycloak confirms it only now and then, its reference has [no age](#requiring-the-idps-extra-step-mfa). |
| 403 | `oidc_no_delegated_role` | None of the person's groups map to a role, or the groups name different roots. |
| 403 | `permission_denied` | A role delegates more than the manager credential holds. |
| 403 | `account_revoked` | An operator revoked this person's account. |

**In a person's browser.** When the callback request is a top-level page
navigation (the browser sends `Sec-Fetch-Mode: navigate` and
`Sec-Fetch-Dest: document`), a refusal answers `303` to
`/#sign-in-refused=<code>` instead of the JSON, and sets no session cookie.
Like a note on the door saying why it stayed shut, the code rides in the
fragment, which never reaches a server; the sign-in page says what happened
in words and removes the code from the address bar. API clients and scripts
keep the JSON refusal above.

## Proof

`TestOIDCSignInThroughStockDexAndOpenLDAP` (build tags `integration oidcpeer`)
runs the stock Dex v2.45.1 image, pinned by digest, with its LDAP connector
pointed at a task-owned stock OpenLDAP `slapd`. The test uses real PostgreSQL,
and group changes are made with the stock `ldapmodify`. It checks:

- a successful login carries exactly the delegated permissions;
- a callback replay is refused, both without the attempt cookie and with
  another attempt's cookie;
- a tampered state is refused;
- over-delegation is refused;
- group removal refuses sign-in and ends the open session;
- re-adding the group restores the same account;
- the account expires on its own.

`TestOIDCSignInNativeBrowserFollowsTheProviderButton` (build tags
`integration oidcpeer sharebrowser`) walks a real Chromium-family browser
through the same Dex and directory from the embedded sign-in page. The
browser reaches freightctl as `localhost` and Dex as `127.0.0.1`, two
different sites, so the return trip crosses sites as it does with a real
IdP; with the attempt cookie made `SameSite=Strict`, that walk fails. The page
shows the button and no directory form. A person in no delegated group comes
back to the sign-in page with the reason in words and a clean address bar.
An operator lands in the workspace, stays signed in across a reload and is
signed out by **Sign out**. Only freightctl and Dex are contacted, no password
appears in an address, axe finds no WCAG 2.2 AA violation, and PostgreSQL
records exactly one session, opened and then revoked.

`TestOIDCStepUpThroughStockKeycloakNativeBrowser` (build tags
`integration keycloakpeer sharebrowser`) runs stock Keycloak 26.8.2, pinned
by digest, as the IdP. Keycloak runs its documented step-up flow: level 1
is the password, level 2 is the code from an authenticator app (RFC 6238),
acr `silver` and `gold` name the two levels, and its AMR mapper names the
steps that ran (`pwd`, `otp`). Three freightctl servers use the same realm,
and a real browser crosses sites to each:

- **Requires acr `gold` and amr `otp`.** Its authorization request carries
  `acr_values=gold`. Keycloak asks Ana for the password and then for the
  code, which the script computes from the secret the realm holds.
  freightctl accepts the token, which names both, and opens the workspace.
- **Requires acr `platinum`, a class Keycloak never issues.** Keycloak
  stops at the password. freightctl refuses with the reason in words on a
  clean sign-in page.
- **Requires only amr `otp`.** Its request asks for no class, so Keycloak
  stops at the password and its token's `amr` is only `pwd`. freightctl
  refuses the same way.

Only freightctl and Keycloak are contacted, and neither the password nor
the code appears in an address. axe finds no violation on any of the three
pages. PostgreSQL records exactly one browser session, the `gold` one.

## Limits

- One tenant, partner and IdP per `serve`.
- No RP-initiated or back-channel logout.
- No SCIM or other pre-provisioning: accounts appear at first sign-in.
- An `amr` requirement is only checked: nothing asks the IdP for it.
- Only Keycloak's step-up flow ran here; other IdPs' class and method names
  are configuration.
- No `private_key_jwt` client authentication.

Agents, applications and other systems sign in without a browser: they
exchange an access token from the same kind of IdP for a delegated account
credential. See [agent sign-in with an identity provider token](agent-token-exchange.md).
