# OIDC directory sign-in

People can sign in to the freightctl browser workspace through an OpenID
Connect identity provider (IdP) such as Dex, Keycloak, Entra ID or Okta.

Think of a hotel front desk that accepts a passport. The IdP (the passport
office) vouches for who the person is and which directory groups they are in.
freightctl checks that the passport is genuine, was issued for this desk and
was issued just now. Then it hands out a room key: a short-lived account
credential and browser session. The key opens only the rooms that the person's
groups were delegated.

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
- **Never signs in again.** The account expires on its own.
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
  "roles": [
    {"group": "freightctl-operators", "permissions": ["list", "read", "write"], "namespace_root": "/"}
  ]
}
```

Store secrets as references to protected files, never inline values. Create
the cookie key with `freightctl token`. Register only `redirect_url` with the
IdP.

## Refusals

| Status | Code | Meaning and next step |
|---|---|---|
| 404 | `oidc_not_configured` | `serve` was started without `--oidc-config`. |
| 400 | `oidc_state_invalid` | The attempt cookie is missing, expired, replayed or belongs to another browser. Start again. |
| 502 | `oidc_provider_unavailable` | The IdP refused the request or could not be reached, or a code was already redeemed. Check the IdP and its CA. |
| 401 | `oidc_token_rejected` | The ID token's signature or claims failed verification. Check the issuer, client and clocks. |
| 403 | `oidc_no_delegated_role` | None of the person's groups map to a role, or the groups name different roots. |
| 403 | `permission_denied` | A role delegates more than the manager credential holds. |
| 403 | `account_revoked` | An operator revoked this person's account. |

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

## Limits

- One tenant, partner and IdP per `serve`.
- No RP-initiated or back-channel logout.
- No SCIM or other pre-provisioning: accounts appear at first sign-in.
- No MFA step-up: the IdP's MFA is trusted.
- No `private_key_jwt` client authentication.
- The browser workspace has no IdP button yet. Link people to
  `/v1/oidc/start`.

Agents, applications and other systems sign in without a browser: they
exchange an access token from the same kind of IdP for a delegated account
credential. See [agent sign-in with an identity provider token](agent-token-exchange.md).
