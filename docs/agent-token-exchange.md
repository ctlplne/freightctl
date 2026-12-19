# Agent sign-in with an identity provider token

Agents, applications and other systems can sign in to freightctl without a
browser and without a credential an operator copied to them. They show
freightctl an access token that the customer's own identity provider (IdP)
issued to them, and get a short-lived freightctl account credential in
return. This is the OAuth 2.0 token exchange ([RFC 8693]), fed by the OAuth 2.0
client credentials grant ([RFC 6749] section 4.4).

Think of a contractor's site badge. The contractor's employer (the IdP) prints
a dated badge naming the contractor and the site it is for. At the gate,
freightctl checks four things:

1. The badge is genuine (the IdP's signature).
2. It is for this site (the audience).
3. It belongs to a contractor the operator approved (the client).
4. It has not run out (the expiry).

Then the gate hands over a visitor pass, an ordinary account credential. The
pass opens only the doors the operator approved for that contractor, and it
expires no later than the badge itself. When the employer stops printing badges
for someone, their access ends when their last badge runs out.

The agent then uses the pass like any account credential: the HTTPS API, the
CLI and the MCP tools all accept it, with the same permissions, policy,
idempotency and audit as every other caller. Receiving a file through it never
grants forwarding or execution rights.

## What happens

1. **The agent gets a token from its IdP.** It authenticates to the IdP as its
   own client, for example with a client secret or a private key, and asks for
   a token with `grant_type=client_credentials`. freightctl never sees that
   client secret.
2. **The agent posts the token to freightctl.**
   `POST /v1/oidc/token-exchange` with an
   `application/x-www-form-urlencoded` body:

The request and response bodies are in [api/sign-in.openapi.json](api/sign-in.openapi.json).

   | Field | Value |
   | --- | --- |
   | `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
   | `subject_token` | the IdP access token (at most 16 KiB) |
   | `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` (or `...:jwt`) |
   | `requested_token_type` | optional; only `urn:ietf:params:oauth:token-type:access_token` |

   Each field appears once. Anything else (`actor_token`, `audience`,
   `resource`, `scope`, a query string or an `Authorization` header) is
   refused. The subject token is the only credential on the request, so no
   second identity can ride along.
3. **freightctl checks the signature.** It reads the IdP's discovery document
   and key set (JWKS) over TLS 1.3, trusting only `issuer_ca_file` when one is
   given. It follows no redirects and bounds every response to 64 KiB. Only
   RS256 with RSA keys of 2048 bits or more, and ES256, are accepted. The
   `none` and HMAC algorithms, embedded keys, key URLs and critical headers
   are refused, so a token cannot choose its own trust. A key ID freightctl
   has not seen triggers at most one key-set fetch every 30 seconds.
4. **freightctl checks the claims.** It refuses the token unless all of these
   hold:
   - `iss` equals the configured `issuer` exactly;
   - `aud` contains the configured `audience`;
   - the token is marked as an access token by its `token_profile`:
     - `rfc9068` ([RFC 9068]): the signed header says `typ: at+jwt`, and a
       `client_id` claim names the client;
     - `keycloak`: the payload says `typ: Bearer`, and `azp` names the client.
   - there is no `nonce`. An ID token answers a person's sign-in and is never
     an access token, even when the same key signed it.
   - `exp` is still in the future. There is no clock-skew allowance, because
     the credential must end with the token.
   - `iat` is no more than 60 seconds in the future; `nbf`, if present, has
     passed (60-second skew); and the token lives at most 24 hours.
   - `sub` and `jti` are present and printable;
   - the client is one the configuration approves, and the `scope` claim holds
     `required_scope`.
5. **freightctl provisions the account.** A *manager* credential runs ordinary
   account commands, the same path an administrator would use.
   - **Account identity.** The account ID is a digest of `oidc-agent`, the
     issuer, the token's `sub`, the tenant and the partner. The same agent
     always maps to the same account, and never to a person's account from
     the same IdP.
   - **Label.** The label is `oidc-agent <client_id>`.
   - **First exchange** creates the account as *renewable*. That property is
     fixed at creation and shown as `"renewable": true` in account listings.
   - **Later exchanges** *renew* the credential when the approval is
     unchanged (see [Renewal keeps the agent's authority](#renewal-keeps-the-agents-authority)).
     If the operator changed the agent's permissions or root, the exchange
     updates and rotates instead.
   - **Expiry.** The credential expires at `credential_lifetime_seconds` from
     now, or at the token's `exp`, whichever comes first. A token with less
     than 5 seconds left is refused.
6. **freightctl answers.** The response is never cached
   (`Cache-Control: no-store`, `Pragma: no-cache`):

   ```json
   {
     "access_token": "<64 hexadecimal characters>",
     "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
     "token_type": "Bearer",
     "expires_in": 118,
     "expires_at": "2026-12-18T05:36:10Z",
     "tenant": "<tenant UUID>",
     "partner": "<partner UUID>",
     "account_id": "<account UUID>",
     "client_id": "agent-orders",
     "permissions": ["list", "read", "write"],
     "namespace_root": "/agents/orders"
   }
   ```

   At most four exchanges run at once; a fifth is refused with
   `oidc_token_exchange_busy`.

## Using the credential

Send it like any account credential:
`Authorization: Bearer <access_token>` on
`/v1/tenants/{tenant}/partners/{partner}/...`. It also works in the CLI's
`--token-file` and in the MCP tools.

The agent's `/` is its approved `namespace_root`. For example, `agent-orders`
uploading `/in.txt` writes `/agents/orders/in.txt`. It cannot name a path
outside that root.

The operator prepares each root folder before the agent's first exchange. The
agent does not own that folder, so the folder's *group* permission bits decide
what the agent may do there:
- **The agent writes.** Create the folder with mode `0770`.
- **The agent only reads.** `0750` is enough.

## Ending an agent's access

| What changes | Effect |
| --- | --- |
| **The IdP disables the client or its secret** | The IdP issues no new tokens. Tokens it already issued stay valid until they expire, because a signed token carries no revocation check. Credentials exchanged for them also last until that expiry and no longer. Keep the IdP's access token lifespan short, for example 5 minutes. |
| **The IdP withdraws the required scope** | The next exchange is refused (`oidc_token_exchange_not_delegated`), and that refusal ends the agent's current credential at once. |
| **The operator removes the client from `agents`** | Same as above: the next exchange is refused and ends the current credential. A restored approval brings back the same account. |
| **The operator revokes the account in freightctl** | The credential stops at once, and every later exchange is refused (`account_revoked`). The account stays revoked. |
| **The agent exchanges again** | The new credential replaces the old one immediately, under the same authority revision. An upload still streaming under the old credential is refused at its commit check (401) and leaves nothing behind; the agent retries it with the new credential. Endpoint registrations, offers waiting for the agent and approvals it gave carry over. |

## Renewal keeps the agent's authority

freightctl stamps every account with an *authority revision*, a number that
changes whenever what the account may do, or the secret that proves it is
that account, changes. Some records copy the stamp and stop applying when it
moves on:
- exchange endpoint registrations that name the account;
- exchange offers waiting for it;
- approvals it gave.

That is the right reaction when an operator rotates a credential, perhaps
because it leaked. An agent, though, gets a fresh credential every few
minutes with exactly the same approval. Think of a building pass reprinted
every morning with the same doors on it: the visitor book should not forget
the visitor each time.

So a token exchange *renews* a renewable account instead of rotating it:
- **What may change.** Only the credential proof, and an expiry at most a day
  ahead (in practice, no later than the token).
- **What must stay.** The label, permissions and root stay exactly as they
  were, and the account must not be revoked.
- **The stamp.** It stays the same, so the records above carry over.
- **The old credential** still stops at once, because authentication matches
  the exact credential proof.

Renewal ends where the delegation changes:
- **The operator changes the agent's permissions or root.** The next exchange
  updates and rotates. The stamp moves, and records made under the old
  approval stop applying.
- **Withdrawal or revocation.** A withdrawn approval or scope rotates the
  account to a credential nobody holds, and an operator's revocation ends it
  for good. Both move the stamp.
- **The database checks it too.** A forged `renew` written past the
  application, one that changes permissions or targets an account that is not
  renewable, is refused. Only a rotation, which moves the stamp, can switch
  renewability on, and nothing can switch it off.

People who sign in through OIDC, SAML, LDAP or RADIUS renew the same way. See
[signing in again keeps what you approved](sign-in-renewal.md).

## Provider key rotation and outages

- **Key rotation.** freightctl keeps the discovery document and key set for up
  to 10 minutes. A token signed with a new key makes freightctl fetch the key
  set again, at most once every 30 seconds. So for up to 30 seconds after a
  rotation, a token signed with the new key can be refused; retry it. Tokens
  signed with the old key keep working while the IdP still publishes that key.
- **Outage.** freightctl never accepts a token it cannot verify. If it holds no
  keys, the exchange is refused (`oidc_provider_unavailable`, 502). Keys
  fetched in the last 10 minutes keep verifying tokens the IdP already signed.
- **What keeps working.** Credentials already exchanged work until they
  expire. Ordinary account credentials, other sign-in methods and every
  transfer keep working: core operation does not depend on the IdP.

## Delegation bound

The manager credential must be an account administrator: `admin` and
`accounts_manage` at `/`. It must also hold every permission any agent is
approved for. An approval that grants more than the manager holds is refused
at the exchange, and no account is created. The IdP can never grant more than
the operator gave the manager.

## Configuration

Pass the configuration to `serve` with `--oidc-token-exchange-config`. The
parser is strict: unknown fields, a second JSON document, a plain-HTTP issuer
and unknown permissions are refused, and serve stops rather than starting
without agent sign-in.

```json
{
  "schema_version": 1,
  "tenant": "11111111-1111-4111-8111-111111111111",
  "partner": "22222222-2222-4222-8222-222222222222",
  "issuer": "https://idp.example.test/realms/freightctl",
  "issuer_ca_file": "/etc/freightctl/idp-ca.pem",
  "token_profile": "keycloak",
  "audience": "freightctl",
  "required_scope": "freightctl-exchange",
  "manager_token_reference": "/etc/freightctl/agent-manager.token",
  "credential_lifetime_seconds": 900,
  "agents": [
    {"client_id": "agent-orders", "permissions": ["list", "read", "write"], "namespace_root": "/agents/orders"},
    {"client_id": "agent-billing", "permissions": ["read"], "namespace_root": "/agents/billing"}
  ]
}
```

| Field | Meaning |
| --- | --- |
| `issuer` | Must equal the discovery document's `issuer` and every token's `iss`; `https`, no trailing slash. |
| `issuer_ca_file` | Optional PEM CA trusted for the IdP instead of the system roots. |
| `token_profile` | `rfc9068` or `keycloak` (see the checks above). |
| `audience` | The value the IdP puts in `aud` for tokens meant for freightctl. |
| `required_scope` | A scope token every exchanged token must carry; not `openid`. |
| `manager_token_reference` | A protected file holding the manager credential. |
| `credential_lifetime_seconds` | 60–3600, default 900; the token's `exp` can only shorten it. |
| `agents` | 1–64 approved clients, each with unique `client_id`, known permissions and a canonical root outside `/.freightctl`. |

One configuration serves one tenant and partner.

## Keycloak setup (tested with Keycloak 26.8.2)

1. **Create a client scope.** Name it `freightctl-exchange` (Client scopes →
   Create). Turn on *Include in token scope*.
2. **Create one confidential OpenID Connect client per agent.**
   - Turn on *Client authentication* and *Service accounts roles*.
   - Turn off the standard flow and direct access grants.
   - Add `freightctl-exchange` as a *Default* client scope.
3. **Name freightctl as the audience.** Under the client's dedicated scope, add
   an *Audience* mapper with *Included Custom Audience* `freightctl` and *Add
   to access token* on. Leave *Add to ID token* off.
4. **Choose the token profile.** `token_profile: "keycloak"` needs nothing
   more. For `rfc9068`, do two more things on the client:
   - turn on *Use "at+jwt" as access token header type* (Advanced);
   - add a *User Session Note* mapper with note `client_id` and claim name
     `client_id`, added to the access token.
5. **Get a token, then exchange it.** The agent asks Keycloak for a token and
   exchanges it at freightctl. With stock curl, keep the secret, token and
   credential in files rather than on the command line:

   ```sh
   # agent.curl contains: user = "agent-orders:<client secret>"
   curl -sS --cacert idp-ca.pem -K agent.curl -d grant_type=client_credentials \
     https://idp.example.test/realms/freightctl/protocol/openid-connect/token
   # save access_token to token.jwt (no newline), then:
   curl -sS --cacert freightctl-ca.pem \
     --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
     --data-urlencode subject_token@token.jwt \
     --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:access_token \
     https://files.example.test/v1/oidc/token-exchange
   ```

## Refusals

| HTTP | Code | Next step |
| --- | --- | --- |
| 400 | `invalid_token_exchange_request` | Send exactly the form fields above, with no `Authorization` header. |
| 401 | `oidc_token_exchange_token_rejected` | The token is not a valid, unexpired access token for this audience from this issuer. Get a fresh token and check the audience mapper and token profile. |
| 403 | `oidc_token_exchange_not_delegated` | The client is not approved in `agents`, or the token lacks `required_scope`. |
| 403 | `account_revoked` | An operator revoked this agent's account in freightctl. |
| 403 | `permission_denied` | An approval grants more than the manager credential holds; no account was created or changed. |
| 404 | `oidc_token_exchange_not_configured` | Start serve with `--oidc-token-exchange-config`. |
| 404 | `not_found` | The agent's `namespace_root` folder does not exist. Create it (mode `0770` if the agent writes) before the agent's first exchange. |
| 409 | `revision_conflict` | Two exchanges for the same agent raced; retry once. Replicas sharing a client should each get their own client. |
| 502 | `oidc_provider_unavailable` | freightctl cannot read the IdP's discovery document or keys. Check the IdP and the trusted CA. |
| 503 | `oidc_token_exchange_busy` | Retry shortly. |

## Limits

- **Agent accounts made before renewal.** An agent account created by a
  freightctl build without renewal (F779) rotates once more at its next
  exchange, which switches renewal on. Later unchanged exchanges renew.
- **One credential per agent.** Each exchange replaces the agent's previous
  credential. Replicas that share one client end each other's credential, so
  give each replica its own client.
- **No token introspection.** A token issued before its client was disabled
  stays usable until it expires, and so does a credential exchanged for it.
- **Two token profiles.** freightctl offers only `rfc9068` and `keycloak`.
  Microsoft Entra ID application tokens (`roles` rather than `scope`, `azp` or
  `appid`) and Okta tokens (`scp`, `cid`) need their own profiles and a live
  qualification. They are not offered yet.
- **No delegation chains.** `actor_token` is refused, and the `audience`,
  `resource` and `scope` parameters are not offered.
- **Not qualified against a production IdP.** The proof uses stock Keycloak in
  development mode on loopback, not a production Keycloak cluster or a
  customer's IdP. Choosing the approved provider for agent identity is the
  owner's decision.
- **No Trust Control.** This is the ordinary-provider path; an optional Trust
  Control adapter remains a separate, unqualified integration.
- **Development-mode Keycloak, one host.** The process kills below run a
  real `freightctl serve` killed with SIGKILL on this machine, against
  Keycloak in development mode; they say nothing about the owner's
  production provider or a multi-host deployment.

## Proof

[F779](qualification/evidence/F779-agent-token-exchange.json) and
[F780](qualification/evidence/F780-agent-renewal.json) run stock
Keycloak 26.8.2 (pinned by digest) on real PostgreSQL:
`TestAgentTokenExchangeThroughStockKeycloak` in `internal/api`, with tags
`integration,keycloakpeer`.

- **Stock client.** Curl, playing the agent, gets a client-credentials token,
  exchanges it and uploads.
- **Isolation.** Two agents cannot see each other's roots.
- **Refusals.** Seven wrong identities and authorities are refused, and none
  creates an account:
  - an unapproved client;
  - a missing scope;
  - a token not addressed to freightctl;
  - an ID token;
  - another realm's token;
  - a rewritten payload;
  - a token of the wrong profile.
- **RFC 9068 profile.** An at+jwt token with `client_id` is accepted under the
  `rfc9068` profile.
- **Agent-to-agent exchange.** Two provider-signed-in agents exchange an
  artifact and a separately authorized reply through operator-registered
  endpoints:
  - the sender renews before offering, and the recipient renews before
    retrieving;
  - both keep their authority revision, and the exact bytes arrive;
  - the recipient cannot forward the sender's artifact.
- **MCP tools.** The recipient's exchanged credential opens a stock MCP Go SDK
  session whose incoming discovery matches the API ([F781](qualification/evidence/F781-agent-mcp-session.json)),
  while a credential it renewed away cannot open one.
- **Renewal during an upload.** An upload in progress during re-exchange is
  refused and leaves nothing behind.
- **Key rotation.** A provider key rotation keeps both new and queued tokens
  working.
- **Expiry.** A 20-second token gives a credential that stops when the token
  would.
- **Lost answer.** The sender's offer answer is lost and it repeats the same
  request under the same idempotency key: it gets the original exchange
  back, not a second offer, and the same key with another meaning is
  refused (`409`). The recipient sees the offer once
  ([F833](qualification/evidence/F833-provider-agent-loss-and-revocation.json)).
- **Process kills.** A real `freightctl serve` process on the same
  database and custody root, given the same agent sign-in file with
  `--oidc-token-exchange-config`, serves the agents. The sender signs in
  through it and offers; the committed answer is lost on the way back and
  the process is killed (SIGKILL). After a restart the same request under
  the same key returns the original exchange, and the recipient's
  credential from before the kill finds it once. After a second kill it
  retrieves the exact bytes. Signing in again through the restarted
  process renews the sender under the same authority and ends its old
  credential. Retrying under a new key instead makes a second offer, so
  keep the key ([F850](qualification/evidence/F850-provider-agent-process-kills.json)).
- **Revocation between notice and retrieval.** The recipient sees the offer,
  then the operator revokes it before it retrieves. Its retrieval is refused
  (`401`), it cannot exchange a new identity (`account_revoked`), and the
  sender's view turns to `unavailable` while retrieval stays `unknown`.
- **Revocation and withdrawal.** Operator revocation and a withdrawn approval
  end access at once.
- **Disabled client.** Keycloak stops issuing tokens to it.
- **Outage.** A provider outage refuses an exchanger with no keys, while
  ordinary and already-exchanged credentials keep working.

[RFC 6749]: https://www.rfc-editor.org/rfc/rfc6749
[RFC 8693]: https://www.rfc-editor.org/rfc/rfc8693
[RFC 9068]: https://www.rfc-editor.org/rfc/rfc9068
